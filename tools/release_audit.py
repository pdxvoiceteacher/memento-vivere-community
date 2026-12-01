"""Read-only, redacting Git-history inventory; heuristic review aid, not clearance.

--repo reads Git objects reachable from the supplied repository's local refs,
not checkout files. --directory reads only an explicitly supplied disposable
export tree, refusing links/reparse points. Neither mode reads credential stores
or contacts an external service.
Matched values never enter reports: fingerprints permit private review/deduping.
Archives are inspected in memory with finite limits, never extracted or executed.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET

VERSION = "memento-release-audit-v1"
MAX_BLOB = 16 * 1024 * 1024
MAX_MEMBER = 4 * 1024 * 1024
MAX_EXPANDED = 32 * 1024 * 1024
MAX_MEMBERS = 2048
MAX_METADATA = 1024 * 1024
MAX_FINDINGS = 200000


class AuditError(Exception):
    """Finite failure; never expose Git stderr, object contents or raw paths."""


RULES = (
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", "credential_candidate"),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{30,255})\b", "credential_candidate"),
    ("openai_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,255}\b", "credential_candidate"),
    ("google_access_token", r"\bya29\.[A-Za-z0-9._~-]{12,2048}", "credential_candidate"),
    ("google_refresh_token", r"\b1//[A-Za-z0-9._~-]{12,2048}", "credential_candidate"),
    ("google_client_secret", r"\bGOCSPX-[A-Za-z0-9_-]{12,255}\b", "credential_candidate"),
    ("oauth_code", r"(?<![\w/])4/[A-Za-z0-9._~-]{20,2048}", "credential_candidate"),
    ("bearer_or_jwt", r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/-]{16,2048})|\beyJ[A-Za-z0-9_-]{8,1024}\.[A-Za-z0-9_-]{8,2048}\.[A-Za-z0-9_-]{8,1024}", "credential_candidate"),
    ("aws_access_id", r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "credential_candidate"),
    ("credential_assignment", r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|hmac[_-]?(?:key|secret)|storage[_-]?key|service[_-]?bearer|password)\b[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/_=.!~-]{16,2048})[\"']", "credential_candidate"),
    ("google_client_id", r"\b[0-9]{6,24}-[A-Za-z0-9_-]{12,128}\.apps\.googleusercontent\.com\b", "public_identifier_review"),
    ("account_email", r"(?i)(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9.-]{0,251}[A-Z0-9])?\.[A-Z]{2,63}\b", "identity_review"),
    ("local_user_path", r"(?i)(?:[A-Z]:[\\/]Users[\\/][^\s\"'<>]+|/(?:home|Users)/[^\s\"'<>]+)", "private_context_review"),
    ("private_site", r"https://[A-Za-z0-9.-]+\.chatgpt\.site(?:/[^\s\"'<>)]*)?", "private_context_review"),
    ("drive_document_id", r"https://(?:docs|drive)\.google\.com/[^\s\"'<>)]*(?:/d/|id=)[A-Za-z0-9_-]{15,255}", "private_context_review"),
    ("conversation_id", r"https://chatgpt\.com/(?:c|g/[^/]+/c)/[A-Za-z0-9_-]{16,128}", "private_context_review"),
    ("event_receipt_id", r"\bevt_[a-fA-F0-9]{32,128}\b", "private_context_review"),
)
COMPILED = tuple((name, re.compile(pattern), category) for name, pattern, category in RULES)
FAKE = re.compile(r"(?i)(?:example|dummy|fixture|placeholder|redacted|synthetic|fake|not[-_]?a[-_]?real|test[-_]?only|<[^>]+>)")
TEXT_SUFFIXES = frozenset(".txt .md .rst .json .jsonl .xml .html .htm .csv .tsv .yaml .yml .toml .ini .cfg .conf .py .js .cjs .mjs .ts .tsx .jsx .sql .ps1 .cmd .bat .sh .css .svg .map .lock .license".split())
ARCHIVE_SUFFIXES = frozenset(".zip .docx .xlsx .pptx .odt .ods .odp .whl .jar".split())


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def execution_environment() -> dict[str, str]:
    """Read-only audit children need OS execution paths, never API credentials."""
    allowed = {"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "SYSTEMDRIVE", "TEMP", "TMP"}
    env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_NO_REPLACE_OBJECTS": "1", "GIT_TERMINAL_PROMPT": "0"})
    return env


def safe_path(path: str) -> str:
    """Path metadata can itself contain a secret. Redact before serializing."""
    for name, pattern, _ in COMPILED:
        path = pattern.sub("[redacted:" + name + "]", path)
    path = "".join(c if c.isprintable() else "?" for c in path)
    return path[:512] + ("[path-truncated]" if len(path) > 512 else "")


def classify(value: str, category: str) -> str:
    if FAKE.search(value) or (len(value) >= 16 and len(set(value)) <= 2):
        return "explicit_fixture_or_placeholder"
    if category == "identity_review":
        domain = value.rsplit("@", 1)[-1].lower()
        if domain in {"example.com", "example.org", "example.net", "example.invalid", "invalid", "localhost"} or domain.endswith(".test"):
            return "explicit_fixture_or_placeholder"
        if domain == "users.noreply.github.com":
            return "documented_public_identifier"
    return category


def run_gitleaks(executable: str | Path, source: str | Path, *, directory=False) -> dict:
    """Keep third-party raw findings in memory and retain a strict safe projection.

    Call only a separately verified official binary. This function does not
    download, install, authenticate, contact a provider, or validate credentials.
    Redaction is enabled before capture; raw Match/Secret/author/message fields
    are deliberately never copied into the retained report or any log.
    """
    with tempfile.TemporaryDirectory(prefix="memento-audit-config-") as temp:
        config = Path(temp) / "default-only.toml"
        config.write_text('title = "Memento default rules, no local allowlist"\n[extend]\nuseDefault = true\n', encoding="utf-8")
        command = [str(Path(executable).resolve()), "dir" if directory else "git", str(Path(source).resolve()),
                   "--config", str(config), "--ignore-gitleaks-allow", "--gitleaks-ignore-path", str(Path(temp) / "no-ignore-file"),
                   "--redact=100", "--no-banner", "--no-color", "--log-level=error", "--report-format=json", "--report-path=-",
                   "--max-decode-depth=5", "--max-archive-depth=2", "--max-target-megabytes=16", "--timeout=180"]
        if not directory:
            command.append("--log-opts=--all")
        env = execution_environment()
        try:
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=200, check=False)
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("GITLEAKS_UNAVAILABLE") from None
    if result.returncode not in (0, 1):
        raise AuditError("GITLEAKS_FAILED")
    try:
        raw = json.loads(result.stdout)
        if not isinstance(raw, list) or len(raw) > MAX_FINDINGS:
            raise AuditError("GITLEAKS_REPORT_INVALID")
        findings = []
        for item in raw:
            rule, path, commit = item.get("RuleID"), item.get("File"), item.get("Commit", "")
            if not isinstance(rule, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", rule) or not isinstance(path, str) or not isinstance(commit, str) or (commit and not re.fullmatch(r"[0-9a-f]{40,64}", commit)):
                raise AuditError("GITLEAKS_REPORT_INVALID")
            # An unknown-format Secret might itself be a filename. At redaction
            # 100 the original value is unavailable, so emit no tool path text.
            finding = {"rule": rule, "classification": "gitleaks_candidate_unclassified", "path": "[gitleaks-path-redacted]", "path_sha256": digest(path.encode("utf-8", "replace")), "commit": commit}
            if isinstance(item.get("StartLine"), int):
                finding["line"] = item["StartLine"]
            findings.append(finding)
    except (ValueError, TypeError, AttributeError, RecursionError):
        raise AuditError("GITLEAKS_REPORT_INVALID") from None
    return {"tool": "gitleaks", "mode": "directory" if directory else "git --all", "exit_code": result.returncode,
            "options": {"redact": 100, "default_rules": True, "ignore_inline_allow": True, "decode_depth": 5, "archive_depth": 2, "max_target_megabytes": 16},
            "summary": {"findings": len(findings), "by_rule": dict(collections.Counter(f["rule"] for f in findings))}, "findings": findings,
            "qualification": "Independent pattern scan; candidates not validity checks. No raw matches, secrets, author metadata or stderr retained. Git diff scan complements the unique-blob inventory."}


class Auditor:
    def __init__(self, repo: str | Path):
        # Preserve the spelling so a symlink/reparse root cannot be resolved away
        # before explicit directory-mode validation.
        self.repo = Path(repo).absolute()
        self.findings: list[dict] = []
        self.skips: list[dict] = []
        self._seen: set[tuple] = set()
        self.stats = collections.Counter()
        self._credential_values: set[str] = set()

    def git(self, *args: str, data: bytes | None = None) -> bytes:
        try:
            result = subprocess.run(["git", "-C", str(self.repo), "--no-replace-objects", *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=120, env=execution_environment())
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("GIT_COMMAND_UNAVAILABLE") from None
        if result.returncode:
            raise AuditError("GIT_COMMAND_FAILED")
        return result.stdout

    def record(self, rule: str, value: str, category: str, context: str, path: str, oid: str, commit: str = "", line: int | None = None):
        if category == "credential_candidate":
            self._credential_values.add(value)
        fingerprint = digest(value.encode("utf-8", "replace"))
        key = (rule, context, path, oid, fingerprint)
        if key in self._seen:
            return
        if len(self.findings) >= MAX_FINDINGS:
            raise AuditError("FINDING_LIMIT_REACHED")
        self._seen.add(key)
        item = {"rule": rule, "classification": classify(value, category), "context": context,
                "path": safe_path(path), "path_sha256": digest(path.encode("utf-8", "replace")),
                "object": oid, "commit": commit, "value_sha256": fingerprint}
        if line is not None:
            item["line"] = line
        self.findings.append(item)

    def redact_known_values(self, value):
        """A value detected in one body may also occur in another report path."""
        if isinstance(value, dict):
            return {k: self.redact_known_values(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_known_values(v) for v in value]
        if isinstance(value, str):
            for credential in sorted(self._credential_values, key=len, reverse=True):
                value = value.replace(credential, "[redacted:detected-credential]")
        return value

    def scan_text(self, text: str, context: str, path: str, oid: str, commit: str = ""):
        for rule, pattern, category in COMPILED:
            for match in pattern.finditer(text):
                value = next((part for part in match.groups() if part is not None), match.group())
                self.record(rule, value, category, context, path, oid, commit, text.count("\n", 0, match.start()) + 1)

    def skip(self, reason: str, path: str, oid: str, size: int = 0):
        self.skips.append({"reason": reason, "path": safe_path(path), "object": oid, "bytes": size})
        self.stats["skipped_" + reason] += 1

    def scan_bytes(self, raw: bytes, path: str, oid: str, commit: str = "", *, archive_member: bool = False):
        suffix = Path(path).suffix.lower()
        if raw.startswith(b"PK\x03\x04") or suffix in ARCHIVE_SUFFIXES:
            if archive_member:
                self.skip("nested_archive", path, oid, len(raw))
            else:
                self.scan_archive(raw, path, oid, commit)
            return
        # UTF-16 text is common in Windows scripts/XML; never interpret macros.
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                text = raw.decode("utf-16")
            except UnicodeError:
                self.skip("undecodable_text", path, oid, len(raw))
                return
        elif b"\0" not in raw:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeError:
                # Decode a reversible single-byte superset for recognisable ASCII
                # credentials in older text; this does not qualify binary formats.
                text = raw.decode("latin-1")
        else:
            self.skip("binary_not_parsed", path, oid, len(raw))
            return
        self.stats["text_units"] += 1
        self.stats["text_bytes"] += len(raw)
        context = "archive_text" if archive_member else "blob_text"
        self.scan_text(text, context, path, oid, commit)
        if archive_member and suffix == ".xml":
            # DOCX splits words across runs; scan joined text as well as raw XML.
            if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
                self.skip("xml_declaration_refused", path, oid, len(raw))
                return
            try:
                root = ET.fromstring(text)
                joined = "".join(root.itertext())
            except (ET.ParseError, ValueError, RecursionError):
                self.skip("xml_parse_failed", path, oid, len(raw))
                return
            self.scan_text(joined, "archive_xml_text", path, oid, commit)

    def scan_archive(self, raw: bytes, path: str, oid: str, commit: str):
        self.stats["archives"] += 1
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                members = archive.infolist()
                if len(members) > MAX_MEMBERS:
                    self.skip("archive_member_limit", path, oid, len(raw))
                    return
                expanded = 0
                for member in members:
                    name = path + "!" + member.filename
                    self.stats["archive_members"] += 1
                    self.scan_text(member.filename, "archive_filename", path, oid, commit)
                    if member.is_dir():
                        continue
                    if member.flag_bits & 1:
                        self.skip("encrypted_archive_member", name, oid, member.file_size)
                        continue
                    if member.file_size > MAX_MEMBER or expanded + member.file_size > MAX_EXPANDED:
                        self.skip("archive_expansion_limit", name, oid, member.file_size)
                        continue
                    # Charge attempted expansion even if decompression or CRC
                    # later fails; repeated corrupt members cannot reset budget.
                    expanded += member.file_size
                    self.stats["archive_attempted_expanded_bytes"] += member.file_size
                    try:
                        with archive.open(member) as stream:
                            data = stream.read(MAX_MEMBER + 1)
                        if len(data) != member.file_size or len(data) > MAX_MEMBER:
                            self.skip("archive_member_size_mismatch", name, oid, member.file_size)
                            continue
                    except (OSError, RuntimeError, NotImplementedError, zipfile.BadZipFile):
                        self.skip("archive_member_unreadable", name, oid, member.file_size)
                        continue
                    self.stats["archive_expanded_bytes"] += len(data)
                    self.scan_bytes(data, name, oid, commit, archive_member=True)
        except (OSError, ValueError, zipfile.BadZipFile):
            self.skip("archive_unreadable", path, oid, len(raw))

    def run(self) -> dict:
        if self.git("rev-parse", "--is-shallow-repository").strip() != b"false":
            raise AuditError("SHALLOW_HISTORY_REFUSED")
        # Replacement refs are included as metadata but cannot rewrite scanned history.
        raw_refs = self.git("for-each-ref", "--format=%(refname) %(objectname)")
        refs = [line.decode("utf-8", "replace").split(" ", 1) for line in raw_refs.splitlines()]
        if not refs:
            raise AuditError("NO_REFS")
        commits_raw = self.git("rev-list", "--all")
        commits = sorted(set(commits_raw.decode("ascii").splitlines()))
        objects_raw = self.git("rev-list", "--objects", "--all", "--no-object-names")
        objects = sorted(set(objects_raw.decode("ascii").splitlines()))
        metadata = self.git("cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)", data=("\n".join(objects) + "\n").encode("ascii"))
        blobs: dict[str, int] = {}
        for line in metadata.splitlines():
            oid, kind, size = line.decode("ascii").split(" ")
            if kind == "blob":
                blobs[oid] = int(size)
        location: dict[str, tuple[str, str]] = {}
        paths_seen: set[str] = set()
        for name, oid in refs:
            self.scan_text(name, "ref_name", name, oid)
        for commit in commits:
            raw = self.git("cat-file", "commit", commit)
            if len(raw) > MAX_METADATA:
                self.skip("commit_metadata_limit", "[commit-metadata]", commit, len(raw))
            else:
                self.scan_text(raw.decode("utf-8", "replace"), "commit_metadata", "[commit-metadata]", commit, commit)
            tree = self.git("ls-tree", "-rz", "--full-tree", commit)
            for entry in tree.split(b"\0"):
                if not entry:
                    continue
                info, filename = entry.split(b"\t", 1)
                mode, kind, oid = info.decode("ascii").split(" ")
                path = filename.decode("utf-8", "replace")
                if kind == "blob":
                    location.setdefault(oid, (path, commit))
                elif kind == "commit":
                    self.skip("submodule_external_history", path, oid)
                if path not in paths_seen:
                    paths_seen.add(path)
                    self.scan_text(path, "filename", path, oid, commit)
                    if re.search(r"(?i)(?:evidence|handoff|trial)[/_.-]", path):
                        self.record("operational_evidence_path", path, "private_context_review", "filename", path, oid, commit)
        # Annotated tag messages/identities are not commit metadata.
        for line in metadata.splitlines():
            oid, kind, size = line.decode("ascii").split(" ")
            if kind == "tag":
                raw = self.git("cat-file", "tag", oid)
                if len(raw) <= MAX_METADATA:
                    self.scan_text(raw.decode("utf-8", "replace"), "tag_metadata", "[tag-metadata]", oid)
                else:
                    self.skip("tag_metadata_limit", "[tag-metadata]", oid, len(raw))
        # Bounded blob reads use a persistent protocol, not one process per blob.
        try:
            batch = subprocess.Popen(["git", "-C", str(self.repo), "--no-replace-objects", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=execution_environment())
            assert batch.stdin is not None and batch.stdout is not None
            for oid, size in sorted(blobs.items()):
                path, commit = location.get(oid, ("[unmapped-reachable-blob]", ""))
                self.stats["blob_bytes_total"] += size
                if size > MAX_BLOB:
                    self.skip("blob_size_limit", path, oid, size)
                    continue
                batch.stdin.write((oid + "\n").encode("ascii"))
                batch.stdin.flush()
                header = batch.stdout.readline(256).decode("ascii").strip().split(" ")
                if header != [oid, "blob", str(size)]:
                    raise AuditError("BLOB_PROTOCOL_INVALID")
                raw = batch.stdout.read(size)
                if len(raw) != size or batch.stdout.read(1) != b"\n":
                    raise AuditError("BLOB_PROTOCOL_INVALID")
                self.stats["blobs_read"] += 1
                self.stats["blob_bytes_read"] += size
                self.scan_bytes(raw, path, oid, commit)
            batch.stdin.close()
            if batch.wait(timeout=30):
                raise AuditError("BLOB_READER_FAILED")
        except (OSError, subprocess.TimeoutExpired):
            raise AuditError("BLOB_READER_FAILED") from None
        finally:
            if "batch" in locals() and batch.poll() is None:
                batch.kill()
                batch.wait()
            if "batch" in locals():
                if batch.stdin is not None and not batch.stdin.closed:
                    batch.stdin.close()
                if batch.stdout is not None:
                    batch.stdout.close()
        findings = sorted(self.findings, key=lambda item: (item["classification"], item["rule"], item["object"], item["path"], item["value_sha256"]))
        return self.redact_known_values({"version": VERSION, "coverage": {
                    "ref_count": len(refs), "heads": sum(n.startswith("refs/heads/") for n, _ in refs),
                    "tags": sum(n.startswith("refs/tags/") for n, _ in refs), "pull_heads": sum(n.startswith("refs/pull/") and n.endswith("/head") for n, _ in refs),
                    "pull_merges": sum(n.startswith("refs/pull/") and n.endswith("/merge") for n, _ in refs),
                    "refs_sha256": digest(raw_refs), "commits": len(commits), "commits_sha256": digest(("\n".join(commits) + "\n").encode()),
                    "reachable_objects": len(objects), "objects_sha256": digest(("\n".join(objects) + "\n").encode()),
                    "unique_blobs": len(blobs), "blob_inventory_sha256": digest(("\n".join(f"{o} {s}" for o, s in sorted(blobs.items())) + "\n").encode()),
                    "unique_paths": len(paths_seen), **dict(self.stats)},
                "limits": {"max_blob_bytes": MAX_BLOB, "max_archive_member_bytes": MAX_MEMBER, "max_archive_expanded_bytes": MAX_EXPANDED, "max_archive_members": MAX_MEMBERS, "nested_archives": "not expanded", "binary_formats": "not parsed; no OCR/PDF/image/executable clearance", "external_history": "PR comments, issues, attachments, Actions logs/artifacts, releases/assets, unadvertised refs, unreachable objects, submodule repositories, Git LFS objects are outside this scan"},
                "refs": [{"name": safe_path(n), "object": o} for n, o in refs],
                "summary": {"findings": len(findings), "by_classification": dict(collections.Counter(f["classification"] for f in findings)), "by_rule": dict(collections.Counter(f["rule"] for f in findings)), "skips": len(self.skips)},
                "findings": findings, "skips": self.skips,
                "qualification": "Heuristic candidate inventory; no credential validity checks and no absence, privacy or public-release clearance claim."})

    def run_directory(self) -> dict:
        """Explicit disposable export only; never follows links/reparse points."""
        inventory = []
        files = 0
        root = self.repo
        if not root.is_dir():
            raise AuditError("DIRECTORY_UNAVAILABLE")
        component = Path(root.anchor)
        for part in root.parts[1:]:
            component = component / part
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise AuditError("LINK_OR_REPARSE_REFUSED")
        for current, dirs, names in os.walk(root, followlinks=False):
            for name in sorted(dirs + names):
                candidate = Path(current) / name
                relative = candidate.relative_to(root).as_posix()
                info = candidate.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                    self.skip("link_or_reparse_refused", relative, "", info.st_size)
                    if name in dirs:
                        dirs.remove(name)
                    continue
                if stat.S_ISDIR(info.st_mode):
                    if name == ".git":
                        self.skip("git_metadata_in_export", relative, "")
                        dirs.remove(name)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    self.skip("nonregular_file", relative, "", info.st_size)
                    continue
                files += 1
                self.scan_text(relative, "filename", relative, "")
                if info.st_size > MAX_BLOB:
                    self.skip("blob_size_limit", relative, "", info.st_size)
                    continue
                # Recheck opened identity; export is trusted task-created local state.
                with candidate.open("rb") as stream:
                    opened = os.fstat(stream.fileno())
                    raw = stream.read(MAX_BLOB + 1)
                if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size) or len(raw) != info.st_size:
                    raise AuditError("EXPORT_CHANGED_DURING_SCAN")
                oid = digest(raw)
                inventory.append(relative.encode("utf-8") + b"\0" + oid.encode("ascii") + b"\n")
                self.stats["files_read"] += 1
                self.stats["file_bytes_read"] += len(raw)
                self.scan_bytes(raw, relative, oid)
        return self.redact_known_values({"version": VERSION, "mode": "explicit_disposable_directory", "coverage": {"files": files, "inventory_sha256": digest(b"".join(sorted(inventory))), **dict(self.stats)},
                "summary": {"findings": len(self.findings), "by_classification": dict(collections.Counter(f["classification"] for f in self.findings)), "by_rule": dict(collections.Counter(f["rule"] for f in self.findings)), "skips": len(self.skips)},
                "findings": self.findings, "skips": self.skips, "qualification": "Heuristic export inventory, not absence or public-release clearance. No nested archive expansion, binary/PDF/OCR or external-host history inspection."})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--repo")
    source.add_argument("--directory")
    parser.add_argument("--report", required=True)
    parser.add_argument("--gitleaks", help="Previously checksum-verified official executable")
    args = parser.parse_args(argv)
    try:
        report = Auditor(args.repo).run() if args.repo else Auditor(args.directory).run_directory()
        if args.gitleaks:
            report["gitleaks"] = run_gitleaks(args.gitleaks, args.repo or args.directory, directory=bool(args.directory))
        target = Path(args.report)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        summary = {"status": "completed", "coverage": report["coverage"], "summary": report["summary"]}
        if "gitleaks" in report:
            summary["gitleaks"] = report["gitleaks"]["summary"]
        print(json.dumps(summary, sort_keys=True))
        return 0
    except AuditError as exc:
        print(json.dumps({"status": "failed", "code": str(exc)}))
        return 2
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile):
        print(json.dumps({"status": "failed", "code": "AUDIT_UNAVAILABLE"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
