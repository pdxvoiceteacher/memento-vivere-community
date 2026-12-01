"""Fake-only, disposable Git/history and in-memory document audit qualification."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
import zipfile

SPEC = importlib.util.spec_from_file_location("release_audit", Path(__file__).resolve().parents[1] / "tools" / "release_audit.py")
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


class ReleaseAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = self.root / "repository"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Audit Fixture")
        self.git("config", "user.email", "audit@example.invalid")

    def tearDown(self):
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout.decode().strip()

    def commit(self, path="note.md", text="Initial fake-only document"):
        (self.repo / path).write_text(text, encoding="utf-8")
        self.git("add", path)
        self.git("commit", "-qm", "Disposable qualification")
        return self.git("rev-parse", "HEAD")

    def test_deleted_blob_and_pr_only_ref_remain_covered(self):
        token = "ghp_" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"
        original = self.commit("removed.txt", token)
        self.git("update-ref", "refs/pull/99/head", original)
        self.git("rm", "-q", "removed.txt")
        self.git("commit", "-qm", "Remove fixture")
        result = audit.Auditor(self.repo).run()
        self.assertEqual(result["coverage"]["commits"], 2)
        self.assertEqual(result["coverage"]["pull_heads"], 1)
        finding = next(f for f in result["findings"] if f["rule"] == "github_token")
        self.assertEqual(finding["commit"], original)
        self.assertEqual(finding["classification"], "credential_candidate")
        self.assertNotIn(token, json.dumps(result))
        self.assertEqual(len(finding["value_sha256"]), 64)

    def test_branch_tag_and_pr_merge_unique_objects_scanned(self):
        base = self.commit()
        self.git("checkout", "-qb", "other")
        other = self.commit("other.md", "ya29." + "AbCdEf1234" * 4)
        self.git("update-ref", "refs/pull/99/merge", other)
        self.git("tag", "-a", "vfixture", "-m", "Tag account private.person@private.invalid")
        self.git("checkout", "--detach", base)
        result = audit.Auditor(self.repo).run()
        self.assertEqual(result["coverage"]["tags"], 1)
        self.assertEqual(result["coverage"]["pull_merges"], 1)
        self.assertTrue(any(f["context"] == "tag_metadata" and f["rule"] == "account_email" for f in result["findings"]))
        self.assertTrue(any(f["rule"] == "google_access_token" for f in result["findings"]))

    def test_docx_runs_joined_and_archive_metadata_redacted(self):
        raw = io.BytesIO()
        secret = "GOCSPX-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7"
        with zipfile.ZipFile(raw, "w") as z:
            z.writestr("word/document.xml", "<root><t>GOCSPX-</t><t>Ab1Cd2Ef3Gh4Ij5Kl6Mn7</t></root>")
            z.writestr("docProps/core.xml", "<root>private.person@private.invalid</root>")
            z.writestr("nested.zip", b"PK\x03\x04invalid")
        (self.repo / "fixture.docx").write_bytes(raw.getvalue())
        self.git("add", ".")
        self.git("commit", "-qm", "Fake document")
        result = audit.Auditor(self.repo).run()
        self.assertTrue(any(f["rule"] == "google_client_secret" and f["context"] == "archive_xml_text" for f in result["findings"]))
        self.assertTrue(any(f["rule"] == "account_email" and "core.xml" in f["path"] for f in result["findings"]))
        self.assertTrue(any(s["reason"] == "nested_archive" for s in result["skips"]))
        self.assertNotIn(secret, json.dumps(result))
        self.assertNotIn("private.person@private.invalid", json.dumps(result))

    def test_fixtures_public_ids_and_candidate_are_separate(self):
        worker = audit.Auditor(self.repo)
        worker.scan_text("ghp_" + "FAKEexample" * 4 + " person@example.com 12345@users.noreply.github.com " + "GOCSPX-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7", "blob_text", "tests/a.py", "a" * 40)
        categories = {f["classification"] for f in worker.findings}
        self.assertIn("explicit_fixture_or_placeholder", categories)
        self.assertIn("documented_public_identifier", categories)
        self.assertIn("credential_candidate", categories)

    def test_sensitive_filename_and_stdout_do_not_leak(self):
        token = "GOCSPX-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7"
        self.commit(token + ".txt", "private.person@private.invalid")
        output = io.StringIO()
        report = self.root / "report.json"
        with contextlib.redirect_stdout(output):
            code = audit.main(["--repo", str(self.repo), "--report", str(report)])
        self.assertEqual(code, 0)
        serialized = report.read_text() + output.getvalue()
        self.assertNotIn(token, serialized)
        self.assertNotIn("private.person@private.invalid", serialized)
        self.assertNotIn(str(self.repo), serialized)
        self.assertIn("[redacted:google_client_secret]", serialized)

    def test_unknown_credential_filename_redacted_from_all_projected_paths(self):
        secret = "q4VmR7nK2wZ8cP3sF6hT9xB5"
        self.commit(secret + ".txt", "api_key='" + secret + "'")
        result = audit.Auditor(self.repo).run()
        self.assertNotIn(secret, json.dumps(result))
        self.assertTrue(any(f["rule"] == "credential_assignment" for f in result["findings"]))

    def test_only_git_objects_no_worktree_or_application_reads(self):
        self.commit()
        owner_store = self.root / "owner.db"
        owner_store.write_text("DO NOT OPEN", encoding="utf-8")
        (self.repo / "untracked-secret.txt").write_text("DO NOT OPEN", encoding="utf-8")
        original_open = Path.open
        def denied(path, *args, **kwargs):
            if path in {owner_store, self.repo / "untracked-secret.txt"}:
                raise AssertionError("application/untracked file read")
            return original_open(path, *args, **kwargs)
        with mock.patch.object(Path, "open", denied):
            result = audit.Auditor(self.repo).run()
        self.assertEqual(result["coverage"]["unique_blobs"], 1)

    def test_archive_and_blob_bounds_report_unscanned_work(self):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("big.txt", b"x" * 32)
        worker = audit.Auditor(self.repo)
        with mock.patch.object(audit, "MAX_MEMBER", 16):
            worker.scan_bytes(raw.getvalue(), "test.docx", "a" * 40)
        self.assertEqual(worker.skips[0]["reason"], "archive_expansion_limit")
        worker.scan_bytes(b"\x00binary", "opaque.pdf", "b" * 40)
        self.assertEqual(worker.skips[-1]["reason"], "binary_not_parsed")

    def test_directory_mode_hashes_export_and_refuses_symlinks(self):
        export = self.root / "export"
        export.mkdir()
        (export / "README.md").write_text("Harmless public fixture", encoding="utf-8")
        result = audit.Auditor(export).run_directory()
        self.assertEqual(result["coverage"]["files_read"], 1)
        self.assertEqual(len(result["coverage"]["inventory_sha256"]), 64)
        self.assertEqual(result["summary"]["findings"], 0)
        try:
            (export / "external-link").symlink_to(self.root / "owner.db")
        except OSError:
            return  # Windows may not permit unprivileged symlink creation.
        result = audit.Auditor(export).run_directory()
        self.assertTrue(any(s["reason"] == "link_or_reparse_refused" for s in result["skips"]))
        with self.assertRaises(audit.AuditError):
            audit.Auditor(export / "external-link").run_directory()

    def test_directory_root_symlink_never_resolves_external_tree(self):
        external = self.root / "external"
        external.mkdir()
        (external / "owner.db").write_text("do not read", encoding="utf-8")
        alias = self.root / "alias"
        try:
            alias.symlink_to(external, target_is_directory=True)
        except OSError:
            self.skipTest("unprivileged symlink creation unavailable")
        with self.assertRaisesRegex(audit.AuditError, "LINK_OR_REPARSE_REFUSED"):
            audit.Auditor(alias).run_directory()

    def test_finite_failure_hides_git_stderr_and_path(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = audit.main(["--repo", str(self.root / "not-repository"), "--report", str(self.root / "never.json")])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["code"], "GIT_COMMAND_FAILED")
        self.assertNotIn(str(self.root), output.getvalue())

    def test_gitleaks_projection_drops_raw_match_author_and_description(self):
        secret = "GOCSPX-" + "Ab1Cd2Ef3Gh4Ij5Kl6Mn7"
        raw = [{"RuleID": "generic-api-key", "File": secret + ".txt", "Commit": "a" * 40, "StartLine": 7,
                "Secret": secret, "Match": "client_secret = " + secret, "Author": "private.person@private.invalid", "Message": secret}]
        result = subprocess.CompletedProcess([], 1, json.dumps(raw).encode(), secret.encode())
        with mock.patch.object(audit.subprocess, "run", return_value=result) as run:
            report = audit.run_gitleaks(self.root / "fake.exe", self.repo)
        serialized = json.dumps(report)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("private.person@private.invalid", serialized)
        self.assertNotIn("Match", serialized)
        self.assertIn("--redact=100", run.call_args.args[0])
        self.assertIn("--log-opts=--all", run.call_args.args[0])
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["findings"][0]["path"], "[gitleaks-path-redacted]")
        self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])

    def test_child_environment_does_not_forward_credentials_or_git_overrides(self):
        with mock.patch.object(audit.os, "environ", {"PATH": "fixture-path", "SYSTEMROOT": "fixture-system", "OPENAI_API_KEY": "fake", "GOOGLE_TOKEN": "fake", "GIT_CONFIG_COUNT": "99", "GITLEAKS_CONFIG": "bad"}):
            env = audit.execution_environment()
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("GOOGLE_TOKEN", env)
        self.assertNotIn("GIT_CONFIG_COUNT", env)
        self.assertNotIn("GITLEAKS_CONFIG", env)
        self.assertEqual(env["GIT_TERMINAL_PROMPT"], "0")


if __name__ == "__main__":
    unittest.main()
