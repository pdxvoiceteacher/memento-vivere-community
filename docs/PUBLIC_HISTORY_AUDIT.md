# Private history audit and public-source boundary

Audit date: 2026-11-27. Source-preparation baseline:
`18816945875554ce910004a9821a52bd7a9f27c6`.

**Keep the existing repository and its history private.** This audit is a
redacted heuristic inventory, not credential-validity testing or permission to
make the repository public. Prepare a separate positive-allowlist source export,
inspect it, and audit that exact artifact independently. An export scan cannot
clear the old repository's GitHub-hosted history.

## Actual Git coverage

The read-only mirror includes the advertised refs fetched by the coordinator:
59 branch heads, 57 PR heads, 16 PR merge refs and zero tags: **132 refs**.
The snapshot's main is `b8d2661cd67189fc970c30d58dbe3c1686216f07`;
PR 57 head is `18816945875554ce910004a9821a52bd7a9f27c6`.
No refs were rewritten, fetched, deleted or published by the scanner.

| Inventory | Count / bytes |
| --- | ---: |
| Reachable commits, including PR-only history | 281 |
| Reachable Git objects | 2,875 |
| Unique historical blob objects | 1,413 |
| Blob bytes read / inventoried | 19,977,196 / 19,977,196 |
| Distinct historical paths | 828 |
| ZIP/DOCX containers inspected in memory | 3 |
| Container members considered | 54 |
| Attempted / successful expanded bytes | 2,597,589 / 2,597,589 |
| Binary/image units not parsed | 6 |

The scanner visits every reachable commit's metadata and complete recursive tree,
then scans each unique blob once, including content subsequently deleted. It also
scans ref names, annotated-tag metadata when present, filenames, archive member
names, raw textual XML and joined XML text across document runs. No checkout or
application database is required. A finding's commit/path is a representative
historical location, not a claim to enumerate every later appearance of a blob.

The reproducible inventory digests are:

| Inventory | SHA-256 |
| --- | --- |
| Ref snapshot | `69ce2f0e16cc7ee697fb07e3ae9f1a9054ed70260948a212d73e12154a9a49cc` |
| Sorted reachable commits | `579c91dc13c99b27d66018ee9b347385415b52a00711b035796dfc70ebf2742e` |
| Sorted reachable objects | `335031197e1a207b4f86693e84755900ad145e934d648bb30c43b553e22f3789` |
| Sorted blob ID/size inventory | `9b5ed11539facdfafabe169ad351bcbd8abdd7a5663d422fd7b0ca42bea04373` |

## Findings and static dispositions

Custom rules produced **857 findings** before manual disposition: 69 explicitly
fake/placeholder matches, 330 identity-review matches, 450 private-context-review
matches and eight credential-like candidates. These counts describe occurrences
across historical objects, not distinct people or valid credentials. Identity and
context candidates include account metadata, local user paths, private Site and
document/conversation references, event IDs and operational evidence paths.
They are sufficient reason to retain private history even where no live secret
has been established. Public-looking identities are not automatically approved
for republication merely because they occur in Git metadata.

The eight custom credential-like matches were investigated without retaining
their values:

- Three historical `tests/test_drive_ui.py` matches are bounded denied-input
  fixtures. Their producer is
  `DriveConnectionUITests.test_publisher_setup_does_not_echo_secret_or_replace_client`:
  an inline uppercase assertion-marker literal in the denied request. Its setup
  uses `MemoryVault`, `TemporaryDirectory`, a fake clock/model and
  `httpx.ASGITransport`; it does not obtain an owner/provider credential. This is
  a specific producer-chain disposition, not an allowlist for all test files.
- Five matches occur in operational Markdown where the broad bearer pattern
  also matches prose. They remain conservatively review-required in the
  retained inventory; none was sent to a provider or claimed valid. These
  operational documents are excluded from the proposed public source export.

The independently downloaded official **Gitleaks 8.30.0** binary returned 76
pattern candidates (`generic-api-key`: 73; `cloudflare-api-key`: 3). Static source
checks resolved all 76 to named hash fields:

- 29 `source_git_blobs` values in historical Windows manifests, each verified
  to name an actual Git blob object;
- 36 `runtime_sha256` and nine `dependency_sha256` values in the same documented
  input-manifest hash maps;
- two `builtOwnerApiCommit` values in local recurring-proposal evidence, each
  verified to name an actual Git commit object.

These are hash-field false positives, not live credential checks. No credential
was tested, revoked, rotated or forwarded. A recognisable-provider-prefix scan
found no additional provider-token/private-key candidates; this is not proof
that unrecognised, encoded, split, encrypted or binary secrets are absent.

The official Windows archive SHA-256 matched the release's own checksum file
before execution:

- Archive: `54fe94f644b832dd08e8c3a5915efb3bfa862386d59fb27ca0792cb687a83573`
- Checksum-file SHA-256:
  `78e53de2429bde6500a6f22793546babe6ae75634a0c250c37e3a07703856a90`

Both were obtained from the [official release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.0).
This checks release-asset consistency; it is not an independent binary signature
or reproducible-build verification. Nothing was installed globally.

## Commands and retained evidence

From the preparation worktree, the actual final mirror command was:

```powershell
& '..\memento-local-ollama-20261119\.venv\Scripts\python.exe' -I -B tools/release_audit.py --repo '..\..\outputs\memento-public-history-20261127.git' --report '..\..\outputs\public-release-audit-20261127\mirror-audit-final.json' --gitleaks '..\..\outputs\public-release-audit-20261127\gitleaks-8.30.0\gitleaks.exe'
```

It completed with exit 0; Gitleaks's candidate exit code was 1 and was retained
as a finding result, not mistaken for a scanner failure. Gitleaks used default
rules explicitly, `git --all`, 100% redaction, no inline allow comments or local
ignore file, five decode levels, two archive levels and a 16 MiB target cap.
Its raw response was captured in memory and projected to rule, path fingerprint,
commit and line only; no raw Match, Secret, author, message or stderr was saved.
Custom findings retain finite rules/classifications, sanitized paths, object and
commit IDs, line numbers and SHA-256 fingerprints, never credential values or
source snippets. Detailed reports remain outside Git in the private task output
directory; this document intentionally contains no account values/private IDs.

Focused qualification command:

```powershell
& '..\memento-local-ollama-20261119\.venv\Scripts\python.exe' -I -B -W error::ResourceWarning -c "import sys;sys.path[:0]=['tests'];import unittest;unittest.main(module=None,argv=['unittest','test_release_audit','-v'])"
```

Latest run: **12 passed, one skipped, 4.062 seconds**. The skipped native
symlink-root case could not create an unprivileged Windows symlink. Other
fake-only cases cover historical deleted content, branch/annotated-tag/PR-only
coverage, split DOCX runs, bounds, redaction including a credential reused as a
filename, Gitleaks safe projection, minimal child environment, finite errors and
no working-tree/application-store reads. This does not qualify every filesystem
race or a hostile native parser sandbox.

Earlier results are preserved: first nine cases passed in 3.157 seconds with
unclosed-pipe ResourceWarnings, fixed by explicit pipe closure; ten then passed
in 3.264 seconds. The first expanded 13-case run had ten cascading fixture Git
initialization errors after a real process-environment mock; replacing the
mapping instead of mutating the Windows environment fixed the fixture. The
isolated historical-blob case passed in 0.596 seconds before the final run.
No product/runtime tests, installed-app update or real provider/model calls were
part of this audit.

## Explicit limits and remaining publication gate

Custom inspection is bounded to 16 MiB per blob, 4 MiB per archive member,
32 MiB aggregate attempted expansion and 2,048 members per container. No blob
hit the size cap in this mirror. Nested archives are not recursively expanded
by the custom scanner; encrypted/unreadable/oversized members are reported as
skipped. Gitleaks's bounded decoding/archive scan is complementary, not a claim
of exhaustive archive or encoding coverage. The six unparsed units were three
operational JPEGs and three embedded DOCX thumbnails. No image OCR, PDF visual
review, native Office rendering, executable decompilation or encrypted-content
inspection was performed. DOCX textual parts were inspected; images and external
relationships were neither opened nor fetched.

Git LFS payloads, submodule histories, unadvertised refs, unreachable/dangling
objects and data outside the mirror are outside this inventory. GitHub PR/issue
comments, review bodies, attachments, Actions logs/artifacts, release assets,
cached pages and earlier downloads are not Git blobs and were **not cleared**.
No application data, credential store or unrelated private output was scanned.
No removal from a new export erases a disclosure in old history or those hosts.

The existing private repository therefore remains private. Before any public
publication, qualify the exact separate export for unresolved credential and
private-context matches, inspect its packaging/licenses and obtain the owner's
publication approval. Preserve the original records, historical evidence and
the completed November 16 Echo one-shot; this release audit makes no new
delivery, routing, reliability or cancellation claim.
