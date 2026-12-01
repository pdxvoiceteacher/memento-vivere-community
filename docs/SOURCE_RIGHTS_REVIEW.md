# Source rights and disclosure review

Private qualification dated 2026-11-27. This review applies existing licenses to
the selected materials; it does not assign ownership, certify non-infringement,
publish a repository or approve a binary. It identifies no new per-file source
rights decision requiring the owner to certify every contributor.

## Exact scope and successor binding

The machine-readable [file-level checklist](SOURCE_RIGHTS_DISCLOSURE.json)
contains all **179** selected paths from source revision
`e86b994355440f12644ded7c528919f93f308add`, reviewed privately at
`7459f32c1a20284196ef455971cecc809c877f88`. Each row retains its original export
path, canonical source path, Git blob, SHA256, size, path-history commits,
provenance, license basis, notice requirements and disclosure disposition.

The baseline clean-source root is
`966842b60e520277141791082b487ce997ca325f`; its source ZIP SHA256 is
`912b6af42ad527547a54be4a58af14a975f64a2a5fccda83baab7302487732dd`.
The baseline contains 2,673,994 bytes; its inventory SHA256 is
`39bd08e0495c8cf9544cb78056b9f2aca07ae8a3803a5f045b39c071daf13258`.
These are historical byte identities, not hashes for the new documentation.

The checklist's `successor_document_review` separately covers seven changed
existing canonical documents and these two new review files. Two packaging
documents are mapped twice, giving eleven affected exported paths and an
expected **181** total paths. It records the changes and their license/disclosure
basis without claiming an internal hash for its own future bytes. The final
external `EXPORT_PROVENANCE.json` must bind the committed successor's complete
181-path inventory, canonical bytes and source revision; its archive hash is a
separate artifact. The baseline 179-file review alone does not qualify that final
inventory. The private export policy is not one of the selected source files.

## Supported source dispositions

The retained [license scope](../LICENSE_SCOPE.md), [MPL-2.0 text](../LICENSE),
[notice](../NOTICE) and [third-party notices](../THIRD_PARTY_NOTICES.md) support
the existing MPL posture for Memento and licensable UVLM contributions. The
internal historical provenance/formal-release HOLD is not an extra restriction
on an existing license grant. This review resolves the selected-file mapping;
it does not erase historical records or infer that all contributor expression
is exclusively owned by one person. AI systems are not named as rightsholders.

The [retained extraction record](../provenance/SOURCE_PROVENANCE.json) identifies
40 retained extraction entries and their source/bundle hashes, commits and modifications.
These entries include imported foundations and operations modules; they are not all separate upstream imports. All 40 are present: **31** match their recorded retained bundle bytes and **9**
have later Memento changes. The other **139** selected paths have individual
canonical Git path-history evidence in the checklist. Later files are covered
by the maintained project scope; the original 40-file record is not presented
as provenance for their entire contents.

The exact canonical `LICENSE` SHA256 is
`3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04`,
matching the retained upstream license hash. Attribution and modification
lineage remain supplied. The pinned private upstream URLs returned 404 to an
unauthenticated public fetch; this is retained local evidence, not a claimed
fresh independent upstream download. No conflicting selected-file license was
identified. No separate owner rights exception was demonstrated.

MPL [sections 3.1, 3.2 and 3.4](https://www.mozilla.org/en-US/MPL/2.0/) require
the applicable source/modifications, license information and retained notices;
an executable distribution also needs the corresponding source made available
as the license specifies. Including the source in an installer is distinct from
qualifying that installer's other components. The existing grants do not confer
trademark endorsement or rights over unrelated papers.

`provenance/STANDARDWEBHOOKS_LICENSE.txt` is separately retained **MIT** license
text, with its own copyright and conditions. It is not relabeled MPL. The
[reuse record](../provenance/STANDARDWEBHOOKS_REUSE.json) explains the Python
release-artifact relationship; the retained Python-library license comes from
the [pinned library location](https://raw.githubusercontent.com/standard-webhooks/standard-webhooks/01d6eb75702229a0927c07d52fda7223e201c03d/libraries/python/LICENSE),
not a substituted repository-root license.

## Data and disclosure

The selected source contains no upstream Unicode dataset tree, TIAIP CC-BY
profile/schema tree, paper, owner library document, model weight, local database
or credential store. Native imports use standard-library `unicodedata` and
platform time-zone support; that does not import excluded upstream data assets.
The tests contain bounded synthetic fixtures and generated content. Public
upstream attribution identifiers are intentionally retained, not removed as
private-owner information.

The exact baseline privacy [audit](PUBLIC_HISTORY_AUDIT.md) and separately
retained candidate adjudication identify no unresolved reported credential or
private-identity match in the selected export. This is bounded pattern and
source evidence, not proof that no secret or third-party expression could exist.
The original private history, papers and operational captures remain excluded.
The successor documentation adds sanitized license, uninstall, security-contact
and qualification explanations; it adds no owner source corpus or account data.

## Source dependencies versus the private installer

The source archive contains dependency requirements, source code, notices and
build metadata. It does **not** contain the Python runtime, wheels, native
extensions, compiler distribution or generated installer. Optional host/test
requirements are not additional bundled production runtime components.

The separate unsigned 0.8.0a1 installer SHA256 remains
`9e89543cc584d07f700a84ef1e868bb394d1b26577e8ea04270c787c7b8f2eaa`.
It uses official **PSF Python 3.14.10** and 15 pinned production wheels; it does
not use the earlier privately retained OpenAI runtime. Exact Python and package
license files were read in the staged payload. The JSON checklist records their
paths/hashes and the 15 wheel source identities. A null upstream metadata field
means that field is absent; it does not mean the retained license text is absent.
The [runtime notices](../packaging/windows/THIRD_PARTY_RUNTIME_NOTICES.txt)
summarize the licenses without replacing their full texts.

The [PSF terms](https://docs.python.org/3.14/license.html) support redistribution
under their retained conditions, including notices and a summary of changes.
The staged full Python license includes incorporated-component terms and the
specific Microsoft Distributable Code restrictions. The `_pth` isolation change
and added wheels are documented. Binary release still needs a check that its
end-user/distributor terms and distribution form meet those retained conditions;
the project MPL does not override them.

One concrete **technical binary gate** remains. The `rpds-py` wheel supplies its
wrapper MIT text and a CycloneDX SBOM listing 17 Rust components and their license
expressions, but not their full license texts. The pinned release
[Cargo.lock](https://raw.githubusercontent.com/crate-py/rpds/v2026.9.1/Cargo.lock)
and component licenses, including
[rpds 1.2.1](https://raw.githubusercontent.com/orium/rpds/v1.2.1/LICENSE.md) and
[PyO3 0.29.3](https://raw.githubusercontent.com/PyO3/pyo3/v0.29.3/LICENSE-MIT),
make this a specific required notice-reconciliation task. This review cannot
establish that all incorporated component notices accompany the current binary.
Determine the actual incorporated/runtime components, retain the required
verified supplemental notices/source relationship, and produce a new pinned
payload before a public binary release. No rebuild was performed here. The old
installer's checksum and test evidence must not be assigned to a corrected build.
This does not block source-only distribution, which contains none of that wheel.

The compiler manifest pins Inno Setup 7.1.0. Its
[official license](https://jrsoftware.org/files/is/license.txt) permits use under
its origin/notice conditions. The compiler distribution is a build input rather
than a bundled application runtime. Existing runtime notices acknowledge it;
no endorsement is claimed. Installer execution on an eligible disposable Windows
VM, fresh install, populated upgrade, shortcut and uninstall qualification remain
separate unrun gates. Source tests and byte checks do not establish them.

## Owner choices at the retained private qualification

1. **Publication/disclosure:** decide whether to publish the exact final clean
   source successor under the existing license scope and retained notices.
   Private qualification does not authorize repository creation, visibility
   changes or release upload. No new per-file ownership certification is sought.
2. **Private reporting destination:** choose an existing monitored private contact,
   or separately authorize enabling and verifying the supported reporting feature
   on a future public clean repository. [SECURITY.md](../SECURITY.md) records the
   current blocker. No address, staffed response or public-issue fallback is
   invented here.

The native-notice and installer qualification gates are software/release work,
not questions the owner should resolve by making a blanket rights statement.
Excluded papers or owner documents would need their own later review only if
someone proposes adding them. The review does not request that scope expansion.

## Work performed and limits

All 179 canonical baseline hashes were compared with the retained export;
every path's first addition and last change were traced. All selected files were
decoded, all 143 Python files parsed for imports, and license/provenance/source
categories and the changed documentation inspected. Retained staged license
texts and the bounded native-component relationship were reviewed against primary
upstream documents. This is a file-level evidence review, not a certification of
independent authorship of every line or all upstream native build details.

No runtime tests, owner records, account access, provider request, key validation,
installation, build, settings change, support submission, deployment or spending
occurred for this review. The exact successor export still needs its external
inventory and privacy reconciliation after commit. Earlier failed tests, unrun
checks and the completed revoked November 16 Echo receipt remain preserved;
neither this review nor that one-shot proves general unattended delivery or
source adherence.

## Community release preparation supplement

This supplement preserves the preceding 179-file baseline and 181-file successor
review as historical evidence. The community candidate starts from the exact
reviewed 181-file ZIP identified in [the release review](PUBLIC_RELEASE_REVIEW.md).
Only SECURITY.md, README.md, PUBLIC_RELEASE_REVIEW.md and these two rights-review
documents change; the file set, all Python code, license texts, attribution and
retained notices remain unchanged. The external final export manifest and diff
record bind the new bytes without self-referential hashes in this document.

The destination is the separate
[`memento-vivere-community`](https://github.com/pdxvoiceteacher/memento-vivere-community)
repository. Its private vulnerability-reporting setting is now enabled, and
[SECURITY.md](../SECURITY.md) supplies the private Advisories reporting route.
This supersedes the earlier absence of a designated target, not the requirements
to verify signed-in non-admin form access and maintainer notification preferences.
No report is submitted; notification delivery is not established by settings.
Account observations and private operational evidence are not source assets.

The existing MPL scope and separately retained license texts apply to these
documentation changes. No new owner rights exception or license selection is
introduced. The owner still approves the exact proposed public commit before
any source push. Binary distribution remains excluded and independently held.
