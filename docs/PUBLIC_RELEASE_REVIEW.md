# Public source preview: release review

Initial preparation baseline: `18816945875554ce910004a9821a52bd7a9f27c6`.
Private qualification on 2026-11-27 started at PR #58 revision
`7459f32c1a20284196ef455971cecc809c877f88`, unchanged from the requested head.
Its previously recorded source ZIP and unsigned 0.8.0a1 installer hashes and
complete manifests matched. This inventory proposes a narrow public source
export. It does not
publish a repository, select new licenses, clear rights or approve a binary.
Original private papers, operational records and Git history stay intact.

## Community source-only candidate

The separate public destination is
[`memento-vivere-community`](https://github.com/pdxvoiceteacher/memento-vivere-community).
Preparation starts from the independently reviewed 181-file export with clean
root `cbbb3f68aaf05c59dc028f85203fda1d698609b3` and ZIP SHA256
`3a173caf2174ac013167ed63f46f520f6628e16aa20cff3d008f0a14b121e7a5`.
The source archive and fresh proposed public commit contain no private parents.
The candidate is held locally for exact-artifact approval before a public push.

The community reporting-status endpoint returned `enabled: true`. The updated
[security policy](../SECURITY.md) directs private reports to that repository's
Advisories page, never public issues. Feature enablement, a signed-in non-admin
opening the blank reporter form, and a maintainer's selected security-notification
settings are distinct checks. Actual notification delivery remains untested
because no report is submitted. Detailed account observations and private review
commands stay outside the source archive. The final external manifest binds the
candidate's exact bytes and its documentation-only difference from the baseline.

The historical inventories and split test results below retain their original
scope. No installer, runtime binary, owner state or live delivery is added or
qualified by this source-only preparation.

## Keep the decisions separate

1. **Public source:** review the exact exported file inventory, provenance,
   notices, disclosures and documentation. A clean current tree is not a review
   of the private repository's history. Do not flip that repository's visibility
   merely because a separate export passes its checks.
2. **Public installer:** separately clear distribution inputs and qualify the
   binary lifecycle. Current private Windows artifacts are not public downloads.
3. **Production claims:** separately qualify the advertised OS, execution host,
   credentials, recipient, source access and operational recovery. A completed
   one-shot or bounded offline tests do not establish recurring reliability.

## Rights and provenance inventory

The paths below identify retained review records, not new clearance decisions.
Some records intentionally remain outside the proposed public export; preserve
them privately and include only an approved, non-sensitive summary with it.

| Material | Existing evidence and status | Required decision before publication |
| --- | --- | --- |
| Project software and new documentation | Root `LICENSE` is MPL-2.0; `LICENSE_SCOPE.md` limits the posture to rights contributors can license and retains an internal provenance/formal-release HOLD. The [file-level checklist](SOURCE_RIGHTS_REVIEW.md) records the exact reviewed scope and supported dispositions. | Resolve only the remaining owner decisions listed there; an existing license grant does not need a new permission merely because an internal HOLD exists. |
| Imported Control Anchor implementation | `provenance/SOURCE_PROVENANCE.json` records 40 original selected-file rows, source commits, hashes and modifications. The file-level checklist maps their current exported counterparts and distinguishes later Memento files. | Preserve the supported license, notices and modification lineage; do not treat a historical snapshot as the current byte inventory or claim exclusive ownership. |
| Upstream data/profile material | `LICENSE_SCOPE.md` identifies possible Unicode and CC-BY-4.0 TIAIP material. The original extraction manifest records those datasets/profiles as excluded. | Verify the actual export and derived data. If any such material is included, carry its specific attribution and license; do not label it MPL merely because it shares a repository. |
| Runtime dependencies | `requirements*.txt`, `provenance/DEPENDENCIES.json` and the standardwebhooks reuse/license records describe dependencies. The dependency inventory is historical metadata, not a current lockfile or legal audit. | Reconcile the dependencies used by the selected source path and preserve required notices. A pip-installed dependency is distinct from a bundled binary. |
| Separately attributed papers | `docs/papers/README.md` records private-review authorization only. `Memento_Vivere_White_Paper_v0_3.docx` and `Memento_Vivere_Layperson_Article_v1_1.docx` have no newly assigned document license or completed public disclosure review. | Exclude the papers and their private evidence from this source export. Any later inclusion needs an explicit document-license/disclosure decision; retain originals privately. |
| Private operational evidence and captures | Historical integration bundles contain account/machine-specific observations, private Site material, screenshots and test records. An operational result is not a redistribution grant. | Export only an explicitly reviewed source/documentation allowlist. Preserve excluded evidence and history privately; do not silently rewrite it as public evidence. |
| Windows runtime and installer | The 0.8.0a1 public build profile uses official PSF Python 3.14.10, 15 pinned dependency distributions and retained package license texts. All 1,257 payload entries and the exact unsigned installer hash were rechecked. Earlier OpenAI-signed private runtime inputs are not in this candidate. | Keep the executable private: native Rust incorporated-component notices in rpds-py remain incomplete to verify, and no eligible authorized isolated Windows VM is available. Setup fresh install, installed shortcut, populated prior-install upgrade and uninstall retention remain unrun. See the dependency checklist and public runtime notices; byte verification is neither notice clearance nor lifecycle qualification. |
| Compiler/build tools | Packaging records a specific Inno Setup distribution as a local build input, not an app-bundled runtime. | Check the terms and provenance of the distribution actually used for any public binary. Source builder availability does not supply or clear the tool. |

The [license scope](../LICENSE_SCOPE.md), [notice](../NOTICE) and
[third-party checklist](../THIRD_PARTY_NOTICES.md) remain authoritative project
records. HOLD is an internal status, not an extra restriction on an existing MPL
grant. This review offers no legal-compliance or non-infringement certification.

## Proposed export boundary

Retain the reviewed local app, native core modules it actually imports, tests,
source launchers, dependency requirements, applicable provenance/license records
and public policy/onboarding documents. An export tool should record the exact
input commit, selected paths, root-document replacements and output hashes.
Retained content and links need review after the selection; an allowlist or a
passing text scanner alone is not a publication decision.

Exclude private papers, operational evidence, captured/compiled private Site
trees, screenshots, local states, databases, installers and other binary build
inputs. Do not copy `.git`, a user's workspace or private output directories.
Do not imply that excluded evidence can be reproduced by public readers.

The public README and agent instructions are separate templates mapped to the
export root. They must describe source installation and actual local capabilities
without requiring private-repository access, advertising an unavailable installer
or implying that another assistant's cloud grants transfer to Memento.

## Remaining publication record

Before the owner decides to publish, record:

- The final source and export revisions, full output manifest and independent
  review; disposition of every rights/disclosure item above.
- A verified private vulnerability-reporting channel for the target repository.
  [SECURITY.md](../SECURITY.md) supplies the community reporting route. Record
  reporter-form access and maintainer notification preferences independently;
  the enabled setting alone is insufficient. No public-issue fallback is offered.
- Focused qualification results and unrun checks, including clean-machine,
  native credential, logout/reboot and real provider boundaries where applicable.
- The owner's decision for source publication. Binary distribution, deployments,
  accounts, subscriptions and live reminders remain separate actions.

No platform setting, support submission, credential, deployment or live event is
created by preparing these documents. See [CONTRIBUTING.md](../CONTRIBUTING.md)
and [PRIVACY.md](../PRIVACY.md) for contribution and data boundaries.

## Separate qualification results

Source disclosure/rights evidence and installer installation evidence have
independent release decisions. The new source export contains only reviewed
source and documentation, with a new root Git commit and no private history.
The old 0.8.0a1 installer remains a distinct artifact of its original selected
source; source-only documentation corrections do not qualify or rebuild it.

Earlier results remain historical evidence: 285 bounded cases passed before
four stale assertions were corrected; those four cases then passed on the
successor. This is not a single-head 289-case full-suite pass. Preserve the
canonical command's timeout, earlier incomplete-export failures and the native
symlink skip. This follow-up rechecks artifact identity and changed documentation;
it does not rerun the unchanged runtime suite or execute Setup on the owner's PC.
