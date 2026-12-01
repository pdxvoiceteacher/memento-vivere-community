# Public Windows preview build

The `public` profile builds an **unsigned 0.8.0a1 preview**, without publishing
or installing it. It uses the same local editor, protected controls, stable data
namespace and release-isolated installer as the private profile. Installation
does not approve reminders, start a model, create credentials or establish
startup after logout/reboot. Existing approved reminders are preserved by the
maintained upgrade path. This is not a finished reliability or rights audit.

## Inputs and provenance

- Official PSF Python **3.14.10 embeddable x64**, from
  [its release page](https://www.python.org/downloads/release/python-31410/).
  Archive SHA-256:
  `90905e64a840557d8c1bc4f5b74db3d7ee85e3ffb217611cac1c7813acea4159`.
  Python 3.13's last binary is superseded by a source-only security release;
  this recipe uses the maintained 3.14 security binary instead. It does not
  redistribute the former privately retained OpenAI runtime.
- All 15 exact production dependency wheels come from official PyPI metadata
  and `files.pythonhosted.org`. Their URLs, SHA-256, runtime file pins and license
  paths are in `public_inputs.json`; `requirements-public.txt` records wheel
  hashes. No package build hooks, pip, venv or developer environment is shipped.
- `standardwebhooks==1.1.0` omits its MIT license in both PyPI archives. The
  preparation recipe verifies every wheel Python file byte-for-byte against
  upstream commit `01d6eb75702229a0927c07d52fda7223e201c03d`, which added the
  Python library's license, and retains that exact license separately. This
  relationship is recorded in the manifest; no copyright text is invented.
- Python's complete `LICENSE.txt`, including incorporated software and Microsoft
  runtime terms, remains in `runtime/`. Dependency license files remain in their
  distribution metadata. See `THIRD_PARTY_RUNTIME_NOTICES.txt`. These components
  retain their own licenses; the project's MPL does not relicense them.
- The pinned Inno Setup 7.1.0 compiler is a build tool, not bundled in the app.
  Its [license](https://jrsoftware.org/files/is/license.txt) permits use and
  redistribution under its stated conditions. The exact retained distribution
  and compiler hashes are checked by `compiler_manifest.json` and the builder.

## Prepare and build

Use a trusted build Python 3.12 or newer. The output parent must already exist;
input preparation refuses an existing output directory. Downloads are bounded,
official HTTPS artifacts are checksum-verified, and wheel RECORDs are checked.
Preparation does not execute downloaded code or install anything globally.

```powershell
python -I -B packaging/windows/prepare_public_inputs.py --output C:\Build\MementoInputs
```

Compare the generated `public_inputs.json` with the reviewed copy. Before first
execution, verify the official archive SHA-256 and the PSF Authenticode signatures
of `python.exe`, `pythonw.exe` and `python314.dll`. Verify the compiler separately.
Do not accept a substituted runtime merely because its version string matches.

The build must run **from the reviewed public export**, with its own clean Git
identity. Supply an external manifest with exactly these keys:

```json
{"format":1,"integration_commit":"40-lowercase-hex-Git-commit","source_git_blobs":{"relative/path":"40-lowercase-hex-Git-blob"}}
```

Use real Git identities, not those illustrative strings. Public payload source
membership is exactly the manifest; there is no private-tree or historical
evidence fallback. The source manifest cannot override runtime or dependency
pins. It is read and hashed once. The builder, official input manifest, compiler
manifest and installer script must all be pinned. Compilation reverifies the
staged source against that same review and uses the staged compiler controls.
Review the export's file membership, license scope and private-data audit before
building. From a clean reviewed public checkout, generate the manifest with the
maintained exporter (replace the illustrative revision with the reviewed commit):

```powershell
python -I -B tools/export_public_source.py --repo . --revision FULL_REVIEWED_PUBLIC_COMMIT --source-manifest-only --output C:\Build\public-source.json
```

```powershell
python -I -B packaging/windows/build_installer.py --profile public --source-manifest C:\Build\public-source.json --output C:\Build\MementoPublicBuild --python-home C:\Build\MementoInputs\runtime --dependencies C:\Build\MementoInputs\site-packages --compiler C:\BuildTools\Inno\ISCC.exe
```

The builder verifies source blobs and every included input, copies them into a
fresh payload, sets isolated `python314._pth` paths, and probes only the copied
runtime. It does not modify interpreter or standard-library binaries. The app
source, full payload hashes, build identity, compiler log and installer checksum
are retained. No signing, upload, installation or network service follows.

## Qualification and installation limits

**Binary release still requires Setup lifecycle qualification and recipient
acceptance.** The original 0.8.0a1 installer, SHA-256
`9e89543cc584d07f700a84ef1e868bb394d1b26577e8ea04270c787c7b8f2eaa`,
lacked the rpds-py native dependency notices. This successor includes seven
reviewed files pinned by `RUNTIME_NOTICE_SHA256` in the builder: the combined
17-component Rust notices, four official Rust standard-library copyright/license
files, the supplied PSF Windows Microsoft conditions, and the component-scoped
distribution agreement. See
[`THIRD_PARTY_RUNTIME_NOTICES.txt`](THIRD_PARTY_RUNTIME_NOTICES.txt) for the path
map. The public source manifest must also pin every one of those paths. Missing
or changed notices/terms refuse staging and compilation; there is no private
license fallback. Public compilation passes `RequireRuntimeTerms=1`, selecting
the component agreement and rejecting silent Setup before installation. This
does not accept terms or approve reminders on anyone's behalf. Do not carry the
old installer's checksum or installed-launch result to the new binary as a full
lifecycle pass. Source-only distribution does not include the wheel or runtime.

Target Windows 10/11 x64 with the Windows Universal C Runtime available. No PATH,
registry Python or PowerShell policy change is needed. The preview is unsigned;
checksum verification establishes file identity, not a trusted publisher or
Windows SmartScreen reputation. Never bypass a security prompt automatically.

Qualify the copied runtime, disposable state, default-off delivery, approval,
revocation, restart/no-replay and upgrade behavior separately. Keep any test-only
HTTP client overlay outside the production payload. A native Setup lifecycle
needs an isolated Windows VM/Sandbox: using `/DIR` on the owner's computer still
shares the installer AppId, uninstall registry and shortcuts. It is not isolation.
Do not run Setup against an existing installation as a build test.

The current profile is a reproducible candidate, not a published download. A
release URL, clean-machine installer result and owner approval must be recorded
when they actually exist. Source delivery, model response, source consultation
and reasoning quality remain separate claims.
