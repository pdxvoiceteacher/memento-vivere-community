# Memento Vivere

**Keep long-running AI work on track without re-explaining it every time.**

[![Release: Windows x64 unsigned alpha](https://img.shields.io/badge/release-Windows%20x64%20unsigned%20alpha-orange)](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/tag/v0.8.0a1)
[![Application source license: MPL 2.0](https://img.shields.io/badge/application%20source-MPL--2.0-blue)](#licenses-and-notices)
[![Offline source checks](https://github.com/pdxvoiceteacher/memento-vivere-community/actions/workflows/public-preview.yml/badge.svg?branch=main&event=workflow_dispatch)](https://github.com/pdxvoiceteacher/memento-vivere-community/actions/workflows/public-preview.yml)

Memento Vivere is a local-first tool for bringing your approved instructions and sources back into an AI assistant’s working context. Keep project decisions, handoff notes, and references together. You choose the exact guidance, timing, and destination.

## See what stays under your control

**[Take the two-minute tour](docs/TWO_MINUTE_TOUR.md).** Save a volunteer handoff note and a source reference, then reopen the editor. See exactly what Memento kept and what is still off. The illustrated tour needs no install, account, or model; to try it yourself, start the editor using [Run from source](#run-from-source).

## Download and try it

| What you want | Download |
| --- | --- |
| Run the app | [Windows x64 Setup (unsigned alpha)](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/Memento-Vivere-Local-0.8.0a1-Windows-x64-Setup.exe) |
| Inspect or build the application | [Matching application source ZIP](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/Memento-Vivere-0.8.0a1-corresponding-source.zip) |
| Read setup, test scope, and limits | [Release notes](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/RELEASE_NOTES_0.8.0a1.md) |
| Verify downloads | [SHA-256 checksums](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/SHA256SUMS.txt) |

**Where’s the code?** Browse the [application entry point](memento.py), [local editor and delivery code](integrations/chatgpt/memento_events/), and [tests](tests/) in this repository. For the byte-exact source that accompanied the installer, use the attached **corresponding-source ZIP**, not GitHub’s automatically generated archive of the release tag.

Read the release notes before installing. Verify the installer against the checksum and don’t automatically bypass Windows security warnings. The checksum checks the download’s bytes, not publisher identity.

## Run from source

With Python 3.12 installed, open a terminal in this checkout. On Linux:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -I -B memento.py --state-dir "$HOME/memento-community-trial"
```

On Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -I -B memento.py --state-dir "$env:LOCALAPPDATA\MementoVivere-community-trial"
```

Open `http://127.0.0.1:8768/` on the same computer. Use a new trial state directory rather than your existing workspace. If the port is in use, pass a different one with `--port`. Keep the editor on loopback and stop it with Ctrl+C. Installing dependencies contacts your package index; starting the trial does not require a model or provider account.

## How it works

1. Open **Memento Vivere Local Preview** from the Windows Start menu. The control window opens the local editor.
2. Write the guidance you want to reuse and add relevant source references. Source-text reading requires separate approval.
3. Review the exact guidance and choose when and where it may go. Delivery starts off in a fresh workspace.
4. Check what arrived. A send, a model reply, and evidence that it used a source are different things.

This alpha’s direct local connection supports **[Ollama](https://ollama.com/)** with an already-running compatible model. That route needs no cloud account or API key. The app does not install Ollama or download a model. Other local runtimes are not verified for direct delivery. **Copy to DOT** lets you manually transfer guidance to another assistant. ChatGPT integration is a separate configuration; the installer does not connect or subscribe a ChatGPT workspace. Memento does not change model weights or guarantee recall.

## What’s verified

A fresh Linux x64/Python 3.12 smoke test of the matching source ZIP opened the editor over loopback, saved a synthetic draft, and reopened it after a restart with delivery off. This does not establish general Linux support. Standard-user tests on one Windows host exercised fresh installation, Start menu launch, reopening saved synthetic data, and separate upgrade and uninstall with workspace retention. No clean-VM or broad OS coverage is claimed. Reliable unattended reminder delivery has not been established. The [manual CI workflow](.github/workflows/public-preview.yml) covers offline source checks, not the Windows installer or real model delivery. See the release notes for installer test scope.

## Licenses and notices

The [matching application source ZIP](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/download/v0.8.0a1/Memento-Vivere-0.8.0a1-corresponding-source.zip) contains the controlling texts and attribution:

- **Memento application source:** MPL-2.0 within the scope in `LICENSE_SCOPE.md`; see [LICENSE](LICENSE), [license scope](LICENSE_SCOPE.md) and [NOTICE](NOTICE).
- **Third-party source:** see [third-party notices](THIRD_PARTY_NOTICES.md) and [Standard Webhooks license](provenance/STANDARDWEBHOOKS_LICENSE.txt).
- **Windows runtime and dependencies:** see `packaging/windows/THIRD_PARTY_RUNTIME_NOTICES.txt`, `RUST_COMPONENT_NOTICES.txt`, and the `rust-standard-library/` notices in that directory. These cover embedded Python and component terms (including PSF-2.0, MIT, BSD-3-Clause, Apache-2.0, applicable exceptions, and Unicode/IANA terms). Full runtime license texts also accompany the installed components.
- **Windows distribution:** see `packaging/windows/MICROSOFT_WINDOWS_RUNTIME_CONDITIONS.txt` and `packaging/windows/WINDOWS_DISTRIBUTION_TERMS.txt`. Third-party components are not relicensed under Memento’s MPL.

## Feedback and security

Use [Issues](https://github.com/pdxvoiceteacher/memento-vivere-community/issues) for non-sensitive feedback and [private security reporting](https://github.com/pdxvoiceteacher/memento-vivere-community/security/advisories) for potential vulnerabilities. Don’t post private notes, source records, or credentials in public issues.
