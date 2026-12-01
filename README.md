<!-- Export template: map this file to README.md at the public source root. -->
# Memento Vivere: local guidance and reminders

Memento keeps user-approved core instructions, source references and reminder
timing together. It helps an assistant recover relevant context and check a
concrete assumption against assigned sources. Stable core instructions describe
how to work; source documents carry changing knowledge, decisions and corrections.
Delivery does not create model memory or prove understanding or adherence.

This is a **source preview**, prepared for the community repository. Read the
[release review](docs/PUBLIC_RELEASE_REVIEW.md) and [license scope](LICENSE_SCOPE.md).
There is no public installer supplied by this tree. Existing private executable
artifacts have not completed isolated Windows installation qualification.
The source [rights and disclosure checklist](docs/SOURCE_RIGHTS_REVIEW.md)
and [private vulnerability-reporting instructions](SECURITY.md) are included.
This source-only candidate supplies no installer or automatic cloud connection.

## Start locally

Use Python 3.12 with pip/venv, Git and a local browser. Obtain a reviewed source
checkout and record `git rev-parse HEAD` before running it. Use a fresh directory
and virtual environment; preserve an existing Memento installation and its data.

Windows PowerShell, with the Python launcher installed:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -I -B memento.py --state-dir "$env:LOCALAPPDATA\MementoVivere-preview-demo"
```

On a qualified POSIX system:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -I -B memento.py --state-dir "$HOME/memento-preview-demo"
```

Dependency installation contacts your configured package source. No environment
activation or PowerShell policy change is needed. The state-directory parent
must already exist. Windows local-editor custody tests do not establish native
SID/ACL protection; start with nonsensitive trial text. No macOS qualification
or automatic startup after login/reboot is claimed.

Type `http://127.0.0.1:8768/` directly into a browser on the same computer. If that
port is occupied, choose a free port with `--port` and use the displayed address.
Keep the editor on loopback; do not expose it through a proxy or tunnel. Stop
the source process with Ctrl+C. Reuse the same state path to reopen saved work.

## Set up one reminder

1. Choose **Set up a new reminder**. Enter stable core instructions and add each
   source as a label plus its exact URL or full local file path. The six starting
   instructions are editable suggestions; change or remove them if desired.
2. Preview the exact note and approve that version. Choose supported timing,
   its time zone and the next occurrence, then confirm.
3. Start your already-installed local Ollama backend and select a downloaded
   local model in **Local model**. Memento does not install a backend or model.
4. Review the exact note, timing, model and optional source-reading policy before
   approving the connection. Saving or preparing a draft leaves delivery off.
5. Inspect delivery status and the observed response. Pause to block new local
   admissions. A submitted or uncertain request cannot be recalled or replayed
   automatically.

An unchanged enabled recurring reminder needs no approval for each occurrence.
The PC must remain awake with Memento and its selected backend running. Closing
only the browser may leave the process running. No background service, scheduled
startup or guarantee of exact arrival time is supplied. Each Ollama reminder is
a fresh request, not an insertion into another application's conversation.

## Who opens a source?

- **References only is the default.** A capable receiving agent can use its own
  authorized tools to open the exact reference. Memento needs no provider login
  just to pass a URL. Direct Ollama requests have no source-reading tools and
  cannot borrow connectors from another application using the same model.
- **Include document text is optional.** Choose **Read assigned sources with each
  reminder**, inspect the extracted text and approve that policy. Memento reads
  supported ordinary local documents or anonymous public HTTPS documents within
  its limits. The optional Memento Google connection is separate and remains
  unqualified for real account acceptance/read/renewal; it is not automatic.
- **Original attachments are not implemented by the direct Ollama connection.**
  PDF/DOCX support extracts bounded text, omitting images, layout and other
  unsupported material. A model name does not establish file-upload capability.

The current-read policy allows the contents at those exact references to change
between reminders; it does not pin an immutable document version. Changing the
approved note, references, timing or model requires the applicable new review.
Missing sources, changes during acquisition, inaccessible, unsupported or
oversized sources block the attempt rather than silently supplying a partial
set. Inspect errors before changing anything. Exact quotations can be checked,
but useful reasoning and context correction still require review. A manual copy
or callback acceptance does not establish automatic delivery or assistant receipt.

## Using Memento with ChatGPT

The local editor can prepare an exact approved prompt for **Copy to DOT**. Paste
it into the intended conversation yourself; copying or dismissing the prompt does
not mark delivery or receipt. A receiving assistant may open named sources with
its own authorized tools. Memento cannot lend it a connector or make an
inaccessible source readable.

A completed private one-shot Events qualification on November 16, 2026 reached
the intended existing Echo conversation and produced a matching conversation
receipt. HTTP callback completion was recorded separately. That successful trial
is revoked and must not be replayed. It does not qualify a new subscription,
unattended recurring cloud delivery or source use. This local source preview does
not install the private Site, a ChatGPT plugin or a host-issued subscription.
Do not enter a broad Site credential into the local app to bridge that gap.

For context refresh, inspect three separate results: did the intended assistant
receive the occurrence, did it actually open the assigned source, and did its
answer use that source to check or correct a concrete assumption? Receipt alone
does not establish either later result.

## Data, integration and contribution

The retained qualification uses bounded source tests with simulated owner
authority, models, providers and callbacks; selected Windows/PDF process effects
were native. Historical results span revisions and are not one current-head
full-suite pass. This documentation-only community candidate changes no Python
code. No new live inference, Google connection or ChatGPT delivery was qualified
for this release. The separate completed Echo one-shot above remains successful.

The local workspace retains notes, versions, approvals, schedules and attempt
history. It is not encrypted by Memento. Read [PRIVACY.md](PRIVACY.md) before
using private instructions or sources. The local pull interface is available to
integrators, but no universal agent adapter or verified cloud route is supplied
by this preview. No ChatGPT account or API key is required for the local workflow.

Agents helping a user should read [AGENTS.md](AGENTS.md) and have actual
authorized local tools. Developers should read [CONTRIBUTING.md](CONTRIBUTING.md).
Report vulnerabilities through [SECURITY.md](SECURITY.md). Project material and
imports retain [LICENSE](LICENSE), [LICENSE_SCOPE.md](LICENSE_SCOPE.md),
[NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); no blanket
rights or production clearance is asserted.
