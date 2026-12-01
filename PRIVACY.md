# Data and privacy in the local preview

This describes the maintained local app, not every possible external receiver or
hosted integration. Memento preserves your approved guidance and timing so it
can present them to an authorized receiver. It does not create model memory or
prove that the receiver used a source correctly. Try nonsensitive content first.

## What stays on this computer

The workspace contains a SQLite database and supporting custody files. Saved
notes, earlier versions, source labels and references, approvals, schedules,
model choices, attempts and receipts are local records. Ordinary local-model
responses and local/public-source hashes and quotations can remain in history.
Source URLs and paths themselves may reveal private information.

The workspace is **not encrypted by Memento**. Do not describe it as an encrypted
vault. OS access controls, disk encryption, backups and other same-user software
affect its protection. Windows local-editor test custody is not the authenticated
native host's SID/ACL guarantee. A passing source test does not qualify every PC.

A source installation uses the state directory you select. The Windows preview
defaults to `%LOCALAPPDATA%\MementoVivere-local`; source/demo launchers may use a
separate demo directory. Check which workspace you are opening. App uninstall
retains user state; removing approval or pausing does not erase earlier records,
responses, copied text or backups. The journal preserves history rather than
offering a selective secure-erasure function. Do not edit a live database or
delete files to repair an uncertain delivery.

## When data leaves Memento

| Action | Data sent or read | Boundary |
| --- | --- | --- |
| Save or preview a note | Local workspace and browser | Does not itself send to a model or open sources. |
| Direct local-model reminder | Approved guidance, provenance and references; extracted text only when separately approved | Fixed loopback Ollama API. Each request is fresh, without another app's chat or tools. |
| Local source reading | Exact approved local document paths | Bounded supported file text; no recursive source discovery or implicit file attachment. |
| Anonymous HTTPS source reading | Requested URL, network metadata and downloaded bytes | Public TLS endpoints only under the maintained reader; no browser cookies or login reuse. |
| Manual copy | Prepared prompt, references and any user-selected copied text | Your clipboard and the receiving application; Memento cannot recall the copy. |
| External receiving agent | Approved reminder and exact references through its separately authorized route | That host needs its own tools and account access; Memento does not inherit its credentials. |

The local app's editor disables HTTP access logging. This is not a claim that
the browser, OS, DNS service, Ollama, a receiving application or an optional cloud
provider keeps no logs. Their storage and retention are separate. Installing
Python dependencies also contacts the package sources configured on your PC.

The normal local workflow needs no ChatGPT account or Site token. A local model
name does not establish the privacy or capabilities of a separate agent host.
The maintained Ollama connection checks for local model execution; it is not a
guarantee about every backend or other program on the computer.

## Optional Google connection

Entering a Google document URL as a reference needs no Memento Google sign-in.
Connecting Memento itself is a separate consent and selected-file operation.
Real account acceptance, document reading and renewal remain unqualified for
this preview; no account is connected automatically by installing it.

The candidate stores its publisher configuration, refresh grants and selected
file-ID mappings in Windows Credential Manager, bound to the current Windows
SID and workspace namespace with device-local persistence. It has no plaintext
fallback or automatic credential prompt. Temporary access tokens stay in the
process. This does not isolate secrets from hostile same-user software or
administrators, establish service startup, or qualify real logout/reboot recovery.

The requested `drive.file` scope can permit Google file writes. Memento's
transport only implements the selected read operations; that filtering does not
make the underlying provider grant read-only. No account-email identity scope is
requested. An existing browser or another assistant's Google connection does
not authorize this app.

Fetched Google metadata, content-derived hashes, quotations and model responses
are session-only, bounded to at most 30 minutes. Process stop/restart or
Disconnect clears the temporary cache; closing only the browser does not.
Original user instructions, opaque `gdrive://` handles and source-free attempt
status remain durable to preserve history and prevent replay. Provider IDs stay
in the protected active-grant mapping rather than the note.

Disconnect first blocks local use, then removes grants/mappings and requests
provider revocation. Cleanup or the remote reply can fail or remain uncertain.
It does not erase provider logs, backups or an already-submitted model request.
Provider revocation can affect other grants in the same project. Stopping the
app is not the same operation as disconnecting a stored grant.

Uninstall does not run Disconnect or revoke Google consent. Saved Windows
Credential Manager entries can remain after program files are removed, along
with the separate local workspace. If you want to remove a connection, use and
verify Disconnect before uninstalling; report an uncertain revocation as
uncertain. Uninstall is not a secure-erasure or provider-revocation operation.

## Sharing diagnostics

Do not publish your workspace, source documents, browser session, callback URL,
clipboard contents, provider IDs or credential-store entries. Use disposable
records and fake credentials in reports. Follow [SECURITY.md](SECURITY.md) for
private findings and [CONTRIBUTING.md](CONTRIBUTING.md) for sanitized evidence.
There is no claim here of legal compliance, remote erasure or universal privacy.
