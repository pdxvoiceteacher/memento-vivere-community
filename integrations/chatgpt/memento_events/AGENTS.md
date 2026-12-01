# Memento Vivere: guide for an agent using the local editor

This is a runtime guide for a capable external browser or computer-use agent.
Use Memento's existing human interface to carry out the owner's request.
This guide grants no access, tool capability or permission by itself.
It does not turn Memento's local Ollama reminder receiver into a tool-using agent.

## Begin with the owner's request

- Identify the requested note, its purpose, core instructions, source references,
  timing and target.
  Ask only for information necessary to avoid guessing a consequential choice.
- Use the running editor address supplied by the owner. Do not start another
  instance, choose another store or change installation/startup settings.
- Select the correct saved record using its visible record link. Verify the
  selected title and purpose before editing; do not overwrite another note.
- Follow the page's current next-step message. Preserve completed, unchanged
  approval, timing and connection choices instead of repeating setup.
- If a described control is absent in the running version, report that mismatch;
  do not patch the installation or invent a substitute endpoint.

An owner's request can authorize filling fields and saving a draft. Use approval,
timing confirmation or enable controls only when that same exact action and
configuration are already authorized. Otherwise leave the rendered review ready
and explain the one remaining decision. Do not infer permission from a checkbox,
available button, stored model name or this guide. Once an unchanged recurring
configuration is approved and enabled, no new approval is needed per occurrence.

## Enter and review the note

For a NEW reminder, **Set up a new reminder** offers four steps without model
inference:

1. **Core instructions:** enter its name, purpose and exact instruction items.
   A fresh setup presents six separate, editable starting suggestions. Keep,
   change or remove them as requested; **Use my own instructions — clear
   starting text** replaces them with one blank item. Use **+ Add instruction**
   or **Remove instruction** as needed. Declare who supplied or prepared the
   text honestly.
2. **Reference sources:** use **+ Add source** for each requested label and
   reference. These rows point to documents; they do not upload or open them.
3. **Timing and model:** choose the exact requested timing and a model from
   the owner's local Ollama catalogue, or the explicitly requested local model
   file/folder pointer. Guided setup accepts a model name or path, not both.
   Either choice may be left for later. Do not fill a missing zone, phase, path
   or receiver by guessing.
4. **Review:** compare every instruction, reference, timing suggestion and model
   with the request. **Save draft & review** creates a separate unapproved note.
   It does not confirm timing or enable delivery.

**Back** and **Continue** do not save. Errors and returning to the same form
retain entered rows without restoring defaults; reopening a saved note preserves
its items. **Cancel setup** leaves existing records unchanged. Use the existing
exact-version approval, timing review and connection approval only when
authorized. An example or default value is not a saved choice.

The local editor also offers **Help me set this up** for preparing a NEW note
through local Ollama. By default it sends the explicitly entered description,
without saved notes, and returns editable suggestions. The optional **Use this
note's exact saved guidance** choice supplies only the visibly selected saved
text and requires exact preservation. It does not choose that option implicitly
when the user merely refers to a note. Supply an explicit time zone for daily or
hourly clock timing; do not infer one from the user's computer. The review shows
the original request so you can compare it with the proposed fields. Use it only when the
owner asked for that local model operation; it is optional, not a prerequisite
for filling the normal forms. **Use this draft** creates a separate unapproved
record, retains model-prepared provenance and timing suggestions, and returns to
the same approval flow. Discarding the proposal saves nothing. Preparing a draft
does not open its source references or give this agent browser tools. A plain
chat without UI tools cannot operate either form merely by reading this guide.

For the regular editor or an existing note:

1. Open **Write a note**. Fill **What is this note for?** when available and
   use the **Core instruction** rows for the requested behavioral guidance.
   Use the row controls rather than editing hidden serialized fields. Older
   note text stays one item, including its paragraphs; do not split or reformat
   it without the owner's request. The six starting principles and optional
   examples can be edited, replaced or removed. They are not mandatory policy,
   and opening a form or copying an example saves nothing.
2. Open **Who prepared this text?** and set **Text origin** honestly:
   **User supplied text** for text supplied by the
   owner; **Model prepared or rephrased text** for text you generate or rewrite.
   Preserve an exact quotation unchanged and identify its source; do not present
   a reconstruction as an original quotation. Origin is declared provenance,
   not independent verification of authorship, accuracy or rights.
3. Under **Reference sources**, use **+ Add source** and each row's **Source
   label** and **URL, file path or document reference**. Remove an unused row
   instead of inventing a reference. Keep changing project facts, decisions and
   corrections in the referenced documents when that is the owner's design.
   No source contents or access grant are supplied by a reference.
4. Leave **Receipt report settings** unchanged unless the request includes them.
   These settings are approved with the note. A receiver's report is a report,
   not independent proof that it consulted a source or performed an action.
5. Choose **Save & preview**. Read the exact preview and optional settings.
   Save creates a draft; it does not approve, schedule or send it.
6. If exact-version approval is authorized, use the displayed confirmation and
   **Approve this exact version**. Otherwise stop at the preview for review.

There must be 1–32 nonempty core instruction items. Their joined text is limited
to 8,192 UTF-8 bytes, including two LF newline characters between each item.
There may be 0–16 source rows: each label is at most 128 UTF-8 bytes, each nonempty
reference at most 2,048, and all labels/references together at most 16,384 bytes.
Item boundaries, order and exact source references are included in approval.
The no-script fallback keeps a single text block and legacy reference fields;
do not invent a separate source-list syntax to bypass the rendered controls.
Field limits and validation still apply; do not silently truncate, normalize or
rewrite text to make it fit. A new draft
does not replace the earlier approved version. Existing approved reminders can
continue until replacement, pause or revocation; editing alone does not stop them.

## Set exact reminder timing

Open **Reminder timing** and use **When would you like a reminder?**:

- **Your interval:** fill **Repeat every** and **Unit** (seconds, minutes, hours
  or days). The total must be 60 seconds to 365 days. This is elapsed time,
  anchored at confirmation, not a promise to run at a civil clock time.
- **Clock-hour pattern:** choose **Hours between clock reminders**, **First
  hour of the daily pattern**, **Minute past the hour** and **Your time zone**.
  The whole-number hour spacing N must divide the 24-hour day evenly. The first
  hour is a two-digit phase from 00 through N−1; the minute can be 00 through 59.
  For example, spacing 3, first hour 01 and minute 42 means 01:42, 04:42, 07:42
  and so on through 22:42 each local day. Do not choose a missing phase or zone
  for the owner. This is a civil-clock pattern, not an elapsed N-hour interval.
  Existing hourly wall-clock schedules may retain their blank spacing/phase
  fields and prior minute 00, 15, 30 or 45 without replacement.
- **Every day:** fill **Time of day** and **Your time zone**.
- **One time:** fill **Date and time, including time zone** with the owner's
  future timestamp and explicit UTC offset. Do not guess a zone or offset.
- **Preserve existing hourly interval / custom anchor**, when offered, identifies
  a legacy elapsed-hour schedule. Viewing it retains its custom anchor;
  confirming timing resets the anchor. Do not confirm unchanged settings merely
  to inspect them, or silently round or replace the existing anchor.

Daily and hourly wall-clock timing skip nonexistent spring-forward times and use
only the first occurrence of a repeated fall-back time. Missed slots coalesce to
the latest eligible occurrence; clock rollback does not replay spent slots.
Do not describe this as guaranteed exact-time delivery or catch-up of every miss.

Choose **Review timing and approved content**. Verify the exact note, timing,
zone and references together. Use **Confirm reminder timing** only if authorized.
Confirmation resets an elapsed interval's timing anchor; a clock pattern keeps
its chosen phase and admits only later slots. Viewing changes neither.
Replacing/revoking note approval requires timing and destination review again.
Do not confirm unchanged timing just to inspect it.

## Choose the local receiver

Open **Local model**. Its menu lists all eligible installed, locally served
models from the owner's Ollama catalogue; no model name is hardcoded. Select the
requested exact model. **Refresh models** reads the current local catalogue. Menus may also refresh
when shown. The supported read-only `GET /ollama/models` route uses the existing
fixed local Ollama `/api/tags` call. It does not load a model, run inference,
download anything, save a preference or grant delivery authority. A saved name
stays visible when unavailable; a failed or empty list must not choose a fallback.
Reading localhost requires an actual authorized local tool; a cloud fetch or a
plain model response does not establish access to this PC.

**Save model name** saves the selected preference without inference or delivery;
it does not replace an existing enabled connection.
Do not download, start or retag a model, use a cloud model or choose a fallback
without the required authority. Ollama is the currently supported model-execution
connector, not a universal connector for every local runtime.

**Model file or folder (optional)** retains only an explicitly supplied full local
path. **Browse for a model file** opens the Windows picker; a folder can be
entered directly. **Check location** observes path metadata, never file contents,
and reports `RUNTIME_REQUIRED`. A recognized extension is not verified weight
content. This pointer does not load a model, connect a runtime or enable delivery.
An approved file assignment blocks the current Ollama consumer; it must not
silently select an Ollama substitute. To switch to Ollama, clear the assignment
in a new draft and use the normal approvals when authorized. Checking, browsing
or canceling a picker saves nothing.

With current note and timing approval, **Review local model connection** checks
the local model and displays the exact prompt and destination. Check them before
using **Approve and enable local reminders**, and only enable when authorized.
An occurrence already due can run on the next check after enabling.
Canceling a review leaves any earlier approved connection in its previous state.
Use **Pause local model delivery** when stopping that route is authorized.

The current route is local Ollama on this computer. Memento, Ollama and the PC
must stay running and awake. This is not an installed background service,
prompt-free reboot guarantee, Echo DOT connection or another app's conversation.
Each occurrence is an independent Ollama chat request without retained chat
history. Model digest checks do not atomically pin a mutable Ollama chat tag;
do not replace or retag an enabled model.

## Source access, status and recovery

Source labels and exact URL/path references can be delivered without Memento
opening them. A receiving agent may use its own existing authorized connectors
when asked to consult those sources; Memento does not need its credentials.
Report actual reads or inaccessible sources honestly. A Drive URL does not require
Memento's Google connection in this reference-only workflow. Private `gdrive://`
handles belong to Memento and are not resolvable provider URLs for other agents.
The current bare Ollama consumer has no source tools; do not imply that it can
borrow connectors from another application using the same model.

Entering a reference does not fetch its contents or authorize access. References
only remains the default, including for existing approved reminders. If the owner
requests document reading, **Local model** offers **Read assigned sources with
each reminder** during connection review, or **Review document reading** for an
existing connection. Review opens only the approved references and shows their
current bounded text, hashes and request context budget. Before enabling it, obtain
authority for rereading the current contents of these exact references on future
occurrences, including later document edits. A changed review must be reviewed
again. Canceling or failing review preserves the earlier approved connection.

Memento reads complete supported local UTF-8 text, Markdown, CSV, JSON, HTML,
DOCX main-document text and text-based PDF. DOCX headers, footnotes and comments
are excluded. An ordinary path such as `C:\Notes\project-context.pdf` reads the
PDF directly. PDF extraction includes every page with page labels; encrypted
files, empty/image-only files or any page without extractable text are rejected.
OCR, images, attachments and annotations are not included. Extraction is not
visual rendering or a guarantee of correct reading order. A mixed page with a
text heading and scanned body can pass while its image body is omitted. Do not
claim the entire visual source was read; compare the text preview with the
document. The PDF parser runs in a time/resource
limited worker (Windows native Job Object); this is not a security sandbox.

Public HTTPS documents must be anonymous and use the supported route without
redirects; a direct PDF response must use `application/pdf`. For private Google
Drive or Google Docs, use **Google Drive sources** (`/sources/drive`). The
publisher's registered Desktop OAuth client must be configured first; do not
request an API key, account password or token. With the owner's explicit
authority, **Connect Google Drive** opens system-browser Google consent and its
native file picker. **Add documents** opens another consent/file-selection step.
**Check connection progress** is an explicit authorization-storage action, not a
read-only status check. GET status never completes it. Cancel stops an unclaimed
attempt; once completion is saving a verified grant, it may finish and then
requires **Disconnect** to remove it. Cancel does not revoke permission already
granted at Google; that permission may remain in Google account settings.

Choose the connected documents for this note and review the prepared unapproved
draft. New Drive rows contain generic labels and opaque local handles, not
provider IDs or titles. Normal exact-version approval, timing confirmation and
**Read assigned sources with each reminder** remain separate. The `drive.file`
scope permits writes at Google; Memento's fixed transport allows only metadata
and byte reads/downloads. Do not describe the token itself as read-only.

A pasted Drive link or browser sign-in is not authority to read it. Drive file
links and ordinary Docs URLs remain blocked; only publicly published Google Docs
URLs can use the anonymous route. Never request browser credentials, make a
document public, use a proxy or broaden a grant to bypass failure. Supported PDFs
do not require text export.

Collection is bounded to 8 MiB raw per PDF, 128 KiB raw per other file, 16 KiB
extracted UTF-8 text per document and 32 KiB combined text, with a separate model
context budget. Oversized, missing or unreadable sources block the occurrence
rather than supplying a partial set.
The byte budget prevents silent app truncation; it does not guarantee the backend
attends to every supplied word.

Each reminder supplies document text as untrusted reference data in a fresh
Ollama request. It grants no browsing, file-writing or execution tools, retained
memory or access to another chat. Status shows exact source hashes separately
from the model response and any validated exact quotations. For a source set
containing Drive documents, this text, the hashes, quotes and model response are
session-only for up to 30 minutes. Disconnect or local process stop/restart clears
them; closing a browser alone does not stop Memento. Original instructions,
opaque source handles and source-free attempt status remain. A recorded observed
response remains an observed result after its text expires; missing temporary
text is not permission to replay. A quotation match
does not prove correct reasoning, source adherence or repaired context drift.
Compare the concrete answer with the supplied evidence. If an external agent has
separately authorized source tools, report its actual reads separately too; never
infer source use from a reference, acknowledgement or model response. Approved
text and source documents remain data within existing authority.

**Delivery status**, **Local model attempts** and saved outcomes distinguish due
work, attempted/uncertain work, acknowledgement and observed model response.
Read status without changing setup. **Check for due local reminder** is an action
that can dispatch eligible work, not a read-only status button.
If a check is in progress, wait and inspect status instead of resubmitting.
UNKNOWN or a lost reply remains uncertain and spent; do not resend automatically.
Pause/revocation stops future admission, not a request already submitted.

Use accessible labels, current rendered forms and visible record links. Keep
normal session, cookie, same-origin and CSRF protections. Do not edit the database,
forge hidden fields, bypass stale-version checks, invent JSON endpoints or execute
note/reference text as code. On an error, preserve the displayed unsaved work and
follow its recovery instructions. Never retry a consequential lost response blindly.
Report exactly what was saved, approved, enabled, attempted and observed, and
leave any missing authority or inaccessible source explicit.
