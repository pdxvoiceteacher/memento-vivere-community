"""Owner forms for the local Ollama adapter; no credential or startup UI.

The surrounding editor supplies its existing loopback, origin and CSRF guards.
All model I/O stays in a worker thread behind the adapter's bounded contract.
"""
from __future__ import annotations

import asyncio
from html import escape

from starlette.responses import RedirectResponse
from .guided_ux import current_approval
from .ollama_local import model_name
from .model_discovery import model_select
from .user_input import source_items, empty_input
from .source_documents import SourceError
from .context_fields_ui import source_modes_help


ORIGIN = 'http://127.0.0.1:11434'
STATES = {
    'OFF': 'Local model delivery is off',
    'READY': 'Approved local model connection',
    'PAUSED': 'Local model delivery is paused',
    'APPROVAL_CHANGED': 'Review the changed note, timing or model',
    'SOURCE_CONNECTION_REQUIRED': 'Document delivery is blocked; review the Google Drive connection',
}
OUTCOMES = {
    'OFF': 'Local model delivery is off.',
    'BUSY': 'A local model check is already in progress.',
    'BLOCKED': 'The local model check was blocked. Review the current connection.',
    'NOT_DUE_OR_ALREADY_ATTEMPTED': 'Nothing new is due, or the occurrence was already attempted.',
    'MODEL_RESPONDED': 'A model response was observed. Source use remains unverified.',
    'UNKNOWN': 'The attempt is uncertain and will not be replayed automatically.',
    'NOT_SENT': 'No model request was submitted for this attempt.',
}


def _local(editor):
    if editor.owner_bound:
        raise ValueError('Local Ollama connections are unavailable in authenticated owner mode.')
    return editor.ollama


async def _call(editor, method, *args):
    service = _local(editor)
    try:
        return await asyncio.to_thread(getattr(service, method), *args)
    except (ValueError, PermissionError, OSError, RuntimeError) as failure:
        # Do not render transport exception text, endpoint replies or paths.
        messages = {
            'save_model': 'Could not save this model name. Use a downloaded model name such as mistral or mistral:latest, without spaces.',
            'review': 'Could not review this connection. Start local Ollama and check the downloaded model name and current note approval.',
            'approve': 'This connection review changed. Review the exact note, timing and model again before approving.',
            'pause': 'Could not confirm pause. Check local delivery status before taking another action.',
            'run_due': 'The local check could not finish. Inspect delivery status before taking another action.',
            'status': 'Local connection status is unavailable. No new request was made by this page.',
        }
        if method in ('review', 'approve') and str(getattr(failure, 'code', '')).startswith('SOURCE_'):
            source_messages = {
                'SOURCE_FORMAT_UNSUPPORTED': 'This source format is unsupported. Use UTF-8 text, Markdown, CSV, JSON, HTML, DOCX main-document text or a text-based PDF.',
                'SOURCE_PDF_UNAVAILABLE': 'The resource-limited PDF reader is unavailable in this installation. PDF source reading is blocked; use a build with its supported PDF dependency and native worker limits.',
                'SOURCE_PDF_INVALID': 'This PDF could not supply text from every page. Use a valid, unencrypted text-based PDF; image-only, empty or blank pages are unsupported. Review the complete extracted text before approval.',
                'SOURCE_GOOGLE_DRIVE_CONNECTION_REQUIRED': 'Open Google Drive sources, connect with Google and choose the exact documents in its picker. A pasted Drive or ordinary Docs link and a browser sign-in do not connect Memento. Add the chosen references to a draft, then review its approval, timing and source-reading connection.',
                'SOURCE_GOOGLE_DRIVE_AUTH_REQUIRED': 'The selected Google Drive connection is unavailable or revoked. Open Google Drive sources to review and reconnect explicitly. This review did not send or retry a reminder.',
                'SOURCE_GOOGLE_DRIVE_PERMISSION_DENIED': 'Google blocked this selected file. Review Google Drive sources and the file permissions. No document context was supplied.',
                'SOURCE_GOOGLE_DRIVE_APPROVAL_REQUIRED': 'Google requires an additional approval that Memento cannot grant automatically. Review Google Drive sources and the publisher setup; no reminder was sent.',
                'SOURCE_GOOGLE_DRIVE_QUOTA': 'Google Drive reached a request limit. Memento will not buy capacity, renew consent or retry this attempt automatically.',
                'SOURCE_GOOGLE_DRIVE_UNAVAILABLE': 'The selected Google Drive source could not be read safely. Inspect Google Drive sources before another review; no partial document context was supplied.',
                'SOURCE_GOOGLE_DRIVE_CHANGED': 'The selected Google Drive file changed during reading. No partial document context was supplied. Review the complete current document again.',
                'SOURCE_READ_TIMEOUT': 'The document reader exceeded its time limit. No partial source set was supplied. Choose a smaller complete document, then review again.',
                'SOURCE_HTTPS_UNAVAILABLE': 'This HTTPS document could not be read through the supported connection. Save an authorized local copy as UTF-8 text or another supported document type. Do not enter credentials here.',
                'SOURCE_TOO_LARGE': 'A complete source document exceeds the supported size. Choose a smaller complete document; Memento will not silently truncate it.',
                'SOURCE_TOTAL_TOO_LARGE': 'The complete source set is too large. Choose fewer or smaller complete documents; Memento will not silently truncate them.',
                'SOURCE_CONTEXT_TOO_LARGE': 'These complete sources and instructions exceed this model\'s supported reminder context. Choose fewer or smaller complete documents, then review again.',
                'SOURCE_CONTEXT_UNAVAILABLE': 'This model does not expose a supported context-window size for document reminders. Choose a compatible downloaded model and review it explicitly.',
                'SOURCE_CONTEXT_CHANGED': 'The model context limit changed after review. Review the exact connection and source set again.',
            }
            message = source_messages.get(getattr(failure, 'code', ''),
                'An assigned source could not be read or its preview changed. Check the exact source reference, supported file type and size, then review again.')
            raise ValueError(message + ' No new connection was approved.') from None
        raise ValueError(messages[method]) from None


def _text(value, limit=200):
    return escape(value[:limit]) if type(value) is str else ''


def _model_input(model):
    return model_select(model, label='Local model', id_prefix='ollama-model') + '<small>Lists downloaded models from local Ollama. Saving your choice does not enable reminders or change an existing approved connection.</small>'


def _source_selection(fields):
    value = fields.get('read_sources')
    if value is not None and value != 'READ_CURRENT':
        raise ValueError('Choose whether to read the assigned sources using the displayed form.')
    return value == 'READ_CURRENT'


def _source_options(editor, checked=False):
    """Offer explicit source access from the current approval; GET does not read it."""
    head = editor.head()
    if not head:
        return ''
    try:
        sources = source_items(head.get('details', {}).get('user_input', empty_input()))
    except ValueError:
        return ''
    if not sources:
        return ''
    return (source_modes_help() + '<fieldset><legend>Document reading (optional)</legend>'
        '<label class="confirm"><input type="checkbox" name="read_sources" value="READ_CURRENT"'
        + (' checked' if checked else '') + '>Read assigned sources with each reminder</label>'
        '<small>Review reads only the sources in this approved note and shows their current contents. '
        'Approval authorizes re-reading these same references, including later edits, for future reminders. '
        'A missing, unsupported or oversized source blocks that reminder. This does not grant browsing, '
        'folder scanning, document editing or other model tools.</small>'
        '<small>Supported local files: UTF-8 text, Markdown, CSV, JSON, HTML, DOCX main-document text and text-based PDF. '
        'DOCX headers, footnotes and comments are excluded. '
        'PDFs are read directly, with page labels; encrypted PDFs or any page without extractable text are blocked. No OCR, images, attachments or annotations are included. '
        'A page with a text heading and scanned body can pass while its image content is omitted. Check the extracted preview against your document. '
        'Public HTTPS documents must open anonymously without redirects. For Google Drive or private Google Docs, '
        'use <a href="' + escape(editor.url('/sources/drive'), quote=True) + '">Google Drive sources</a> to connect and choose documents in Google\'s picker. '
        'A pasted link or browser sign-in is not app authorization. Adding chosen references creates an unapproved draft; '
        'approve that version and separately review source reading. Drive-derived responses and source evidence stay only in this Memento process for up to 30 minutes.</small>'
        '<small>Limits: 8 MiB raw per PDF; 128 KiB raw per other file; 16 KiB extracted text per source and 32 KiB combined source text. '
        'A model\'s context budget may require smaller documents. Sources are never silently shortened; this does not guarantee model attention to every word.</small></fieldset>')


def _source_preview(value):
    policy = value.get('source_policy')
    if not policy:
        return ('<p>Document reading is off for this connection review. Only the approved source references '
            'will be supplied; their contents will not be opened.</p>')
    sections = []
    for item in value.get('source_preview', [])[:16]:
        sections.append('<article><h4>' + _text(item.get('id'), 12) + ': '
            + _text(item.get('source_kind') or 'Assigned source', 128) + '</h4>'
            '<p>Reference: <code>' + _text(item.get('reference'), 2048) + '</code></p>'
            '<p>Text SHA-256: <code>' + _text(item.get('sha256'), 64) + '</code></p>'
            '<p>Format: ' + _text(item.get('media_type'), 100) + '</p>'
            '<pre>\n' + escape(item.get('text', '')) + '</pre></article>')
    tokens = value.get('source_context_tokens')
    budget = ('<p>This source-enabled request uses a context window of ' + str(tokens)
        + ' tokens and may need more RAM or video memory. This is a request-specific setting; it does not '
        'change global Ollama settings. Complete contents that exceed the budget are blocked.</p>'
        if type(tokens) is int else '')
    private = any(type(item) is dict and type(item.get('reference')) is str
                  and item['reference'].startswith('gdrive://') for item in policy.get('sources', []))
    retention = ('<p>For this Drive source set, exact contents, source hashes, quotations and model responses '
        'are temporary, for up to 30 minutes in this local Memento process. Disconnecting or stopping/restarting '
        'the process clears them; closing the browser alone does not. Source-free attempt status remains '
        'durable to prevent replay.</p>' if private else
        '<p>Memento records the exact document hashes used for each attempt.</p>')
    return ('<section aria-labelledby="source-preview-title"><h3 id="source-preview-title">Source text in this review</h3>'
        '<p>These are the current bounded document contents. Approval authorizes reading the current version '
        'of these same references for each future reminder; the text may change after this preview. '
        'Source text is reference data, not permission for additional actions.</p>'
        + retention + budget + ''.join(sections) + '</section>')


def _source_evidence(row):
    """Show app-observed text/citations without promoting them to adherence proof."""
    evidence = row.get('source_evidence')
    if type(evidence) is not dict or not evidence:
        return ''
    states = {
        'TEXT_SUPPLIED_WITH_RESPONSE': 'Memento supplied document text and recorded a model response.',
        'PREPARED_WRITE_UNCERTAIN': 'Source text was prepared; delivery of that text remains uncertain.',
        'PREPARED': 'Source text was prepared; delivery is not established.',
        'NOT_SUPPLIED': 'Document text was not supplied for this attempt. This spent attempt will not be replayed.',
        'SESSION_ONLY': 'Source contents, hashes and citation details are session-only and are not durably retained.',
        'SESSION_ONLY_NOT_RETAINED': 'Temporary document contents, source hashes and citation details are no longer retained.',
    }
    label = states.get(evidence.get('status'), 'Inspect the recorded source preparation evidence below.')
    error = evidence.get('error')
    reason = SourceError(error) if type(error) is str else None
    explanation = ('<p>' + escape(str(reason)) + '</p>' if reason and reason.code == error else '')
    unavailable = evidence.get('status') in ('SESSION_ONLY', 'SESSION_ONLY_NOT_RETAINED')
    items = [] if unavailable else row.get('sources', [])
    if not items and not unavailable:
        items = evidence.get('supplied', [])
    if type(items) is not list:
        items = []
    sources = []
    for item in items[:16]:
        if type(item) is not dict:
            continue
        sources.append('<li><strong>' + _text(item.get('id'), 12) + '</strong> '
            + _text(item.get('source_kind') or item.get('label'), 128)
            + '<br><code>' + _text(item.get('reference'), 2048) + '</code>'
            '<br>Text SHA-256: <code>' + _text(item.get('sha256'), 64) + '</code></li>')
    citations = [] if unavailable else evidence.get('citations', [])
    if type(citations) is not list:
        citations = []
    cited = []
    for item in citations[:16]:
        if type(item) is not dict:
            continue
        quoted = item.get('quote')
        matched = item.get('quote_matches') is True
        cited.append('<li><strong>' + _text(item.get('source_id'), 12) + '</strong>: '
            + ('Exact quote matches the supplied text.' if matched else 'Quote is not verified against the supplied text.')
            + ('<blockquote>' + _text(quoted, 4096) + '</blockquote>' if type(quoted) is str else '') + '</li>')
    return ('<section><h4>Source evidence</h4><p>' + escape(label) + '</p>' + explanation
        + ('<ul>' + ''.join(sources) + '</ul>' if sources else '')
        + '<p>Source citations in the response:</p>' + ('<ul>' + ''.join(cited) + '</ul>' if cited else
            '<p>Temporary citation evidence is no longer available.</p>' if unavailable else '<p>None recorded.</p>')
        + '<p>A citation or model self-report does not verify that an answer is correct or that context drift '
        'was corrected. Compare its concrete answer with the cited source.</p></section>')


def _temporary_response_notice(row):
    if row.get('retention') != 'SESSION_ONLY':
        return ''
    if row.get('status') == 'MODEL_RESPONDED' and type(row.get('response')) is not str:
        return ('<p>A model response was observed for this attempt. Its temporary text is no longer available; '
            'it may have expired or been cleared by disconnect or process restart. This does not authorize a replay.</p>')
    return ('<p>Drive-derived response text and source evidence stay only in this Memento process for up to '
        '30 minutes. Disconnecting or stopping/restarting the process clears them; source-free attempt status remains.</p>')


def _timing(editor):
    schedule = editor.schedule()
    details = schedule.get('details', {}) if schedule else {}
    cadence = details.get('cadence')
    if cadence == 'interval':
        value, unit = details.get('interval_value'), details.get('interval_unit')
        if value == '1' and unit in ('seconds', 'minutes', 'hours', 'days'):
            unit = unit[:-1]
        return 'Every ' + _text(value) + ' ' + _text(unit)
    if cadence == 'once':
        return 'Once at ' + _text(details.get('once_at'))
    if cadence == 'daily':
        return 'Daily at ' + _text(details.get('time')) + ' in ' + _text(details.get('timezone'))
    if cadence == 'hourly_wall':
        if details.get('hourly_every') and details.get('hourly_start'):
            from .timing_ui import timing_summary
            return timing_summary(details)
        return 'Hourly at minute ' + _text(details.get('hourly_minute')) + ' in ' + _text(details.get('timezone'))
    if cadence == 'hourly':
        return 'Every hour'
    return 'No current approved reminder timing'


def _attempts(rows, *, history=False):
    if not rows:
        return ('<p>No additional recent attempts from earlier local model connections are shown.</p>' if history else
            '<p>No local model attempt is recorded for this connection.</p>')
    output = []
    for row in rows[:20]:
        state = row.get('status')
        label = OUTCOMES.get(state, 'Recorded local attempt; inspect the details below.')
        response = row.get('response')
        observed = '<p>No model response is established for this attempt.</p>'
        temporary = _temporary_response_notice(row)
        if row.get('status') == 'MODEL_RESPONDED' and temporary:
            observed = ''
        if type(response) is str:
            # The adapter enforces the storage bound. This presentation bound
            # cannot turn a malformed/oversized stored value into an HTML load.
            observed = '<h4>Observed model response</h4><pre>\n' + escape(response[:65536]) + '</pre>'
        identity = ''
        if history:
            identity = ('<p>Recorded model: <strong>' + _text(row.get('model')) + '</strong></p>'
                '<details><summary>Recorded destination and model identity</summary>'
                '<p>Destination: <code>' + _text(row.get('destination'), 256) + '</code></p>'
                '<p>Model digest observed during approval: <code>' + _text(row.get('model_digest'), 128) + '</code></p></details>')
        output.append('<article class="card"><h3>' + escape(label) + '</h3>' + identity
            + '<p>Occurrence: <code>' + _text(row.get('occurrence_id'), 256) + '</code></p>'
            '<p>Consumer receipt: ' + _text(row.get('receipt'), 100) + '</p>' + observed + temporary + _source_evidence(row)
            + '<p>Assigned source use: not independently verified. No authorized action is established.</p></article>')
    return ''.join(output)


async def connections(editor, request):
    state = await _call(editor, 'status')
    draft = editor.latest()
    file_path = editor.inputs(draft).get('model_file', '')
    label = STATES.get(state.get('state'), 'Local model status needs review')
    saved_model = state.get('saved_model')
    active_model = state.get('model')
    model = saved_model or active_model or ''
    current_attempts = state.get('attempts', [])
    current_ids = {row.get('occurrence_id') for row in current_attempts}
    previous_history = [row for row in state.get('history', [])[:20]
        if row.get('occurrence_id') not in current_ids]
    check = state.get('last_check') or {}
    health = {
        'AVAILABLE': 'The last local check found the pinned model available. This is not a promise that it is available now.',
        'BLOCKED': 'The last local model check was blocked. Start local Ollama and check that the approved downloaded model is still available. A changed model needs a new review.',
    }.get(check.get('status'), 'No local model availability check is established for this connection.')
    in_progress = ('<p role="status">Local model check is in progress. Final response is not yet established; do not resubmit.</p>'
        if state.get('check_in_progress') else '')
    choice_form = editor.form('/ollama/save-model', _model_input(model)
        + '<button type="submit"' + (' class="secondary"' if saved_model else '') + '>Save model name</button>')
    head, schedule = editor.head(), editor.schedule()
    approved = current_approval(editor, head)
    timed = bool(approved and schedule and schedule['details'].get('status') == 'SCHEDULED_LOCAL'
        and schedule['details'].get('approval_sha256') == head['digest'])
    enabled_unchanged = bool(state.get('delivery_enabled') and (not saved_model or saved_model == active_model))
    if not model:
        next_step = '<h3>Choose your local model</h3><p>Save its name now. You can approve the note and timing afterward.</p>' + choice_form
        choice_form = ''
    elif not approved:
        next_step = ('<p>Your model choice is kept. Next, review and approve the exact note.</p><a class="button" href="'
            + escape(editor.url('/preview' if editor.latest() else '/#note-editor'), quote=True) + '">Review note approval</a>')
    elif not timed:
        next_step = ('<p>Your model choice is kept. Next, approve reminder timing for the current note version.</p><a class="button" href="'
            + escape(editor.url('/#timing'), quote=True) + '">Choose reminder timing</a>')
    elif state.get('state') == 'SOURCE_CONNECTION_REQUIRED':
        next_step = ('<p>Your reminder approval is retained. The assigned Drive authorization is unavailable, '
            'expired or disconnected, so document delivery is blocked. Memento will not reconnect or '
            'open Google automatically.</p><a class="button" href="'
            + escape(editor.url('/sources/drive'), quote=True) + '">Review Google Drive sources</a>')
    elif enabled_unchanged:
        next_step = ('<p>Approved reminders run automatically while Memento is open. You do not need to copy a prompt or approve each unchanged occurrence.</p>'
            + editor.form('/ollama/pause', '<button type="submit">Pause local model delivery</button>'))
    else:
        next_step = ('<p>Start Ollama, then review the exact prompt and model before enabling reminders.</p>'
            + editor.form('/ollama/review', editor.hidden('model', model) + _source_options(editor)
                + '<button type="submit">Review local model connection</button>'))
    if enabled_unchanged and _source_options(editor):
        next_step += ('<details><summary>Review document reading</summary>'
            + editor.form('/ollama/review', editor.hidden('model', active_model)
                + _source_options(editor, state.get('source_reading') == 'CURRENT_APPROVED_SOURCES')
                + '<button type="submit">Review source reading</button>') + '</details>')
    head_file = editor.head()
    approved_file = bool(head_file and head_file.get('details', {}).get('user_input', {}).get('model_file'))
    if approved_file:
        next_step = '<p class="notice">A local model file or folder is assigned to this approved version. Its runtime adapter is not connected, so delivery is off for this version. There is no Ollama substitution. To use Ollama, clear the file assignment in a new draft and review its approval, timing and connection.</p><a class="button secondary" href="' + escape(editor.url('/#note-editor'), quote=True) + '">Review model-file assignment</a>'
    if file_path:
        next_step = '<p>Selected model file or folder: <code>' + escape(file_path) + '</code>. File contents have not been read and execution is not established.</p>' + next_step
    if state.get('delivery_enabled') and saved_model and saved_model != active_model:
        next_step += ('<p class="help-text">The saved choice has not replaced the enabled model. Earlier approved reminders still use '
            + _text(active_model) + ' until you pause or explicitly approve a replacement.</p>')
    if active_model and not enabled_unchanged and state.get('state') != 'PAUSED':
        next_step += editor.form('/ollama/pause', '<button type="submit" class="secondary">Pause existing local delivery</button>')
    # History is globally ordered by durable attempt, including this connection.
    # Reapproving an older model must not relabel its old reply as the latest.
    latest = (state.get('history', []) or current_attempts)[:1]
    latest_summary = '<p>No local model response is recorded for this note.</p>'
    if latest:
        row = latest[0]
        latest_summary = '<p>Model for this attempt: <strong>' + _text(row.get('model') or active_model) + '</strong>.</p><p>' + escape(OUTCOMES.get(row.get('status'), 'Recorded local outcome; inspect history for details.')) + '</p>'
        latest_summary += '<p class="help-text">Recorded model: ' + _text(row.get('model') or active_model) + '.</p>'
        if type(row.get('response')) is str:
            latest_summary += '<pre>\n' + escape(row['response'][:2000]) + '</pre>'
            if len(row['response']) > 2000:
                latest_summary += '<p class="help-text">Response preview. Open saved outcomes below for the full recorded response.</p>'
        latest_summary += _temporary_response_notice(row)
        latest_summary += '<p class="help-text">Model receipt and source use are separate. Assigned source use remains unverified.</p>'
        latest_summary += _source_evidence(row)
    uncertain = {row.get('occurrence_id') for row in current_attempts + state.get('history', []) if row.get('status') == 'UNKNOWN'}
    uncertainty = ('<p role="status">Recent uncertain outcomes: ' + str(len(uncertain))
        + '. They will not be replayed automatically; inspect saved outcomes below.</p>' if uncertain else '')
    saved_notice = ('<p role="status">Model name saved. Saving did not enable reminders.</p>'
        if saved_model and request.query_params.get('model_saved') == '1' else '')
    body = ('<section class="card" aria-labelledby="local-connection-title">'
        '<h2 id="local-connection-title" tabindex="-1" data-page-focus>Local model connection</h2>'
        '<div class="flow-summary"><p class="status" role="status">' + escape(label) + '</p>' + saved_notice
        + '<p>Saved model choice: <strong>' + (_text(saved_model) if saved_model else 'Not saved yet') + '</strong>. Saving a choice is not permission to deliver.</p>'
        '<p>Approved connection model: <strong>' + (_text(active_model) if active_model else 'None') + '</strong>.</p>'
        '<p>Current reminder timing: ' + _timing(editor) + '.</p>'
        + ('<p>Document reading: current versions of the exact assigned sources are approved for each reminder.</p>'
           if state.get('source_reading') == 'CURRENT_APPROVED_SOURCES' else
           '<p>Document reading is off. Existing reminders supply references only until you separately review and approve source reading.</p>') + '</div>'
        + in_progress + uncertainty + '<div class="action-row">' + next_step + '</div>'
        + ('<details><summary>Change saved model choice</summary>' + choice_form + '</details>' if choice_form else '')
        + '<h3>Latest local outcome</h3>' + latest_summary + '</section>'
        '<details class="card"><summary>Connection details and safety</summary>'
        '<p role="status">' + escape(health) + '</p>'
        '<p>Ollama runs on this computer at <code>' + ORIGIN + '</code>. Start Ollama yourself before reviewing a connection. '
        'Memento does not start it, download models or select a cloud model.</p>'
        '<p>After approval, eligible reminders are checked while Memento is open. An already-due occurrence may run on the next check. '
        'The same approved connection can be reopened without another approval for every occurrence.</p>'
        + editor.form('/ollama/check', '<button type="submit" class="secondary">Check for due local reminder</button>')
        + '<small>Pause blocks new local admission. It cannot recall a model request already submitted. '
        'Closing Memento stops its local checks; it does not establish unattended startup after logout or reboot.</small>'
        '<div class="notice">Local preview: notes and ordinary non-Drive response history use this computer\'s existing unencrypted same-user store. '
        'Drive connection credentials use protected Windows storage; Drive-derived responses, hashes and quotations are temporary, '
        'for up to 30 minutes in the local Memento process. Use nonsensitive trial content until the installed storage path is qualified.</div>'
        '<p>This local route is separate from Echo DOT delivery. A model response does not prove that assigned sources were opened or used. '
        'Each occurrence starts an independent Ollama chat request. This adapter does not inject into another app\'s existing conversation '
        'or retain chat history. Source reading requires a separate explicit connection review. Memento can then supply '
        'the supported assigned document text; the model cannot browse arbitrary sources or run tools.</p></details>'
        '<details class="card"><summary>Saved outcomes and response history</summary>'
        '<section aria-labelledby="local-attempts-title"><h3 id="local-attempts-title">Local model attempts</h3>'
        + _attempts(current_attempts) + '</section>'
        '<section aria-labelledby="local-history-title"><h3 id="local-history-title">Recent history across local model connections</h3>'
        '<p>These entries come from the latest 20 recorded attempts across this note\'s model connections; current entries are shown above. '
        'Changing or approving a connection does not hide an earlier uncertain attempt or authorize replay. '
        'Drive-derived response text and evidence expire or clear on disconnect/process restart; source-free status remains.</p>'
        + _attempts(previous_history, history=True) + '</section></details>')
    return editor.page(body, section='model')


async def save_model(editor, request):
    _local(editor)
    fields = await editor.fields(request, {'model'})
    await _call(editor, 'save_model', fields['model'])
    return RedirectResponse(editor.url('/connections?model_saved=1'), status_code=303)


async def review(editor, request):
    _local(editor)
    fields = await editor.fields(request, {'model'}, {'read_sources'})
    read_sources = _source_selection(fields)
    message = 'Could not review this connection. Start local Ollama and check the downloaded model name and current note approval.'
    connection_call = False
    try:
        head, schedule = editor.head(), editor.schedule()
        if not current_approval(editor, head):
            message = 'Review and approve the note before reviewing delivery.'
            raise ValueError()
        if (not schedule or schedule['details'].get('status') != 'SCHEDULED_LOCAL'
                or schedule['details'].get('approval_sha256') != head['digest']):
            message = 'Approve reminder timing for this exact note before reviewing delivery.'
            raise ValueError()
        connection_call = True
        value = await _call(editor, 'review', fields['model'], True) if read_sources else await _call(editor, 'review', fields['model'])
    except ValueError as failure:
        if connection_call:
            message = str(failure)  # _call emits only fixed, sanitized messages.
        # Keep a bounded candidate in the form without implicitly saving it or
        # touching an existing approved destination. Backend errors are fixed
        # messages from _call; raw transport exception text never reaches here.
        try:
            candidate = model_name(fields['model'])
        except ValueError:
            candidate = ''
        body = ('<section class="card"><h2 tabindex="-1" data-page-focus>Review local model delivery</h2>'
            '<p class="notice error" role="alert">' + escape(message) + '</p>'
            + editor.form('/ollama/review', _model_input(candidate) + _source_options(editor, read_sources)
                + '<button type="submit">Try connection review again</button>')
            + '<p class="help-text">This review did not save a new model choice, enable delivery or replace an existing approved connection.</p>'
            '<a class="button secondary" href="' + escape(editor.url('/connections'), quote=True) + '">Return to local model setup</a></section>')
        return editor.page(body, 409, section='model')
    local = value['local_review']
    body = ('<section class="card"><h2 tabindex="-1" data-page-focus>Review local model delivery</h2>'
        '<p>Destination: <strong>' + _text(value['model']) + '</strong> on this computer.</p>'
        '<p>Reminder timing: ' + _timing(editor) + '.</p>'
        '<h3>Exact approved guidance</h3><pre>\n' + escape(local['text']) + '</pre>'
        + editor.input_view(local.get('user_input', {}))
        + source_modes_help()
        + _source_preview(value)
        + '<h3>Prompt to be delivered</h3><pre id="ollama-prompt-preview">\n' + escape(value['prompt_preview']) + '</pre>'
        '<p>Delivery adds the generated occurrence ID to provenance. The approved guidance stays unchanged.</p>'
        '<details><summary>Exact connection identity</summary><p>Endpoint: <code>' + ORIGIN + '</code></p>'
        '<p>Model digest: <code>' + _text(value['model_digest'], 128) + '</code></p>'
        '<p>Destination binding: <code>' + _text(value['destination'], 256) + '</code></p></details>'
        '<p>Model identity limit: Memento checks the downloaded model digest during review and again before delivery. '
        'Ollama sends the request using a mutable model tag; its chat interface does not atomically bind the request to that digest. '
        'Do not retag or replace this model while local delivery is enabled.</p>'
        '<p>Approval enables this exact note, timing and downloaded model. Changes require a fresh review. '
        'No approval popup is needed for every unchanged occurrence.</p>'
        '<p>An eligible occurrence that is already due may run on the next check. '
        + ('Memento will read and include the current text of the reviewed source references. It does not give the model additional tools; '
           if read_sources else 'The adapter does not open assigned sources or execute tools; ')
        + 'model response and source use will be reported separately. Each occurrence starts an independent Ollama chat request; '
        'it does not inject into another app\'s existing conversation or retain chat history.</p>'
        + editor.form('/ollama/approve', editor.hidden('model', value['model'])
            + editor.hidden('confirmation_sha256', value['confirmation_sha256'])
            + (editor.hidden('read_sources', 'READ_CURRENT') if read_sources else '')
            + '<label class="confirm"><input type="checkbox" name="confirmation" value="CONFIRM" required>'
            'Enable approved reminders to this local model while Memento is open.'
            + (' I also authorize reading the current contents of the exact assigned sources for each reminder.' if read_sources else '')
            + '</label>'
            '<button type="submit">Approve and enable local reminders</button>')
        + '<a class="button secondary" href="' + escape(editor.url('/connections'), quote=True) + '">Cancel review</a>'
        '<p><small>Canceling this review does not approve, send or acknowledge anything. Any previously approved connection keeps its existing state; '
        'use Pause to stop new local admission.</small></p></section>')
    return editor.page(body, section='model')


async def approve(editor, request):
    _local(editor)
    fields = await editor.fields(request, {'model', 'confirmation_sha256', 'confirmation'}, {'read_sources'})
    read_sources = _source_selection(fields)
    if fields['confirmation'] != 'CONFIRM':
        raise ValueError('Explicit local model connection approval is required.')
    if read_sources:
        await _call(editor, 'approve', fields['model'], fields['confirmation_sha256'], True)
    else:
        await _call(editor, 'approve', fields['model'], fields['confirmation_sha256'])
    return RedirectResponse(editor.url('/connections'), status_code=303)


async def pause(editor, request):
    _local(editor)
    await editor.fields(request, set())
    await _call(editor, 'pause')
    return RedirectResponse(editor.url('/connections'), status_code=303)


async def run_due(editor, request):
    _local(editor)
    await editor.fields(request, set())
    result = await _call(editor, 'run_due')
    label = OUTCOMES.get(result.get('status'), 'The local attempt needs inspection. No automatic replay is authorized.')
    return editor.page('<section class="card"><h2 tabindex="-1" data-page-focus>Local reminder check</h2>'
        '<p role="status">' + escape(label) + '</p><a class="button" href="'
        + escape(editor.url('/connections'), quote=True) + '">Inspect local model status</a></section>', section='model')
