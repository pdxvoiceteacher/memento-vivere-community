"""Owner controls for the selected-file Drive source connection.

The local editor supplies loopback, same-origin and CSRF protections. This UI
does not own OAuth, credential storage, source acquisition or note approval.
"""
from __future__ import annotations

import json
import asyncio
from html import escape
import re

from starlette.responses import PlainTextResponse, RedirectResponse

from .user_input import core_items, source_items, validate_input


SCOPE = 'https://www.googleapis.com/auth/drive.file'
STATES = {
    'APP_NOT_CONFIGURED': 'Google Drive is not configured in this installation',
    'DISCONNECTED': 'Google Drive is disconnected',
    'CONNECTED': 'Selected Google Drive documents are connected',
    'PENDING': 'Finish connecting in your browser',
    'RECONNECT_REQUIRED': 'Google Drive needs a new connection',
    'CREDENTIALS_UNAVAILABLE': 'This Windows user cannot open the saved connection',
}
AUTH_PHASES = {
    'WAITING': ('Finish connecting in your browser',
        'Finish Google sign-in, consent and document selection in the window that opened. '
        'Return here to verify and save the connection.'),
    'CLAIMED': ('Google authorization is being checked',
        'Memento is checking the browser reply. Do not reload its callback address or start another sign-in.'),
    'READY': ('Google browser step finished; verify the connection',
        'Check the result below to verify the selected documents and save the protected connection.'),
    'EXPIRED': ('Google connection attempt expired',
        'The ten-minute connection window ended. Its temporary callback no longer accepts this attempt. '
        'Close this attempt below, then explicitly start a new connection. Do not reload the old Google tab.'),
    'DENIED': ('Google connection was not authorized',
        'Google sign-in or document selection was declined. Close this attempt before deciding whether to connect again.'),
    'FAILED': ('Google connection could not finish',
        'This attempt cannot complete. Close it below before starting another connection. '
        'No sign-in or document request will be retried automatically.'),
    'UNKNOWN': ('Google connection outcome is uncertain',
        'The authorization reply was lost or could not be confirmed. This attempt will not be replayed. '
        'Closing it does not revoke permission that Google may already have granted.'),
    'CANCELLED': ('Google connection attempt was canceled',
        'This attempt cannot save a connection. Close it below; a new connection requires your explicit action.'),
    'TAKEN': ('Google connection result was already collected',
        'Do not collect it again. Close this attempt and inspect the saved connection status before another action.'),
}
AUTH_REASONS = {
    'DRIVE_AUTH_EXPIRED': 'The original connection deadline elapsed.',
    'DRIVE_AUTH_DENIED': 'Google authorization was declined.',
    'DRIVE_AUTH_CANCELLED': 'Local adoption of this attempt was canceled.',
    'DRIVE_AUTH_LISTENER_UNAVAILABLE': 'The temporary local sign-in listener stopped unexpectedly.',
    'DRIVE_AUTH_UNAVAILABLE': 'The local sign-in window or listener could not be opened.',
    'DRIVE_AUTH_INVALID_CALLBACK': 'The browser reply did not match the required selected-file format.',
    'DRIVE_AUTH_SCOPE_REJECTED': 'The returned permission did not match selected-file access.',
    'DRIVE_AUTH_TOKEN_REJECTED': 'Google did not return the required authorization tokens.',
    'DRIVE_AUTH_CLIENT_REJECTED': 'Google rejected this publisher app configuration. Check the registered client configuration; do not enter an account password or create another key to guess a fix.',
    'DRIVE_AUTH_GRANT_REJECTED': 'Google rejected the one-use authorization code. This attempt is spent and will not be exchanged again.',
    'DRIVE_AUTH_REQUEST_REJECTED': 'Google rejected the authorization request. The publisher connection needs investigation before another sign-in.',
    'DRIVE_AUTH_ACCESS_REJECTED': 'Google refused authorization for this token exchange. No connection was saved.',
    'DRIVE_AUTH_OFFLINE_ACCESS_MISSING': 'Google returned no refresh token for reconnecting without another sign-in. Memento did not save a temporary-only connection.',
    'DRIVE_AUTH_TOKEN_INVALID': 'The returned token format or lifetime did not satisfy the supported connection contract. No token details are shown or saved.',
    'DRIVE_AUTH_EXCHANGE_UNKNOWN': 'The token-exchange reply could not be confirmed; it will not be retried.',
    'DRIVE_AUTH_RESULT_ALREADY_TAKEN': 'The one-use result has already been collected.',
}


def _pending_view(pending):
    """Render only finite local diagnostics, never provider text or OAuth URLs."""
    phase = pending.get('state')
    if type(phase) is not str or phase not in AUTH_PHASES:
        phase = None
    title, message = AUTH_PHASES.get(phase, ('Google connection status needs attention',
        'The result is unavailable. No action was retried. Close this attempt and inspect connection status.'))
    details = '<p>' + message + ' No reminder is enabled by connecting.</p>'
    seconds = pending.get('expires_in')
    if phase in {'WAITING', 'CLAIMED', 'READY'} and type(seconds) is int and 0 <= seconds <= 600:
        minutes, remainder = divmod(seconds, 60)
        duration = (str(minutes) + (' minute ' if minutes == 1 else ' minutes ')
            + str(remainder) + (' second' if remainder == 1 else ' seconds'))
        details += ('<p>Time remaining when this page loaded: ' + duration
            + '. This connection window lasts ten minutes and is not renewed automatically.</p>')
    reason = pending.get('error')
    if type(reason) is not str or reason not in AUTH_REASONS:
        reason = None
    port = pending.get('callback_port')
    diagnostic = ('<p>' + AUTH_REASONS[reason] + ' Reference: <code>' + reason + '</code>.</p>') if reason else ''
    if type(port) is int and 1 <= port <= 65535:
        diagnostic += ('<p>Temporary Google callback address: <code>127.0.0.1:' + str(port)
            + '</code>. This is separate from the Memento editor address.</p>')
    if diagnostic:
        details += '<details><summary>Connection details</summary>' + diagnostic + '</details>'
    return title, details, phase in {'WAITING', 'CLAIMED', 'READY'}
RETENTION = ('<p>Drive document text, model responses, quotations and source hashes are temporary: '
    'they stay only in this Memento session for up to 30 minutes. Stopping or restarting the local '
    'Memento process, or disconnecting, clears them. Closing the browser alone does not stop Memento. '
    'Your original instructions and opaque source references remain. '
    'Source-free attempt status stays recorded so uncertain work cannot replay.</p>')
PERMISSION = ('<p>Google\'s selected-files permission (<code>drive.file</code>) includes creating, '
    'changing and deleting files. The underlying Google credential is not read-only. Memento uses '
    'only its supported read/download operations for the files you select; it does not expose '
    'Google tools or credentials to your model.</p>')


def _documents(state):
    documents = state.get('documents', [])
    if type(documents) is not list or len(documents) > 64:
        raise ValueError('The connected document list is unavailable. Check connection status.')
    result, seen = [], set()
    for value in documents:
        if (type(value) is not dict or value.get('source_kind') != 'Google Drive document'
                or type(value.get('reference')) is not str
                or not re.fullmatch(r'gdrive://[a-f0-9]{32}', value['reference'])
                or value['reference'] in seen):
            raise ValueError('The connected document list changed. Review it again.')
        seen.add(value['reference'])
        title = value.get('title')
        result.append({'source_kind': 'Google Drive document', 'reference': value['reference'],
            'title': title if type(title) is str and len(title.encode('utf-8')) <= 1024 else ''})
    return result


def _selection_name(document):
    return 'source_' + document['reference'].removeprefix('gdrive://')


class DriveUI:
    """Thin forms over the manager and the unchanged native draft consumer."""
    def __init__(self, manager):
        self.manager = manager

    @staticmethod
    def _local(editor):
        if editor.owner_bound:
            return False
        return True

    async def _call(self, method, *args):
        try:
            return await asyncio.to_thread(getattr(self.manager, method), *args)
        except (ValueError, PermissionError, OSError, RuntimeError):
            # Never render OAuth replies, credential errors, codes or URLs.
            raise ValueError('The Drive action did not complete. Inspect connection status before trying again.') from None

    async def _status(self):
        state = await self._call('status')
        if (type(state) is not dict or state.get('state') not in STATES
                or state.get('scope') != SCOPE or state.get('retention') != 'SESSION_ONLY'):
            raise ValueError('The Drive connection status is unavailable. No action was retried.')
        _documents(state)
        return state

    def _consent(self, editor, *, add=False):
        label = 'Add documents' if add else 'Connect Google Drive'
        return (PERMISSION + RETENTION
            + '<p>The next step opens Google in your system browser, then its file picker. '
            'Choose exact documents. Adding documents opens another Google consent and file-selection '
            'step; unchanged reminders do not prompt for consent each time.</p>'
            '<p>Memento stores this connection in protected Windows credential storage for this '
            'Windows user so it can reconnect without asking you for a key. Connecting does not '
            'approve a note, change timing or enable reminders.</p>'
            + editor.form('/sources/drive/connect',
                '<label class="confirm"><input type="checkbox" name="confirmation" '
                'value="CONNECT_SELECTED_FILES" required>I authorize this selected-file connection, '
                'the protected credential storage and temporary response retention described above.</label>'
                '<button type="submit">' + label + '</button>'))

    async def home(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        state = await self._status()
        kind = 'PENDING' if state.get('pending') else state['state']
        pending = state.get('pending')
        pending_view = None
        if kind == 'PENDING':
            if type(pending) is not dict or type(pending.get('attempt_id')) is not str:
                raise ValueError('The pending connection is unavailable. Inspect current status.')
            pending_view = _pending_view(pending)
        body = ('<section class="card"><h2 tabindex="-1" data-page-focus>Google Drive sources</h2>'
            '<p>Connect documents you want your local model to consult when checking context drift. '
            'Your notes and existing reminders stay unchanged.</p>'
            '<p><strong>This connection is optional.</strong> Use it when Memento should read private Drive documents '
            'and supply their text. If your receiving assistant already has Drive tools, '
            '<a href="' + escape(editor.url('/'), quote=True) + '">add the source label and exact document URL to your note</a> '
            'instead. Passing that location needs no Memento Google sign-in; the assistant must use its own authorized access.</p>'
            '<p class="status" role="status">'
            + escape(pending_view[0] if pending_view else STATES[kind]) + '</p>')
        if kind == 'APP_NOT_CONFIGURED':
            body += ('<p>Next: this Memento installation needs its publisher\'s Google Desktop OAuth '
                'client configuration. This is application configuration, not your API key or Google '
                'password. No Google account connection can start until it is configured.</p>'
                '<button type="button" disabled>Connect Google Drive</button>'
                '<details><summary>App publisher setup</summary>'
                '<p>For the app publisher: register a Google Desktop OAuth client marked for '
                'AI-agent use, then configure this Memento workspace once. End users connect by '
                'signing into Google; they do not need an API key. Creating the Google app or '
                'changing its services requires separate authority.</p>'
                '<p>This stores the publisher configuration in protected Windows credential '
                'storage for this Windows user. It does not connect an account or approve '
                'document access. An existing client cannot be silently replaced.</p>'
                + editor.form('/sources/drive/configure',
                    '<label>Desktop OAuth client ID<input name="client_id" required maxlength="280" '
                    'autocomplete="off" spellcheck="false" placeholder="Registered Desktop client ID ending in .apps.googleusercontent.com"></label>'
                    '<label>Desktop client secret (if supplied by Google)<input name="client_secret" '
                    'type="password" maxlength="8192" autocomplete="new-password" spellcheck="false" '
                    'placeholder="Publisher client configuration only"></label>'
                    '<small>Do not enter a Google password, access token, refresh token or API key. '
                    'This field is never redisplayed after submission.</small>'
                    '<label class="confirm"><input type="checkbox" name="confirmation" '
                    'value="CONFIGURE_DESKTOP_CLIENT" required>Store this publisher client '
                    'configuration in protected storage for this workspace.</label>'
                    '<button type="submit">Save publisher configuration</button>') + '</details>')
        elif kind == 'PENDING':
            body += (pending_view[1]
                + '<p>Cancel stops a browser attempt that has not been claimed. Once Check connection '
                'progress has begun saving verified authorization, that storage may finish. Use '
                'Disconnect after it finishes to remove the saved connection. Cancel stops local '
                'adoption; it does not revoke permission already granted at Google. That permission '
                'may remain in your Google account settings.</p>')
            if pending_view[2]:
                body += editor.form('/sources/drive/complete', editor.hidden('attempt_id', pending['attempt_id'])
                    + '<button type="submit">Check connection progress</button>')
            label = 'Cancel this connection attempt' if pending_view[2] else 'Close this attempt'
            body += (editor.form('/sources/drive/cancel', editor.hidden('attempt_id', pending['attempt_id'])
                    + '<button type="submit" class="secondary">' + label + '</button>')
                + '<p><a href="' + escape(editor.url('/sources/drive'), quote=True)
                + '">Refresh connection status</a></p>')
        else:
            if kind in ('RECONNECT_REQUIRED', 'CREDENTIALS_UNAVAILABLE'):
                body += ('<p>Unavailable source connections are blocked. Previously valid approved connections '
                    'may continue. Review and reconnect when ready; Memento '
                    'will not open a sign-in window from a reminder or retry a spent occurrence.</p>')
            docs = _documents(state)
            if docs:
                body += '<h3>Connected documents</h3><ul>'
                for number, document in enumerate(docs, 1):
                    body += ('<li><strong>' + escape(document['title'] or 'Connected document ' + str(number))
                        + '</strong><br><code>' + escape(document['reference']) + '</code></li>')
                body += ('</ul><p>Document titles are temporary previews. Only opaque local references '
                    'are added to your notes.</p><a class="button" href="'
                    + escape(editor.url('/sources/drive/review'), quote=True)
                    + '">Choose sources for this note</a>')
            body += self._consent(editor, add=bool(docs))
            if kind != 'DISCONNECTED' or docs:
                body += ('<details><summary>Disconnect Google Drive</summary><p>Disconnect blocks new '
                    'local Drive reads and clears protected connection credentials and temporary '
                    'Drive-derived results. Your original notes, source files and spent-attempt '
                    'records remain. It cannot recall a request already submitted. Memento also requests '
                    'Google token revocation, which can affect other clients or grants in the same '
                    'Google project. Provider revocation may take time or remain uncertain; local '
                    'disconnect is not proof of remote erasure.</p>'
                    + editor.form('/sources/drive/disconnect',
                        '<label class="confirm"><input type="checkbox" name="confirmation" '
                        'value="DISCONNECT" required>Disconnect and clear this local Drive connection '
                        'and its temporary results.</label><button type="submit" class="secondary">'
                        'Disconnect Google Drive</button>') + '</details>')
        if state.get('error'):
            body += ('<p class="notice" role="status">The last Drive action did not complete cleanly. '
                'Existing notes are preserved. Review the status above; no failed action was '
                'automatically retried.</p>')
        body += ('<p><a href="' + escape(editor.url('/'), quote=True) + '">Return to your note</a></p></section>')
        return editor.page(body, section='sources')

    async def connect(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        fields = await editor.fields(request, {'confirmation'})
        if fields['confirmation'] != 'CONNECT_SELECTED_FILES':
            raise ValueError('Explicit selected-file connection confirmation is required.')
        state = await self._status()
        if state['state'] in ('APP_NOT_CONFIGURED', 'PENDING') or state.get('pending'):
            raise ValueError('Complete the displayed connection prerequisite before starting another attempt.')
        await self._call('begin')
        return RedirectResponse(editor.url('/sources/drive'), status_code=303)

    async def configure(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        fields = await editor.fields(request, {'client_id', 'confirmation'}, {'client_secret'})
        if fields['confirmation'] != 'CONFIGURE_DESKTOP_CLIENT':
            raise ValueError('Explicit publisher configuration confirmation is required.')
        state = await self._status()
        if state['state'] != 'APP_NOT_CONFIGURED':
            raise ValueError('This workspace already has publisher configuration. It was not replaced.')
        await self._call('configure_client', fields['client_id'], fields.get('client_secret') or None)
        return RedirectResponse(editor.url('/sources/drive'), status_code=303)

    async def complete(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        fields = await editor.fields(request, {'attempt_id'})
        finished = await self._call('collect_result', fields['attempt_id'])
        if type(finished) is not bool:
            raise ValueError('The connection result is uncertain. Inspect status without repeating sign-in.')
        destination = '/sources/drive/review' if finished else '/sources/drive'
        return RedirectResponse(editor.url(destination), status_code=303)

    async def cancel(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        fields = await editor.fields(request, {'attempt_id'})
        await self._call('cancel', fields['attempt_id'])
        return RedirectResponse(editor.url('/sources/drive'), status_code=303)

    async def disconnect(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        fields = await editor.fields(request, {'confirmation'})
        if fields['confirmation'] != 'DISCONNECT':
            raise ValueError('Explicit disconnection confirmation is required.')
        await self._call('disconnect')
        return RedirectResponse(editor.url('/sources/drive'), status_code=303)

    async def review(self, editor, request):
        if not self._local(editor):
            return PlainTextResponse('Not available.', status_code=404)
        state = await self._status()
        if state['state'] != 'CONNECTED':
            raise ValueError('Connect selected Drive documents before adding source references.')
        documents = _documents(state)
        body = ('<section class="card"><h2 tabindex="-1" data-page-focus>Choose sources for this note</h2>'
            '<p>Choose which connected documents to add. This prepares a draft; note approval, '
            'timing and source-reading permission remain separate.</p>')
        if request.method == 'GET':
            if not documents:
                body += '<p>No documents are connected yet. Select documents in Google first.</p>'
            elif not editor.latest():
                body += '<p>Next: write and save your core instructions before adding these sources.</p>'
            else:
                checks = ''
                for number, document in enumerate(documents, 1):
                    checks += ('<label class="confirm"><input type="checkbox" name="'
                        + _selection_name(document) + '" value="SELECT">'
                        + escape(document['title'] or 'Connected document ' + str(number))
                        + ' <code>' + escape(document['reference']) + '</code></label>')
                body += editor.form('/sources/drive/review', checks
                    + '<small>Up to 16 source references in one note, including its existing sources. '
                    'Document titles are preview-only and will not be saved.</small>'
                    '<button type="submit">Preview draft with selected sources</button>')
        else:
            fields = await editor.fields(request, set(), {_selection_name(d) for d in documents})
            if any(value != 'SELECT' for value in fields.values()):
                raise ValueError('Choose sources using the displayed checkboxes.')
            chosen = [{'source_kind': 'Google Drive document', 'reference': document['reference']}
                for document in documents if _selection_name(document) in fields]
            values = draft_fields(editor, chosen)
            context = json.loads(values['context_fields'])
            body += '<h3>Exact instructions kept</h3><pre>\n' + escape(values['text']) + '</pre>'
            body += '<h3>Source references in the prepared draft</h3><ol>'
            for reference in context['sources']:
                body += ('<li>' + escape(reference['source_kind'] or 'Source') + '<br><code>'
                    + escape(reference['reference']) + '</code></li>')
            body += ('</ol><p>New Drive rows save only a generic label and an opaque local reference. '
                'They do not save the Google title, provider file ID or document contents. Existing '
                'owner-provided references and approved reminders continue unchanged. '
                'Saving creates an unapproved edited version for your review.</p>'
                + editor.form('/draft', ''.join(editor.hidden(key, value) for key, value in values.items())
                    + '<button type="submit">Save source references as unapproved draft</button>')
                + RETENTION)
        body += ('<p><a class="button secondary" href="' + escape(editor.url('/sources/drive'), quote=True)
            + '">Cancel and return to Drive sources</a></p></section>')
        return editor.page(body, section='sources')


def draft_fields(editor, references):
    """Prepare the normal native draft form; do not save or approve anything."""
    draft = editor.latest()
    if not draft:
        raise ValueError('Write and save your core instructions before adding these sources.')
    value = editor.inputs(draft)
    text = draft['source']['text']
    existing = source_items(value)
    if type(references) is not list or not references:
        raise ValueError('Choose at least one connected Drive document first.')
    # Existing order and labels remain exact. Selecting a previously assigned
    # reference does not silently rename it or add a duplicate source row.
    merged = list(existing)
    seen = {row['reference'] for row in existing}
    for row in references:
        if (type(row) is not dict or set(row) != {'source_kind', 'reference'}
                or row.get('source_kind') != 'Google Drive document'):
            raise ValueError('Reload the selected documents before adding sources.')
        if type(row['reference']) is not str or not re.fullmatch(r'gdrive://[a-f0-9]{32}', row['reference']):
            raise ValueError('Reload the selected documents before adding sources.')
        if row['reference'] not in seen:
            merged.append(dict(row))
            seen.add(row['reference'])
    context = {'core_instructions': core_items(text, value), 'sources': merged}
    validate_input({**value, **context, 'source_kind': '', 'reference': ''})
    fields = {
        'text': text, 'draft_sha256': draft['draft_sha256'],
        'text_origin': draft['source']['origin']['kind'],
        'source_kind': '', 'reference': '', 'action': '',
        'context_fields': json.dumps(context, ensure_ascii=False, separators=(',', ':')),
    }
    for key in ('purpose', 'feedback_enabled', 'feedback_request', 'feedback_window_seconds'):
        if key in value:
            fields[key] = value[key]
    # Omitted model_path and remove_legacy_action use the native consumer's
    # preservation rules. No schedule or connection is created by this form.
    return fields
