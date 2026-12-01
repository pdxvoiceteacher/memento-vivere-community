"""Optional local draft preparation, followed by the existing approval flow.

Preparation has no custody writes. Explicit Use creates a separate unapproved
record through the maintained authoring consumer. Tokens are session-bound,
bounded and spent before writes; no form, inference or uncertain write is replayed.
"""
import asyncio
from contextlib import closing
from copy import deepcopy
from html import escape
import secrets
import sqlite3
import threading
import time
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from starlette.responses import PlainTextResponse, RedirectResponse
from triadicbrain.assurance import control_authoring as authoring
from .ollama_local import model_name
from .principles import APPROVED
from .setup_draft import LocalDraftBuilder, validate_proposal
from .timing_ui import clock_hour_controls, timing_summary
from .model_discovery import model_select
from . import context_fields_ui

HINT = 'MEMENTO_SETUP_DRAFT_HINT'
MAX_AGE = 600
TIMING = ('cadence', 'time', 'timezone', 'interval_value', 'interval_unit', 'once_at', 'hourly_minute', 'hourly_every', 'hourly_start')
EDITABLE = ('title', 'purpose', 'text', 'source_kind', 'reference', 'model') + TIMING
COMMON_TIME_ZONES = (
    ('America/Los_Angeles', 'Pacific Time — Los Angeles; follows daylight saving'),
    ('America/Denver', 'Mountain Time — Denver; follows daylight saving'),
    ('America/Phoenix', 'Arizona — Phoenix; no daylight saving'),
    ('America/Chicago', 'Central Time — Chicago; follows daylight saving'),
    ('America/New_York', 'Eastern Time — New York; follows daylight saving'),
    ('America/Anchorage', 'Alaska — Anchorage; follows daylight saving'),
    ('Pacific/Honolulu', 'Hawaii — Honolulu; no daylight saving'),
    ('UTC', 'UTC — Coordinated Universal Time'),
    ('Europe/London', 'London; follows daylight saving'),
    ('Europe/Berlin', 'Central Europe — Berlin; follows daylight saving'),
    ('Asia/Kolkata', 'India — Kolkata; no daylight saving'),
    ('Asia/Tokyo', 'Japan — Tokyo; no daylight saving'),
    ('Australia/Sydney', 'Sydney; follows daylight saving'),
    ('Etc/GMT+8', 'Fixed PST — UTC−08:00 all year; no daylight saving'),
)


def saved_hint(editor):
    """Read-only draft-bound suggestions; never replace configured timing."""
    if editor.owner_bound or editor.schedule() is not None:
        return None
    draft, head = editor.latest(), editor.head()
    if not draft or head and head['kind'] != APPROVED:
        return None
    with closing(editor.store.connect()) as db:
        row = db.execute('SELECT * FROM events WHERE kind=? AND actor=? AND '
            "json_extract(details,'$.profile_id')=? ORDER BY seq DESC LIMIT 1",
            (HINT, editor.principal['id'], editor.profile_id)).fetchone()
    if row:
        hint = authoring._facts(authoring._event(row))
        if hint.get('draft_sha256') == draft['draft_sha256']:
            return hint
    return None


def _input(key, label, value, limit=256, *, required=False):
    examples = {
        'title': 'Example: Keep project context current',
        'purpose': 'Example: Review evidence before answering project questions.',
        'text': 'Example: Distinguish observed facts from assumptions.',
        'source_kind': 'Example: Current project notes',
        'reference': 'Example: C:\\Notes\\project-context.md or a document URL',
        'interval_value': 'Example: 2',
        'interval_unit': 'Example: hours',
        'time': 'Example: 09:00',
        'once_at': 'Example: 2030-01-15T09:00:00-08:00',
        'context_fields': '{"core_instructions":["Use evidence."],"sources":[]}',
    }
    safe_key = escape(key, quote=True)
    return ('<label for="setup-' + safe_key + '">' + escape(label) + '</label><input id="setup-' + safe_key
        + '" name="' + safe_key + '" maxlength="' + escape(str(limit), quote=True) + '" value="'
        + escape(value, quote=True) + '" placeholder="' + escape(examples.get(key, 'Enter your value.'), quote=True)
        + '"' + (' required' if required else '') + '>')


def _timezone_select(value, label='Time zone for clock times'):
    zones = available_timezones()
    valid = not value
    if value:
        try:
            if len(value.encode('utf-8')) > 128:
                raise ValueError('Time zone is too long.')
            ZoneInfo(value)
            valid = True
            zones.add(value)  # Retain any supported saved IANA alias unchanged.
        except (ValueError, OSError, ZoneInfoNotFoundError):
            pass
    selected = value if valid else ''
    def option(zone, text):
        return '<option value="' + escape(zone, quote=True) + '"' + (' selected' if selected == zone else '') + '>' + escape(text) + '</option>'
    result = '<label for="setup-timezone">' + escape(label) + '</label>'
    result += '<select id="setup-timezone" name="timezone" aria-describedby="setup-timezone-help">'
    result += option('', 'Choose a time zone')
    result += '<optgroup label="Common time zones">'
    result += ''.join(option(zone, text) for zone, text in COMMON_TIME_ZONES)
    result += '</optgroup><optgroup label="Other time zones">'
    common = {zone for zone, _ in COMMON_TIME_ZONES}
    result += ''.join(option(zone, zone) for zone in sorted(zones - common))
    result += '</optgroup></select>'
    result += '<small id="setup-timezone-help">Location-based zones follow their daylight-saving rules. Pacific Time — Los Angeles changes with daylight saving; Fixed PST stays UTC−08:00 all year. No time zone is chosen automatically.</small>'
    if value and not valid:
        result += '<p class="notice" role="status">The previous time zone <code>' + escape(value) + '</code> is not a supported choice. Choose a time zone from the list; it has not been changed to a different zone.</p>'
    return result


class SetupAssistant:
    def __init__(self, editor, catalog, selected):
        self.editor, self.catalog, self.selected = editor, catalog, selected
        self.builder = LocalDraftBuilder()
        self.pending = {}
        self.operation = threading.Lock()

    def available(self, editor):
        return not editor.owner_bound and self.catalog is not None

    def saved_source(self, editor):
        with editor.store.lock:
            draft, head = editor.latest(), editor.head()
            if not draft:
                return None
            return {'profile_id': editor.profile_id, 'draft_sha256': draft['draft_sha256'],
                'title': (editor.record_meta or {}).get('title', 'Selected saved note'),
                'text': draft['source']['text'], 'head_sha256': head['digest'] if head else '',
                'head_kind': head['kind'] if head else ''}

    def same_source(self, editor, source):
        current = self.saved_source(editor)
        return bool(current == source and (not current['head_kind'] or current['head_kind'] == APPROVED))

    def entry(self, editor, *, description='', model='', message='', status=200,
              use_saved_guidance='', source_draft_sha256='', timezone='',
              hourly_every='', hourly_start='', hourly_minute=''):
        if not model:
            state = editor.ollama.status()
            model = state.get('saved_model') or state.get('model') or ''
        source = self.saved_source(editor)
        selectable = bool(source and (not source['head_kind'] or source['head_kind'] == APPROVED))
        checked = bool(selectable and use_saved_guidance == 'USE'
                       and source_draft_sha256 == source['draft_sha256'])
        body = '<section class="card"><h2 data-page-focus tabindex="-1">Help me set this up</h2>'
        body += '<p>Describe a new reminder. Your downloaded local Ollama model will prepare a draft for you to edit. Your existing notes and reminders stay unchanged.</p>'
        if message:
            body += '<p class="notice' + (' error' if status >= 400 else '') + '" role="' + ('alert' if status >= 400 else 'status') + '">' + escape(message) + '</p>'
        fields = '<label for="setup-description">What would you like your assistant reminded about, and when?</label>'
        fields += '<textarea id="setup-description" name="description" required maxlength="8192" aria-describedby="setup-help">\n' + escape(description) + '</textarea>'
        fields += '<small id="setup-help">Include your guidance, one document reference if needed, and exact timing. For clock times, include a time zone. For example: Every day at 9 AM in America/Los_Angeles, remind my assistant to distinguish evidence from assumptions.</small>'
        if source:
            fields += '<section class="card"><h3>Saved guidance you can include</h3><p>Selected note: <strong>' + escape(source['title']) + '</strong></p>'
            fields += editor.hidden('source_draft_sha256', source['draft_sha256'])
            fields += '<label class="confirm"><input type="checkbox" name="use_saved_guidance" value="USE"' + (' checked' if checked else '') + ('' if selectable else ' disabled') + '>Use this note\u2019s exact saved guidance</label>'
            fields += '<pre>\n' + escape(source['text']) + '</pre>'
            fields += '<small>' + ('Only checking this box includes these exact words in the local model request. Other notes are not included.' if selectable else 'This note\u2019s approval was removed. Saved-guidance selection is blocked; return to the editor to review it. Its history remains.') + '</small></section>'
        else:
            fields += '<p class="notice">No saved guidance is selected. Paste the actual instructions here, or save a note before using its exact text.</p>'
        fields += _timezone_select(timezone)
        fields += '<small>A clock time needs a time zone. The choice is optional when you already wrote an explicit supported time zone above; none is inferred from your computer or other notes.</small>'
        fields += '<details' + (' open' if hourly_every or hourly_start or hourly_minute else '') + '><summary>Choose a clock-hour pattern (optional)</summary>'
        fields += clock_hour_controls({'hourly_every': hourly_every, 'hourly_start': hourly_start, 'hourly_minute': hourly_minute}) + '</details>'
        fields += model_select(model, label='Local model for this setup', id_prefix='setup-model')
        fields += '<small>Use an already downloaded model, such as mistral:latest. It prepares this draft and is suggested as the receiver; you can change the receiver during review. This sends your description and any explicitly selected guidance above to local Ollama, not your other notes.</small>'
        fields += '<button type="submit" data-setup-prepare>Prepare a draft</button><p role="status" aria-live="polite" data-setup-status></p>'
        body += editor.form('/setup-assistant/prepare', fields)
        body += '<p>Preparing does not save, approve or send a reminder. Document references are not opened. Memento does not download models or use cloud fetch.</p>'
        body += '<a class="button secondary" href="' + escape(editor.url('/'), quote=True) + '">Cancel and return to editor</a></section>'
        return editor.page(body, status, section='setup')

    async def home(self, editor, request):
        if not self.available(editor):
            return PlainTextResponse('Not available in this workspace.', status_code=404)
        return self.entry(editor)

    async def prepare(self, editor, request):
        if not self.available(editor):
            return PlainTextResponse('Not available in this workspace.', status_code=404)
        fields = await editor.fields(request, {'description', 'model'},
            {'use_saved_guidance', 'source_draft_sha256', 'timezone', 'hourly_every', 'hourly_start', 'hourly_minute'})
        if not self.operation.acquire(blocking=False):
            return self.entry(editor, **fields, message='A draft is already being prepared. Wait for that result; nothing has been saved.', status=409)
        try:
            if editor._ollama_closed.is_set():
                raise ValueError('CLOSED')
            source = None
            if fields.get('use_saved_guidance', '') not in ('', 'USE'):
                raise ValueError('EXPLICIT_SAVED_GUIDANCE_CHOICE_REQUIRED')
            if fields.get('use_saved_guidance') == 'USE':
                source = self.saved_source(editor)
                if (not source or source['draft_sha256'] != fields.get('source_draft_sha256')
                        or not self.same_source(editor, source)):
                    return self.entry(editor, description=fields['description'], model=fields['model'], timezone=fields.get('timezone', ''),
                        message='The selected saved note changed or its approval was removed. Review the current text before selecting it again. Nothing was sent to the model or saved.', status=409)
            proposal = await asyncio.to_thread(self.builder.prepare, fields['description'], fields['model'],
                clock=editor.scheduler.clock, exact_text=source['text'] if source else None,
                timezone=fields.get('timezone', ''), hourly_every=fields.get('hourly_every', ''),
                hourly_start=fields.get('hourly_start', ''), hourly_minute=fields.get('hourly_minute', ''))
            if source and not self.same_source(editor, source):
                return self.entry(editor, description=fields['description'], model=fields['model'], timezone=fields.get('timezone', ''),
                    message='The selected saved note changed while the draft was prepared. Review the current text before selecting it again. Nothing was saved or enabled.', status=409)
            proposal = validate_proposal(proposal, clock=editor.scheduler.clock)
            if source and proposal['status'] == 'draft' and proposal['text'] != source['text']:
                raise ValueError('LOCAL_SETUP_SELECTED_TEXT_CHANGED')
            model = model_name(fields['model'])
            if editor._ollama_closed.is_set():
                raise ValueError('CLOSED')
        except (ValueError, OSError, RuntimeError):
            return self.entry(editor, **fields, message='Could not prepare a usable draft. Your description is still here. Check local Ollama and the model name, or return to manual entry. Nothing was saved or enabled.', status=409)
        finally:
            self.operation.release()
        if proposal['status'] == 'clarify':
            return self.entry(editor, **fields, message=proposal['question'])
        now = time.monotonic()
        self.pending = {k: v for k, v in self.pending.items() if now - v['created'] <= MAX_AGE}
        if len(self.pending) >= 8:
            return self.entry(editor, **fields, message='There are several recent draft reviews. Wait ten minutes before preparing another. Saved drafts remain available in your notes.', status=409)
        token = secrets.token_urlsafe(32)
        self.pending[token] = {'created': now, 'result': deepcopy(proposal), 'model': model,
            'description': fields['description'], 'timezone': fields.get('timezone', ''),
            'clock_pattern': {k: fields.get(k, '') for k in ('hourly_every', 'hourly_start', 'hourly_minute')},
            'source': deepcopy(source), 'used': False, 'location': None}
        return self.review(editor, token, {**proposal, 'model': model})

    def review(self, editor, token, values, *, message='', status=200):
        body = '<section class="card"><h2 data-page-focus tabindex="-1">Review your prepared draft</h2><p>Not saved or approved. Edit these suggestions, then create a separate draft. Your existing reminders stay unchanged.</p>'
        pending = self.pending.get(token, {})
        body += '<h3>Your original request</h3><pre>\n' + escape(pending.get('description', '')) + '</pre>'
        source = pending.get('source')
        if source:
            body += '<h3>Selected saved guidance</h3><p>From <strong>' + escape(source['title']) + '</strong></p><pre>\n' + escape(source['text']) + '</pre><small>The model was required to retain these exact words. You can still edit the new draft below before saving it.</small>'
        if message:
            body += '<p class="notice error" role="alert">' + escape(message) + '</p>'
        form = editor.hidden('proposal_token', token)
        form += _input('title', 'New note title', values['title'], 256, required=True)
        form += _input('purpose', 'What is this note for?', values['purpose'], 1024, required=True)
        context = {'source_kind': values['source_kind'], 'reference': values['reference'], 'action': ''}
        if values.get('context_fields'):
            try:
                context.update(context_fields_ui.decode_fields(values['context_fields'], values['text']))
                values = {**values, 'text': '\n\n'.join(context['core_instructions'])}
                from .user_input import validate_input
                validate_input(context)
            except ValueError:
                # Keep malformed submitted rows visible rather than replace or truncate them.
                context = None
        if context is None:
            form += _input('text', 'Exact joined instructions', values['text'], 8192, required=True)
            form += _input('context_fields', 'Unsaved instruction/source rows (JSON)', values['context_fields'], 32768)
            form += _input('source_kind', 'Document label', values['source_kind'], 128) + _input('reference', 'Document reference', values['reference'], 2048)
        else:
            form += context_fields_ui.render(values['text'], context)
        form += '<small>Text origin will be Model prepared or rephrased text. Review the exact wording; a model may misunderstand your request.</small>'
        form += '<small>Core instructions define behavior; each reference points to changing context. Preparing this draft does not open documents. Later, Local model offers a separate review and approval for Memento to read these exact references with each reminder; the model gains no browsing tools.</small>'
        options = ''.join('<option value="' + key + '"' + (' selected' if values['cadence'] == key else '') + '>' + label + '</option>' for key, label in [('interval', 'Your interval'), ('daily', 'Every day'), ('hourly_wall', 'Clock-hour pattern'), ('once', 'One time')])
        form += '<h3>Suggested timing</h3><p class="notice"><strong>Initial timing suggestion:</strong> ' + escape(timing_summary(pending.get('result', values))) + '</p>'
        form += '<small>This describes the model\u2019s original suggestion. Check it against your request. Edits below do not change this initial summary; the later timing confirmation reviews the settings you choose.</small>'
        form += '<label for="cadence">When would you like a reminder?</label><select id="cadence" name="cadence" data-setup-timing>' + options + '</select>'
        for key, label, modes in [('interval_value', 'Repeat every', 'interval'), ('interval_unit', 'Unit: seconds, minutes, hours or days', 'interval'), ('time', 'Time of day: HH:MM', 'daily'), ('timezone', 'Time zone', 'daily hourly_wall'), ('once_at', 'Date and time, including UTC offset', 'once')]:
            field = _timezone_select(values[key], label) if key == 'timezone' else _input(key, label, values[key], 128)
            form += '<div data-timing-modes="' + modes + '">' + field + '</div>'
        form += '<div data-timing-modes="hourly_wall">' + clock_hour_controls(values) + '</div>'
        form += '<small>Timing is a suggestion, not an active schedule. You will review the next occurrence with your approved note. Intervals start at timing confirmation. Leave fields for other timing options empty.</small>'
        form += model_select(values['model'], label='Receiving local model', id_prefix='review-model')
        form += '<p>Receipt report settings for this new draft: Off. You can change them in the editor before approval.</p><button type="submit">Use this draft</button>'
        body += editor.form('/setup-assistant/use', form)
        body += '<a class="button secondary" href="' + escape(editor.url('/'), quote=True) + '">Discard suggestions and return</a></section>'
        return editor.page(body, status, section='setup')

    async def use(self, editor, request):
        if not self.available(editor):
            return PlainTextResponse('Not available in this workspace.', status_code=404)
        fields = await editor.fields(request, (set(EDITABLE) - {'hourly_every', 'hourly_start'}) | {'proposal_token'}, {'hourly_every', 'hourly_start', 'context_fields'})
        fields.setdefault('hourly_every', '')
        fields.setdefault('hourly_start', '')
        token = fields.pop('proposal_token')
        pending = self.pending.get(token)
        if pending is None or time.monotonic() - pending['created'] > MAX_AGE:
            raise ValueError('This draft review expired. Check saved notes before preparing another. Nothing is retried automatically.')
        if pending['used']:
            if pending['location']:
                return RedirectResponse(pending['location'], status_code=303)
            raise ValueError('The earlier save is uncertain. Check saved notes. Do not repeat this attempt.')
        if editor._ollama_closed.is_set():
            raise ValueError('This editor is stopping. Check saved notes after reopening.')
        source = pending.get('source')
        if source and (not self.same_source(editor, source) or pending['result']['text'] != source['text']):
            self.pending.pop(token, None)
            return self.entry(editor, description=pending['description'], model=pending['model'], timezone=pending.get('timezone', ''),
                message='The selected saved note changed or its approval was removed. Review it again before preparing another draft. Nothing was saved by this review.', status=409)
        try:
            if fields.get('context_fields'):
                structured = context_fields_ui.decode_fields(fields['context_fields'], fields['text'])
                fields['text'] = '\n\n'.join(structured['core_instructions'])
                from .user_input import empty_input, validate_input
                validate_input({**empty_input(), **structured, 'source_kind': fields['source_kind'], 'reference': fields['reference']})
            proposal = validate_proposal({k: fields[k] for k in EDITABLE if k != 'model'} | {'status': 'draft', 'question': ''}, clock=editor.scheduler.clock)
            name = model_name(fields['model'])
        except ValueError:
            return self.review(editor, token, fields, message='Check the edited fields and exact timing. Use a supported interval, daily time and zone, hourly minute and zone, or a future one-time timestamp. Nothing was saved.', status=409)
        # No await between spending this token and completing the synchronous
        # authoring consumers. A lost response cannot create a second record.
        pending['used'] = True
        try:
            record = self.catalog.create(proposal['title'], proposal['purpose'])
            active = self.selected(record['profile_id'])
            draft_fields = {k: proposal[k] for k in ('text', 'purpose', 'source_kind', 'reference')}
            if fields.get('context_fields'):
                draft_fields['context_fields'] = fields['context_fields']
            draft_fields.update(draft_sha256='', text_origin='MODEL_RECONSTRUCTED', feedback_enabled='off', feedback_request='', feedback_window_seconds='86400')
            result = active.save_draft_fields(draft_fields)
            active.ollama.save_model(name)
            with active.store.write() as db:
                active.store.event(db, None, HINT, active.principal['id'], {'profile_id': active.profile_id,
                    'draft_sha256': result['draft_sha256'], 'model': name,
                    'timing': {k: proposal[k] for k in TIMING}})
            pending['location'] = active.url('/preview')
        except (ValueError, OSError, RuntimeError, sqlite3.Error):
            raise ValueError('The save did not complete cleanly. Check saved notes before proceeding. This attempt will not be retried.') from None
        return RedirectResponse(pending['location'], status_code=303)
