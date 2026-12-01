"""Guided input for existing draft, timing and connection approval consumers.

No inference, fetching, scheduling or delivery occurs here. Creating a draft
spends its in-memory session token before any writes; uncertain saves never retry.
"""
from html import escape
import secrets
import sqlite3
import time
import unicodedata

from starlette.responses import PlainTextResponse, RedirectResponse

from . import context_fields_ui
from .editor_help import DEFAULT_GUIDANCE
from .model_discovery import model_select
from .ollama_local import model_name
from .setup_draft import validate_proposal
from .setup_ui import HINT, TIMING, _timezone_select, _input
from .timing_ui import clock_hour_controls

FIELDS = {'setup_token', 'title', 'purpose', 'text', 'text_origin', 'context_fields',
          'source_kind', 'reference', 'model', *TIMING}
OPTIONAL_FIELDS = {'model_path'}
MAX_AGE = 3600


class GuidedSetup:
    def __init__(self, editor, catalog, selected):
        self.catalog, self.selected = catalog, selected
        self.pending = {}

    def entry(self, editor, token, values=None, *, message='', status=200):
        first_entry = values is None
        values = {} if values is None else dict(values)
        context = {'source_kind': values.get('source_kind', ''), 'reference': values.get('reference', ''), 'action': ''}
        if values.get('context_fields'):
            try:
                context.update(context_fields_ui.decode_fields(values['context_fields'], values.get('text', '')))
                values['text'] = '\n\n'.join(context['core_instructions'])
                from .user_input import validate_input
                validate_input(context)
            except ValueError:
                # Recover the complete submitted form as data; do not replace a malformed list.
                body = '<section class="card"><h2>Keep your unsaved setup</h2><p role="alert">' + escape(message or 'Check the instruction/source rows.') + '</p>'
                form = ''
                for key in sorted(FIELDS | OPTIONAL_FIELDS):
                    form += '<label>' + escape(key) + '<textarea name="' + key + '">\n' + escape(values.get(key, token if key == 'setup_token' else '')) + '</textarea></label>'
                return editor.page(body + editor.form('/guided-setup/create', form + '<button>Review corrected setup</button>') + '<a href="/">Return to editor</a></section>', status, section='setup')
        body = '<section class="card"><h2 data-page-focus tabindex="-1">Set up a new reminder</h2><p>Reintroduce your approved core instructions and reference sources to help your assistant check for context drift. A model response does not prove it read a source or followed an instruction.</p>'
        if message:
            body += '<p class="notice error" role="alert">' + escape(message) + '</p>'
        body += '<ol class="wizard-progress"><li data-wizard-step>Core instructions</li><li data-wizard-step>Reference sources</li><li data-wizard-step>Timing and model</li><li data-wizard-step>Review</li></ol>'
        form = editor.hidden('setup_token', token)
        # Shared context widget is split into two logical panels in the browser.
        form += '<fieldset data-wizard-panel><legend tabindex="-1">1. Define core instructions</legend>'
        form += _input('title', 'Reminder name', values.get('title', ''), 256, required=True)
        form += _input('purpose', 'What should this reminder help with?', values.get('purpose', ''), 1024, required=True)
        from .local_ui import text_origin_input
        form += '<details><summary>Who prepared these instructions?</summary>' + text_origin_input(values.get('text_origin', 'USER_PASTED'), identifier='wizard-text-origin') + '</details>'
        form += context_fields_ui.render(values.get('text', ''), context,
            default_items=DEFAULT_GUIDANCE.splitlines() if first_entry else None)
        form += '</fieldset><fieldset data-wizard-panel><legend tabindex="-1">2. Point to reference sources</legend><div data-wizard-sources></div><p>These documents carry changing context and evidence. Keep their contents separate from your core instructions. This connection passes references only; it cannot read documents.</p></fieldset>'
        form += '<fieldset data-wizard-panel><legend tabindex="-1">3. Choose timing and a local model</legend>'
        options = [('', 'Choose timing later'), ('interval', 'Your interval'), ('daily', 'Every day'), ('hourly_wall', 'Clock-hour pattern'), ('once', 'One time')]
        form += '<label for="cadence">When should it be due?</label><select id="cadence" name="cadence" data-setup-timing>'
        form += ''.join('<option value="' + key + '"' + (' selected' if values.get('cadence', '') == key else '') + '>' + label + '</option>' for key, label in options) + '</select>'
        form += '<small>Choose an elapsed interval, a daily clock time, a clock-hour pattern, or one exact date. For example, a clock-hour pattern can use every 2 hours at :15. Choose timing later to leave it unset; no example is selected for you.</small>'
        for key, label, modes in [('interval_value', 'Repeat every', 'interval'), ('interval_unit', 'Unit: seconds, minutes, hours or days', 'interval'), ('time', 'Time of day: HH:MM', 'daily'), ('timezone', 'Time zone', 'daily hourly_wall'), ('once_at', 'Date and time, including UTC offset', 'once')]:
            field = _timezone_select(values.get(key, ''), label) if key == 'timezone' else _input(key, label, values.get(key, ''), 128)
            if key == 'timezone':
                field += '<small>Choose the zone that should govern your clock times, such as Pacific Time with daylight saving or a fixed UTC offset. No zone is assumed.</small>'
            form += '<div data-timing-modes="' + modes + '">' + field + '</div>'
        form += '<div data-timing-modes="hourly_wall">' + clock_hour_controls(values) + '</div>'
        form += model_select(values.get('model', ''), label='Receiving local model', id_prefix='wizard-model').replace(' required data-model-select', ' data-model-select')
        from .local_model_files import file_fields
        form += file_fields(values.get('model_path', ''))
        form += '<small>Choose either a downloaded Ollama model or a local model path. A file path is a pointer only: it does not load a model, supply a runtime or enable reminders.</small>'
        form += '<small>You can save without choosing timing or a model. Delivery stays off. Choosing a model does not load it or run inference.</small></fieldset>'
        form += '<fieldset data-wizard-panel><legend tabindex="-1">4. Review before saving</legend><div class="wizard-review" data-wizard-review></div><p>Save creates a separate, unapproved draft. Next you will approve its exact version, confirm timing and explicitly enable its model connection. Existing reminders stay unchanged.</p></fieldset>'
        form += '<p data-wizard-status role="status" aria-live="polite"></p><div class="wizard-actions" data-wizard-actions hidden><button type="button" class="secondary" data-wizard-back>Back</button><button type="button" data-wizard-next>Continue</button></div><button type="submit" data-wizard-save>Save draft &amp; review</button>'
        body += editor.form('/guided-setup/create', form).replace('<form ', '<form data-setup-wizard ', 1)
        body += '<a class="button secondary" href="' + escape(editor.url('/'), quote=True) + '">Cancel setup</a></section>'
        return editor.page(body, status, section='setup')

    async def home(self, editor, request):
        if editor.owner_bound or self.catalog is None:
            return PlainTextResponse('Guided setup is available in the local workspace.', status_code=404)
        now = time.monotonic()
        self.pending = {k: v for k, v in self.pending.items() if now-v['created'] <= MAX_AGE}
        if len(self.pending) >= 32:
            raise ValueError('Several setups are open. Keep your current form, or try again after an hour. Nothing was saved.')
        token = secrets.token_urlsafe(32)
        self.pending[token] = {'created': now, 'profile_id': editor.profile_id, 'used': False, 'location': None}
        return self.entry(editor, token)

    async def create(self, editor, request):
        if editor.owner_bound or self.catalog is None:
            return PlainTextResponse('Not available.', status_code=404)
        values = await editor.fields(request, FIELDS, OPTIONAL_FIELDS)
        values.setdefault('model_path', '')
        token = values['setup_token']
        pending = self.pending.get(token)
        if not pending or pending['profile_id'] != editor.profile_id or time.monotonic()-pending['created'] > MAX_AGE:
            return self.entry(editor, token, values, message='This setup expired or belongs to another note. Keep your unsaved text. Check saved notes before starting again; no save was retried.', status=409)
        if pending['used']:
            if pending['location']:
                return RedirectResponse(pending['location'], status_code=303)
            raise ValueError('The earlier save is uncertain. Check saved notes; this attempt will not be repeated.')
        try:
            if editor._ollama_closed.is_set():
                raise ValueError('The editor is stopping.')
            from .local_ui import TEXT_ORIGINS
            if values['text_origin'] not in TEXT_ORIGINS:
                raise ValueError('Choose a supported text origin.')
            if (len(values['title'].encode('utf-8')) > 256 or '\x00' in values['title']
                    or unicodedata.normalize('NFC', values['title']) != values['title']):
                raise ValueError('Check the reminder name.')
            if values.get('context_fields'):
                decoded = context_fields_ui.decode_fields(values['context_fields'], values['text'])
                values['text'] = '\n\n'.join(decoded['core_instructions'])
            if values['model'] and values['model_path']:
                raise ValueError('Choose an Ollama model or a local model path, not both.')
            name = model_name(values['model']) if values['model'] else ''
            if values['model_path']:
                from .local_model_files import inspect_model_path
                inspect_model_path(values['model_path'])
            timing = None
            if values['cadence']:
                proposal = {key: values[key] for key in ('title', 'purpose', 'text', 'source_kind', 'reference', *TIMING)}
                timing = validate_proposal({**proposal, 'status': 'draft', 'question': ''}, clock=editor.scheduler.clock)
            elif any(values[key] for key in TIMING if key != 'cadence'):
                raise ValueError('Choose a timing mode or clear its unused fields.')
            if not values['title'].strip() or not values['purpose'].strip():
                raise ValueError('Add a reminder name and purpose.')
            # Validate through the same source/input contract before creating a record.
            from triadicbrain.assurance import control_authoring as authoring
            from .user_input import validate_input, empty_input
            authoring.validate_source({'format':'text/plain; charset=utf-8','text':values['text'],
                'selected_scope':'Entire submitted text, unchanged.', 'origin':{'kind':values['text_origin'],
                'label':'Local Memento editor','edition':None,'rights':'User supplied; rights not independently verified.'}})
            ancillary = {**empty_input(), 'source_kind':values['source_kind'], 'reference':values['reference'], 'purpose':values['purpose']}
            if values['context_fields']:
                ancillary.update(context_fields_ui.decode_fields(values['context_fields'], values['text']))
            if values['model_path']:
                ancillary['model_file'] = values['model_path']
            validate_input(ancillary)
        except (ValueError, OSError, RuntimeError):
            return self.entry(editor, token, values, message='Check the exact instructions, source rows, name, purpose, timing and model. Nothing was saved. Unsupported timing is not changed automatically.', status=409)
        pending['used'] = True
        try:
            record = self.catalog.create(values['title'], values['purpose'])
            active = self.selected(record['profile_id'])
            draft_fields = {key: values[key] for key in ('text', 'text_origin', 'purpose', 'source_kind', 'reference', 'context_fields')}
            if values['model_path']:
                draft_fields['model_path'] = values['model_path']
            draft_fields.update(draft_sha256='', feedback_enabled='off', feedback_request='', feedback_window_seconds='86400')
            result = active.save_draft_fields(draft_fields)
            if name:
                active.ollama.save_model(name)
            if timing:
                with active.store.write() as db:
                    active.store.event(db, None, HINT, active.principal['id'], {'profile_id':active.profile_id,
                        'draft_sha256':result['draft_sha256'], 'model':name, 'timing':{key:timing[key] for key in TIMING}})
            pending['location'] = active.url('/preview')
        except (ValueError, OSError, RuntimeError, sqlite3.Error):
            raise ValueError('The save did not complete cleanly. Check saved notes. This attempt will not be retried.') from None
        return RedirectResponse(pending['location'], status_code=303)
