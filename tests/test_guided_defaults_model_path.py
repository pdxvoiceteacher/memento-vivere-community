"""New-entry defaults and model pointers through maintained local consumers.

Disposable custody and a fake Ollama boundary; temporary files are metadata-only
pointers, never models. The DOM fixture executes the real UI script without a
browser or network. This does not qualify a native picker or installed owner app.
"""
from html import escape
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events import context_fields_ui
from integrations.chatgpt.memento_events.editor_help import DEFAULT_GUIDANCE
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama, OllamaUnavailable
from integrations.chatgpt.memento_events.setup_ui import _input
import test_ollama_ui as model_ui
import test_setup_assistant as journey


CORE = ['Use my exact guidance. Café 🎵', 'Keep assumptions separate from observations.']


class Seeds(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.values = []
        self.inputs = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'input':
            self.inputs.append(attrs)
            if 'data-context-seed' in attrs:
                self.values.append(json.loads(attrs['value']))


def seed(html):
    parsed = Seeds()
    parsed.feed(html)
    if len(parsed.values) != 1:
        raise AssertionError('ONE_CONTEXT_SEED_REQUIRED')
    return parsed.values[0]


DOM_FIXTURE = r'''
const assert=require('node:assert/strict'),vm=require('node:vm');
const payload=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
class Node {
  constructor(tag='div'){this.tag=tag;this.children=[];this.handlers={};this.dataset={};this.value='';this.hidden=false;this.required=false;this.attrs={};}
  append(...items){for(const child of items){if(child.parent)child.remove();child.parent=this;this.children.push(child);}}
  remove(){if(this.parent){this.parent.children.splice(this.parent.children.indexOf(this),1);this.parent=null;}}
  replaceChildren(...items){for(const child of [...this.children])child.remove();this.append(...items);}
  addEventListener(name,fn){(this.handlers[name]??=[]).push(fn);}
  dispatchEvent(event){for(const fn of this.handlers[event.type]||[])fn(event);}
  click(){this.dispatchEvent({type:'click',preventDefault(){}});}
  focus(){this.focused=true;}
  checkValidity(){return !this.required||this.value!=='';}
  reportValidity(){this.reported=true;}
  setAttribute(name,value){this.attrs[name]=value;}
  removeAttribute(name){delete this.attrs[name];}
  all(){return this.children.flatMap(child=>[child,...child.all()]);}
  querySelectorAll(selector){return this.all().filter(child=>selector.split(',').some(part=>child.tag===part));}
  querySelector(selector){return this.querySelectorAll(selector)[0]||null;}
  closest(selector){let item=this;while(item){if(selector==='form'&&item.tag==='form')return item;if(selector==='[data-wizard-panel]'&&item.panel)return item;item=item.parent;}return null;}
}
const form=new Node('form'),card=new Node('section'),root=new Node('section');card.append(form);
const panels=Array.from({length:4},()=>{const p=new Node('fieldset');p.panel=true;p.append(new Node('legend'));form.append(p);return p;});panels[0].append(root);
const output=new Node('input'),text=new Node('textarea'),core=new Node(),sources=new Node(),sourceSection=new Node('section');sourceSection.append(sources);
const fallback=new Node(),repeat=new Node(),seedField=new Node('input');seedField.value=JSON.stringify(payload.seed);
const addCore=new Node('button'),addSource=new Node('button'),clear=new Node('button'),status=new Node('p'),sourceStatus=new Node('p');
const oldLabel=new Node('input'),oldRef=new Node('input');fallback.append(text,oldLabel,oldRef);repeat.append(core,sourceSection,addCore,addSource,clear);root.append(seedField,output,repeat,fallback,status,sourceStatus);
const rootFields={'[data-context-seed]':seedField,'[data-context-output]':output,'[name=text]':text,'[data-core-rows]':core,'[data-source-rows]':sources,'[data-source-status]':sourceStatus,'[data-context-status]':status,'[name=source_kind]':oldLabel,'[name=reference]':oldRef,'[data-add-core]':addCore,'[data-add-source]':addSource,'[data-clear-starting]':clear,'[data-context-fallback]':fallback,'[data-context-repeat]':repeat};
root.querySelector=selector=>rootFields[selector]||null;
const destination=new Node(),back=new Node('button'),next=new Node('button'),save=new Node('button'),wizardStatus=new Node('p'),review=new Node(),actions=new Node();panels[1].append(destination);panels[3].append(review);form.append(back,next,save,wizardStatus,actions);
const steps=Array.from({length:4},()=>new Node('li'));
const formFields={'[data-wizard-sources]':destination,'[data-source-section]':sourceSection,'[data-wizard-back]':back,'[data-wizard-next]':next,'[data-wizard-save]':save,'[data-wizard-status]':wizardStatus,'[data-wizard-review]':review,'[data-wizard-actions]':actions,'[data-context-editor]':root};
form.querySelector=selector=>formFields[selector]||null;form.querySelectorAll=selector=>selector==='[data-wizard-panel]'?panels:[];
const originalClosest=form.closest.bind(form);form.closest=selector=>selector==='section'?card:originalClosest(selector);card.querySelectorAll=selector=>selector==='[data-wizard-step]'?steps:[];
form.elements={context_fields:output,text,model:new Node('select')};
const document={createElement:tag=>new Node(tag),querySelectorAll:selector=>selector==='[data-context-editor]'?[root]:selector==='[data-setup-wizard]'?[form]:[]};
vm.runInNewContext(payload.script,{document,Event:class{constructor(type){this.type=type;}},JSON,URL,URLSearchParams});
assert.equal(core.children.length,6);assert.deepEqual(JSON.parse(output.value).core_instructions,payload.seed.core_instructions);
clear.click();assert.equal(core.children.length,1);assert.equal(text.value,'');assert.deepEqual(JSON.parse(output.value).core_instructions,['']);assert.equal(clear.hidden,true);
const field=core.querySelectorAll('textarea')[0];assert.ok(field.placeholder.includes('Example:'));next.click();assert.equal(panels[0].hidden,false);assert.equal(field.reported,true);
field.value='My own exact instructions.';field.dispatchEvent({type:'input'});next.click();assert.equal(panels[1].hidden,false);next.click();next.click();assert.equal(panels[3].hidden,false);
back.click();back.click();back.click();assert.equal(panels[0].hidden,false);assert.equal(core.children.length,1);assert.equal(field.value,'My own exact instructions.');assert.equal(clear.hidden,true);
assert.deepEqual(JSON.parse(output.value).core_instructions,['My own exact instructions.']);
console.log('PASS: real context/wizard script clears defaults, validates blank opt-out, and preserves custom rows across Continue/Back.');
'''


class DefaultsRenderingTests(unittest.TestCase):
    def test_default_rows_are_explicit_and_legacy_text_is_never_detected_or_split(self):
        empty = {'source_kind': '', 'reference': '', 'action': ''}
        original = DEFAULT_GUIDANCE
        ordinary = context_fields_ui.render(original, empty)
        self.assertEqual(seed(ordinary)['core_instructions'], [original])
        self.assertNotIn('data-clear-starting', ordinary)
        suggested = context_fields_ui.render('', empty, default_items=DEFAULT_GUIDANCE.splitlines())
        self.assertEqual(seed(suggested)['core_instructions'], DEFAULT_GUIDANCE.splitlines())
        self.assertIn('data-clear-starting', suggested)
        self.assertEqual(seed(context_fields_ui.render('', empty))['core_instructions'], [''])
        existing = {**empty, 'core_instructions': CORE, 'sources': []}
        rendered = context_fields_ui.render('\n\n'.join(CORE), existing,
            default_items=DEFAULT_GUIDANCE.splitlines())
        self.assertEqual(seed(rendered)['core_instructions'], CORE)
        self.assertNotIn('data-clear-starting', rendered)

    def test_input_examples_are_escaped_hints_and_do_not_replace_any_value(self):
        html = _input('title', 'Name <example>', '', required=True)
        parser = Seeds();parser.feed(html)
        self.assertEqual(parser.inputs[0]['value'], '')
        self.assertIn('Example:', parser.inputs[0]['placeholder'])
        self.assertIn('Name &lt;example&gt;', html)
        value='exact "owner" <text>'
        parser = Seeds();parser.feed(_input('reference', 'Reference', value))
        self.assertEqual(parser.inputs[0]['value'], value)
        self.assertIn('C:\\Notes\\project-context.md', parser.inputs[0]['placeholder'])

    def test_real_ui_script_optout_blank_validation_and_continue_back_preserve_rows(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('NODE_NOT_AVAILABLE_FOR_DOM_FIXTURE')
        result = subprocess.run([node, '-e', DOM_FIXTURE],
            input=json.dumps({'script': context_fields_ui.SCRIPT,
                'seed': {'core_instructions': DEFAULT_GUIDANCE.splitlines(), 'sources': []}}),
            text=True, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('preserves custom rows across Continue/Back', result.stdout)


class GuidedDefaultsModelPathTests(unittest.IsolatedAsyncioTestCase):
    asyncSetUp = model_ui.OllamaUITests.asyncSetUp
    post = model_ui.OllamaUITests.post
    hidden = model_ui.OllamaUITests.hidden
    events = journey.SetupAssistantTests.events
    form_fields = journey.SetupAssistantTests.form_fields
    approve_record = journey.SetupAssistantTests.approve_record
    client_for = journey.SetupAssistantTests.client_for

    def pointer(self):
        path = Path(self.tmp.name) / 'models' / 'fixture.gguf'
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b'Test pointer only; not a loadable model.')
        return str(path)

    async def guided(self, **changes):
        page = await self.client.get('/guided-setup')
        self.assertEqual(page.status_code, 200, page.text)
        fields = self.form_fields(page, '/guided-setup/create')
        fields.update(title='My context review', purpose='Check current evidence.', text='\n\n'.join(CORE),
            context_fields=json.dumps({'core_instructions': CORE, 'sources': []}, ensure_ascii=False),
            source_kind='', reference='', model='', model_path='', cadence='', time='', timezone='',
            interval_value='', interval_unit='', once_at='', hourly_minute='', hourly_every='', hourly_start='')
        fields.update(changes)
        return page, fields

    async def saved(self, **changes):
        _, fields = await self.guided(**changes)
        response = await self.post('/guided-setup/create', fields)
        self.assertEqual(response.status_code, 303, response.text)
        location = response.headers['location']
        active = self.app.state.record_editors[location.split('record=', 1)[1]]
        return active, location, fields

    async def test_first_guided_and_regular_new_entry_have_exact_six_rows_without_other_defaults_or_writes(self):
        before = self.events()
        regular = await self.client.get('/')
        guided = await self.client.get('/guided-setup')
        for page in (regular, guided):
            self.assertEqual(seed(page.text)['core_instructions'], DEFAULT_GUIDANCE.splitlines())
            self.assertEqual(seed(page.text)['sources'], [])
            self.assertIn('data-clear-starting', page.text)
        fields = self.form_fields(guided, '/guided-setup/create')
        for key in ('title', 'purpose', 'model', 'model_path', 'cadence', 'time', 'timezone', 'once_at'):
            self.assertEqual(fields[key], '', key)
        self.assertEqual(self.events(), before)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_submitted_empty_or_custom_optout_is_not_reseeded_after_error_or_saved_reopen(self):
        _, fields = await self.guided(text='', context_fields=json.dumps({'core_instructions': [''], 'sources': []}))
        before = self.events()
        rejected = await self.post('/guided-setup/create', fields)
        self.assertEqual(rejected.status_code, 409)
        self.assertIn(escape(fields['context_fields']), rejected.text)
        self.assertNotIn(DEFAULT_GUIDANCE.splitlines()[0], rejected.text)
        self.assertEqual(self.events(), before)
        fields.update(text='\n\n'.join(CORE), context_fields=json.dumps({'core_instructions': CORE, 'sources': []}))
        saved = await self.post('/guided-setup/create', fields)
        self.assertEqual(saved.status_code, 303, saved.text)
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        query = '?' + saved.headers['location'].split('?', 1)[1]
        reopened = await client.get('/' + query)
        self.assertEqual(seed(reopened.text)['core_instructions'], CORE)
        self.assertNotIn('data-clear-starting', reopened.text)

    async def test_saved_legacy_default_bytes_reopen_as_one_unsplit_block(self):
        response = await self.post('/draft', {'text': DEFAULT_GUIDANCE, 'draft_sha256': ''})
        self.assertEqual(response.status_code, 303)
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        reopened = await client.get('/')
        self.assertEqual(seed(reopened.text)['core_instructions'], [DEFAULT_GUIDANCE])
        self.assertNotIn('data-clear-starting', reopened.text)

    async def test_guided_file_pointer_saves_exactly_unapproved_off_and_reopens(self):
        path = self.pointer()
        active, location, _ = await self.saved(model_path=path)
        self.assertEqual(active.inputs(active.latest())['model_file'], path)
        self.assertIsNone(active.head())
        self.assertFalse(active.ollama.status()['delivery_enabled'])
        app = create_app(self.root, clock=self.clock)
        client = await self.client_for(app)
        page = await client.get('/?' + location.split('?', 1)[1])
        identifier = location.split('record=', 1)[1]
        reopened = app.state.record_editors[identifier]
        self.assertEqual(reopened.inputs(reopened.latest())['model_file'], path)
        self.assertIn(escape(path, quote=True), page.text)
        self.assertFalse(reopened.ollama.status()['delivery_enabled'])

    async def test_native_form_crlf_keeps_exact_json_lf_content_in_guided_and_normal_draft(self):
        instructions = ['Keep this exact line.\nAnd this second line.', 'Preserve the separate instruction. Café 🎵']
        exact = '\n\n'.join(instructions)
        structured = json.dumps({'core_instructions': instructions, 'sources': []}, ensure_ascii=False)
        active, location, _ = await self.saved(text=exact.replace('\n', '\r\n'), context_fields=structured)
        self.assertEqual(active.latest()['source']['text'], exact)
        self.assertEqual(active.inputs(active.latest())['core_instructions'], instructions)
        response = await self.post('/draft?' + location.split('?', 1)[1], {
            'text': exact.replace('\n', '\r\n'), 'context_fields': structured,
            'draft_sha256': active.latest()['draft_sha256'], 'source_kind': '', 'reference': ''})
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(active.latest()['source']['text'], exact)
        self.assertEqual(active.inputs(active.latest())['core_instructions'], instructions)

    async def test_native_crlf_with_tampered_word_is_refused_before_writes(self):
        instructions = ['Keep this exact line.\nAnd this second line.', 'Preserve the separate instruction.']
        exact = '\n\n'.join(instructions)
        _, fields = await self.guided(text=exact.replace('exact', 'altered').replace('\n', '\r\n'),
            context_fields=json.dumps({'core_instructions': instructions, 'sources': []}))
        before = self.events()
        rejected = await self.post('/guided-setup/create', fields)
        self.assertEqual(rejected.status_code, 409)
        self.assertEqual(self.events(), before)
        fields['text'] = exact.replace('\n', '\r\n')
        accepted = await self.post('/guided-setup/create', fields)
        self.assertEqual(accepted.status_code, 303, accepted.text)

    async def test_ollama_and_file_together_are_rejected_before_writes_and_same_token_can_be_corrected(self):
        _, fields = await self.guided(model='mistral:latest', model_path=self.pointer())
        before = self.events()
        rejected = await self.post('/guided-setup/create', fields)
        self.assertEqual(rejected.status_code, 409)
        self.assertEqual(self.events(), before)
        fields['model'] = ''
        accepted = await self.post('/guided-setup/create', fields)
        self.assertEqual(accepted.status_code, 303, accepted.text)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])

    async def test_normal_draft_absent_path_preserves_and_explicit_blank_clears_only_new_draft(self):
        path = self.pointer()
        active, location, _ = await self.saved(model_path=path)
        query = '?' + location.split('?', 1)[1]
        await self.approve_record(self.client, self.app, location)
        original_head = active.head()
        fields = {'text': '\n\n'.join(CORE), 'context_fields': json.dumps({'core_instructions': CORE, 'sources': []}),
            'source_kind': '', 'reference': '', 'draft_sha256': active.latest()['draft_sha256']}
        changed = await self.post('/draft' + query, fields)
        self.assertEqual(changed.status_code, 303, changed.text)
        self.assertEqual(active.inputs(active.latest())['model_file'], path)
        fields.update(draft_sha256=active.latest()['draft_sha256'], model_path='')
        cleared = await self.post('/draft' + query, fields)
        self.assertEqual(cleared.status_code, 303, cleared.text)
        self.assertNotIn('model_file', active.inputs(active.latest()))
        self.assertEqual(active.head(), original_head)
        self.assertEqual(original_head['details']['user_input']['model_file'], path)

    async def test_approved_file_blocks_ollama_review_before_inspection_or_send(self):
        active, location, _ = await self.saved(model_path=self.pointer())
        await self.approve_record(self.client, self.app, location)
        service = LocalOllama(active, self.fake)
        before = self.events()
        with self.assertRaisesRegex(OllamaUnavailable, 'MODEL_FILE_RUNTIME_REQUIRED'):
            service.review('mistral:latest')
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.events(), before)
        self.assertFalse(service.status()['delivery_enabled'])

    async def test_file_appearing_in_current_local_review_is_refused_after_inspection(self):
        service = self.editor.ollama
        before = self.events()
        # Simulated review-time change, not a claim of native concurrent custody.
        with patch.object(service.local, 'review', return_value={'user_input': {'model_file': self.pointer()}}):
            with self.assertRaisesRegex(ValueError, 'MODEL_FILE_RUNTIME_REQUIRED'):
                service.review('mistral:latest')
        self.assertEqual(self.fake.inspections, ['mistral:latest'])
        self.assertEqual(self.fake.sent, [])
        self.assertEqual(self.events(), before)

    async def test_missing_malicious_or_oversized_path_fails_before_writes_without_spending_token(self):
        path = self.pointer()
        _, fields = await self.guided(model_path=path)
        before = self.events()
        bad = [str(Path(self.tmp.name) / 'missing.gguf'), 'relative.gguf', '\\\\server\\private\\model.gguf',
            path + '\x00', str(Path(self.tmp.name) / ('x' * 2050)), '<script>not a path</script>']
        for invalid in bad:
            with self.subTest(kind=bad.index(invalid)):
                response = await self.post('/guided-setup/create', {**fields, 'model_path': invalid})
                self.assertEqual(response.status_code, 409)
                self.assertEqual(self.events(), before)
        accepted = await self.post('/guided-setup/create', fields)
        self.assertEqual(accepted.status_code, 303, accepted.text)
        self.assertEqual(self.fake.inspections, [])
        self.assertEqual(self.fake.sent, [])
