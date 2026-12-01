"""Real local cadence/custody consumer, fake model boundary; never real inference."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import timedelta
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path[:0] = [str(ROOT), str(ROOT/'src'), str(ROOT/'tests')]

from integrations.chatgpt.memento_events.test_local_ui import LocalUITests
from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.ollama_local import LocalOllama, LoopbackOllama, OllamaUnavailable, ORIGIN
from integrations.chatgpt.memento_events.cadence import parse
from test_cadence_delivery import Clock


class FakeOllama:
    """Simulated native loopback model host, never gateway/owner authority."""
    def __init__(self):
        self.digest = '1' * 64
        self.sent = []
        self.inspect_count = 0
        self.before_chat = None
        self.lost = False
        self.unavailable = False
        self.reply = 'I received the approved guidance. No source was opened.'

    def inspect(self, model):
        self.inspect_count += 1
        if self.unavailable:
            raise ConnectionError('raw backend detail must not escape')
        return {'model': model, 'digest': self.digest}

    def chat(self, model, messages, before_write):
        if self.before_chat:
            self.before_chat()
        with before_write():
            self.sent.append(deepcopy(messages))
        if self.lost:
            raise ConnectionError('raw uncertain detail must not escape')
        return self.reply


class LocalOllamaTests(unittest.IsolatedAsyncioTestCase):
    # Reuse the real authoring/UI helpers without inheriting/rerunning their suite.
    hidden = LocalUITests.hidden
    post = LocalUITests.post
    confirm_schedule = LocalUITests.confirm_schedule
    draft = LocalUITests.draft
    approve = LocalUITests.approve
    approve_fields = LocalUITests.approve_fields

    async def asyncSetUp(self):
        await LocalUITests.asyncSetUp(self)
        self.clock = Clock()
        self.editor.scheduler.clock = self.clock
        self.fake = FakeOllama()
        self.ollama = LocalOllama(self.editor, self.fake)

    async def prepared(self, text='\nExact owner guidance Café 🎵  \n', *, interval=False):
        await self.approve(await self.draft(text))
        fields = {'cadence': 'interval' if interval else 'once', 'time': '', 'timezone': '', 'schedule_sha256': ''}
        if interval:
            fields.update(interval_value='1', interval_unit='minutes')
        else:
            fields['once_at'] = (self.clock.now+timedelta(minutes=1)).isoformat()
        await self.confirm_schedule(fields)
        review = self.ollama.review('mistral')
        self.ollama.approve('mistral', review['confirmation_sha256'])
        return review

    async def test_default_off_and_no_model_call(self):
        self.assertEqual(self.ollama.status()['state'], 'OFF')
        self.assertEqual(self.ollama.run_due(), {'status': 'OFF'})
        self.assertEqual(self.fake.inspect_count, 0)
        await self.draft('unapproved draft')
        with self.assertRaises(ValueError):
            self.ollama.review('mistral')
        self.assertFalse(self.ollama.status()['delivery_enabled'])

    async def test_saved_choice_survives_fresh_process_without_contact_or_authority(self):
        self.fake.unavailable = True
        status = self.ollama.save_model('mistral')
        self.assertEqual(status['saved_model'], 'mistral:latest')
        self.assertEqual(status['state'], 'OFF')
        self.assertFalse(status['delivery_enabled'])
        self.assertEqual(self.fake.inspect_count, 0)
        self.assertEqual(self.fake.sent, [])
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
            '--choice-status', str(self.root)], capture_output=True, timeout=30, check=True)
        self.assertEqual(result.stderr, b'')
        self.assertEqual(json.loads(result.stdout), {'saved_model': 'mistral:latest',
            'state': 'OFF', 'delivery_enabled': False, 'inspections': 0, 'sent': 0})

    async def test_invalid_choice_is_rejected_and_saved_choice_does_not_change_active_grant(self):
        self.ollama.save_model('mistral')
        for value in (None, '', 'mistral with spaces', '<model>', 'x' * 200, 'x' * 201):
            with self.assertRaises(OllamaUnavailable):
                self.ollama.save_model(value)
            self.assertEqual(self.ollama.status()['saved_model'], 'mistral:latest')
        await self.prepared()
        before = self.ollama._config()
        calls = self.fake.inspect_count
        result = self.ollama.save_model('other:local')
        self.assertEqual(self.ollama._config(), before)
        self.assertEqual(result['saved_model'], 'other:local')
        self.assertEqual(result['model'], 'mistral:latest')
        self.assertTrue(result['delivery_enabled'])
        self.assertEqual(self.fake.inspect_count, calls)
        self.assertEqual(self.fake.sent, [])

    async def test_exact_approved_prompt_and_separate_response_receipt(self):
        text = '\nExact instructions <data> 🎵  \n'
        review = await self.prepared(text)
        self.assertEqual(review['origin'], ORIGIN)
        self.assertEqual(review['model'], 'mistral:latest')
        self.assertEqual(review['local_review']['text'], text)
        self.assertIn(text, json.loads(review['prompt_preview'])[1]['content'])
        active_checks = []
        self.fake.before_chat = lambda: active_checks.append(self.ollama.status()['check_in_progress'])
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.assertEqual(self.fake.sent[0][1]['content'], text)
        status = self.ollama.status()
        self.assertEqual(active_checks, [True])
        self.assertFalse(status['check_in_progress'])
        self.assertEqual(status['attempts'][0]['response'], self.fake.reply)
        self.assertEqual(status['attempts'][0]['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        self.assertEqual(status['attempts'][0]['source_use'], 'NOT_VERIFIED')
        self.assertEqual(status['action'], 'NOT_ESTABLISHED')
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')
        self.assertEqual(len(self.fake.sent), 1)

    async def test_changed_review_or_model_digest_denied_before_attempt(self):
        review = await self.prepared()
        self.fake.digest = '2' * 64
        with self.assertRaises(OllamaUnavailable):
            self.ollama.approve('mistral', review['confirmation_sha256'])
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'BLOCKED')
        self.assertEqual(self.ollama.status()['attempts'], [])
        self.assertEqual(self.fake.sent, [])

    async def test_unavailable_and_revoke_block_without_body(self):
        await self.prepared()
        self.clock.now += timedelta(minutes=1)
        self.fake.unavailable = True
        with self.assertRaisesRegex(OllamaUnavailable, '^OLLAMA_UNAVAILABLE$'):
            self.ollama.review('mistral')
        self.assertEqual(self.ollama.run_due()['status'], 'BLOCKED')
        self.assertEqual(self.ollama.status()['last_check'], {'status': 'BLOCKED', 'diagnostic': 'MV-OLLAMA-UNAVAILABLE'})
        self.assertEqual(self.ollama.status()['attempts'], [])
        self.fake.unavailable = False
        await self.post('/revoke', {'approval_sha256': self.editor.head()['digest']})
        self.assertEqual(self.ollama.run_due()['status'], 'BLOCKED')
        self.assertEqual(self.fake.sent, [])

    async def test_replacement_approval_blocks_old_destination(self):
        await self.prepared()
        await self.approve(await self.draft('Changed approved guidance'))
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.status()['state'], 'APPROVAL_CHANGED')
        self.assertEqual(self.ollama.run_due()['status'], 'BLOCKED')
        self.assertEqual(self.fake.sent, [])

    async def test_unapproved_draft_does_not_replace_approved_version(self):
        await self.prepared('Still approved')
        await self.draft('Unapproved replacement')
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.assertEqual(self.fake.sent[0][1]['content'], 'Still approved')

    async def test_pause_at_body_boundary_and_close_fail_closed(self):
        await self.prepared()
        self.clock.now += timedelta(minutes=1)
        self.fake.before_chat = self.ollama.pause
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(self.fake.sent, [])
        self.assertFalse(self.ollama.status()['delivery_enabled'])
        self.ollama.close()
        self.assertEqual(self.ollama.run_due()['status'], 'OFF')

    async def test_revoke_at_body_boundary_fences_body(self):
        await self.prepared()
        self.clock.now += timedelta(minutes=1)
        self.fake.before_chat = lambda: self.editor.content.revoke(self.editor.principal, self.editor.profile_id,
                                                    expected_approval_sha256=self.editor.head()['digest'])
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(self.fake.sent, [])

    async def test_unknown_first_send_fresh_process_no_replay_second_occurrence(self):
        await self.prepared(interval=True)
        self.clock.now += timedelta(minutes=1)
        self.fake.lost = True
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), '')
        self.assertEqual(len(self.fake.sent), 1)
        self.assertEqual(self.ollama.status()['attempts'][0]['receipt'], 'NOT_ESTABLISHED')
        # Real fresh Python process: only public state path/time are arguments.
        first = self.reopen_child(self.clock.now.isoformat())
        self.assertEqual(first, {'status': 'NOT_DUE_OR_ALREADY_ATTEMPTED', 'sent': 0})
        self.clock.now += timedelta(minutes=1)
        second = self.reopen_child(self.clock.now.isoformat())
        self.assertEqual(second, {'status': 'MODEL_RESPONDED', 'sent': 1})
        final = self.ollama.status()['attempts']
        self.assertEqual(len(final), 2)
        self.assertEqual(final[1]['status'], 'UNKNOWN')
        self.assertEqual(final[0]['status'], 'MODEL_RESPONDED')
        self.assertNotEqual(final[0]['occurrence_id'], final[1]['occurrence_id'])

    def reopen_child(self, when):
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                 '--reopen', str(self.root), when], capture_output=True, timeout=30, check=True)
        self.assertEqual(result.stderr, b'')
        return json.loads(result.stdout)

    async def test_lost_local_ack_keeps_observed_model_reply(self):
        await self.prepared()
        self.clock.now += timedelta(minutes=1)
        with patch.object(self.ollama.local, 'acknowledge', side_effect=RuntimeError('lost ack')):
            result = self.ollama.run_due()
        self.assertEqual(result['status'], 'MODEL_RESPONDED')
        item = self.ollama.status()['attempts'][0]
        self.assertEqual(item['response'], self.fake.reply)
        self.assertEqual(item['receipt'], 'NOT_ESTABLISHED')
        self.assertEqual(self.ollama.run_due()['status'], 'NOT_DUE_OR_ALREADY_ATTEMPTED')

    async def test_reapproval_keeps_prior_model_reply_and_unknown_history(self):
        review = await self.prepared(interval=True)
        self.clock.now += timedelta(minutes=1)
        self.assertEqual(self.ollama.run_due()['status'], 'MODEL_RESPONDED')
        self.clock.now += timedelta(minutes=1)
        self.fake.lost = True
        self.assertEqual(self.ollama.run_due()['status'], 'UNKNOWN')
        self.fake.digest = '2' * 64
        replacement = self.ollama.review('other-local-model')
        self.ollama.approve('other-local-model', replacement['confirmation_sha256'])
        calls = self.fake.inspect_count
        status = LocalOllama(self.editor, self.fake).status()
        self.assertEqual(self.fake.inspect_count, calls)  # history is read-only, offline
        self.assertEqual(status['model'], 'other-local-model:latest')
        self.assertEqual(status['attempts'], [])
        self.assertEqual(len(status['history']), 2)
        uncertain, replied = status['history']
        self.assertEqual(uncertain['status'], 'UNKNOWN')
        self.assertIsNone(uncertain['response'])
        self.assertEqual(uncertain['receipt'], 'NOT_ESTABLISHED')
        self.assertEqual(replied['status'], 'MODEL_RESPONDED')
        self.assertEqual(replied['response'], self.fake.reply)
        self.assertEqual(replied['receipt'], 'LOCAL_CONSUMER_ACKNOWLEDGED')
        for item in status['history']:
            self.assertEqual(item['model'], 'mistral:latest')
            self.assertEqual(item['model_digest'], '1' * 64)
            self.assertEqual(item['destination'], review['destination'])
            self.assertEqual(item['source_use'], 'NOT_VERIFIED')
        self.assertNotEqual(status['history'][0]['occurrence_id'], status['history'][1]['occurrence_id'])


class LoopbackOllamaContractTests(unittest.TestCase):
    def test_cloud_metadata_and_missing_local_model_details_refuse(self):
        host = LoopbackOllama()
        tags = {'models': [{'name': 'mistral:latest', 'digest': '1'*64, 'size': 123}]}
        details = {'model_info': {'general.architecture': 'llama'}, 'details': {'format': 'gguf'}}
        with patch.object(host, '_request', side_effect=[tags, details]):
            self.assertEqual(host.inspect('mistral')['digest'], '1'*64)
        for field in ('remote_host', 'remote_model'):
            row = deepcopy(tags); row['models'][0][field] = 'upstream'
            with patch.object(host, '_request', return_value=row):
                with self.assertRaises(OllamaUnavailable): host.inspect('mistral')
            shown = {**details, field: 'upstream'}
            with patch.object(host, '_request', side_effect=[tags, shown]):
                with self.assertRaises(OllamaUnavailable): host.inspect('mistral')
        with patch.object(host, '_request', side_effect=[tags, {}]):
            with self.assertRaises(OllamaUnavailable): host.inspect('mistral')

    def test_model_response_requires_complete_local_assistant_text(self):
        from contextlib import nullcontext
        host = LoopbackOllama()
        good = {'model': 'mistral:latest', 'done': True, 'message': {'role': 'assistant', 'content': 'Bounded answer'}}
        with patch.object(host, '_request', return_value=good):
            self.assertEqual(host.chat('mistral:latest', [], nullcontext), 'Bounded answer')
        bad = [{**good, 'done': False}, {**good, 'remote_host': 'cloud'},
               {**good, 'model': 'other'}, {**good, 'message': {'role': 'assistant', 'content': '', 'tool_calls': []}},
               {**good, 'message': {'role': 'assistant', 'content': 'call', 'tool_calls': [{'function': 'x'}]}}]
        for response in bad:
            with patch.object(host, '_request', return_value=response):
                with self.assertRaises(OllamaUnavailable): host.chat('mistral:latest', [], nullcontext)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--choice-status':
        editor = create_app(Path(sys.argv[2])).state.editor
        fake = FakeOllama()
        fake.unavailable = True
        result = LocalOllama(editor, fake).status()
        print(json.dumps({key: result[key] for key in ('saved_model', 'state', 'delivery_enabled')}
            | {'inspections': fake.inspect_count, 'sent': len(fake.sent)}))
    elif len(sys.argv) == 4 and sys.argv[1] == '--reopen':
        clock = Clock(); clock.now = parse(sys.argv[3])
        editor = create_app(Path(sys.argv[2]), clock=clock).state.editor
        fake = FakeOllama()
        consumer = LocalOllama(editor, fake)
        result = consumer.run_due()
        print(json.dumps({'status': result['status'], 'sent': len(fake.sent)}))
    else:
        unittest.main()
