"""Read-only runtime catalog; fake Ollama and synthetic local custody only.

No model/server starts, inference, downloads, network, owner data or delivery.
"""
from contextlib import closing
from copy import deepcopy
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import httpx
from starlette.routing import Route

from integrations.chatgpt.memento_events.local_ui import create_app
from integrations.chatgpt.memento_events.model_discovery import model_select, models
from integrations.chatgpt.memento_events.ollama_local import LocalOllama, LoopbackOllama, OllamaUnavailable


BASE = 'http://127.0.0.1:8768'


def entry(name='mistral:latest', digest='a' * 64, **extra):
    return {'name': name, 'digest': digest, 'size': 123, **extra}


class CatalogTests(unittest.TestCase):
    def test_exact_local_runtime_identities_sorted_with_one_fixed_read(self):
        host = LoopbackOllama()
        with patch.object(host, '_request', return_value={'models': [
                entry('zeta:local', 'b' * 64), entry('vendor/Alpha:latest')]}) as request:
            self.assertEqual(host.catalog(), [
                {'name': 'vendor/Alpha:latest', 'digest': 'a' * 64},
                {'name': 'zeta:local', 'digest': 'b' * 64}])
            request.assert_called_once_with('GET', '/api/tags')

    def test_remote_entries_filtered_without_exposing_remote_metadata(self):
        host = LoopbackOllama()
        with patch.object(host, '_request', return_value={'models': [entry(),
                entry('remote:cloud', remote_host='private-upstream'),
                entry('other:cloud', remote_model='upstream-model')]}):
            self.assertEqual(host.catalog(), [{'name': 'mistral:latest', 'digest': 'a' * 64}])
        with patch.object(host, '_request', return_value={'models': [entry('remote:cloud', remote_host='cloud')]}):
            self.assertEqual(host.catalog(), [])

    def test_empty_catalog_is_an_observation_not_a_selection(self):
        host = LoopbackOllama()
        with patch.object(host, '_request', return_value={'models': []}):
            self.assertEqual(host.catalog(), [])

    def test_malformed_or_duplicate_local_catalog_fails_closed(self):
        host = LoopbackOllama()
        bad = [None, {}, {'models': {}}, {'models': [None]}, {'models': [entry()] * 4097},
            {'models': [entry(), entry()]}, {'models': [entry('mistral')]},
            {'models': [entry('bad name:latest')]}, {'models': [entry('x' * 201 + ':latest')]},
            {'models': [entry(digest='A' * 64)]}, {'models': [entry(digest='a' * 63)]},
            {'models': [entry(size=True)]}, {'models': [entry(size=0)]}]
        for value in bad:
            with self.subTest(value_type=type(value).__name__), patch.object(host, '_request', return_value=value):
                with self.assertRaises(OllamaUnavailable):
                    host.catalog()

    def test_discovery_never_replaces_final_selected_model_inspection(self):
        host = LoopbackOllama()
        tags = {'models': [entry()]}
        details = {'model_info': {'general.architecture': 'llama'}, 'details': {'format': 'gguf'}}
        with patch.object(host, '_request', side_effect=[tags, tags, details]) as request:
            self.assertEqual(host.catalog()[0]['digest'], 'a' * 64)
            self.assertEqual(host.inspect('mistral'), {'model': 'mistral:latest', 'digest': 'a' * 64})
            self.assertEqual([call.args[:2] for call in request.call_args_list],
                [('GET', '/api/tags'), ('GET', '/api/tags'), ('POST', '/api/show')])


class Capture(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.text = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


class SelectorTests(unittest.TestCase):
    def test_blank_does_not_choose_a_model_and_refresh_is_not_a_submit(self):
        parsed = Capture()
        parsed.feed(model_select(''))
        options = [attrs for tag, attrs in parsed.tags if tag == 'option']
        self.assertEqual(options, [{'value': '', 'selected': None}])
        select = next(attrs for tag, attrs in parsed.tags if tag == 'select')
        self.assertEqual(select['name'], 'model')
        self.assertIn('required', select)
        self.assertIn(('button', {'type': 'button', 'class': 'secondary', 'data-model-refresh': None}), parsed.tags)

    def test_saved_exact_choice_and_all_attribute_text_are_escaped(self):
        value = 'missing"><script>not executable</script>'
        parsed = Capture()
        html = model_select(value, name='m"odel', label='Local <model>', id_prefix='pick"er')
        parsed.feed(html)
        self.assertNotIn('<script>', html)
        self.assertFalse(any(tag == 'script' for tag, _ in parsed.tags))
        self.assertEqual(next(attrs for tag, attrs in parsed.tags if tag == 'select')['name'], 'm"odel')
        self.assertEqual([attrs for tag, attrs in parsed.tags if tag == 'option'][-1], {'value': value, 'selected': None})
        self.assertIn('(saved choice; refresh to check availability)', ''.join(parsed.text))


class FakeCatalog:
    """Simulated loopback list; no inference or model inspection is permitted."""
    def __init__(self):
        self.rows = [{'name': 'mistral:latest', 'digest': 'a' * 64}]
        self.calls = 0
        self.error = None

    def catalog(self):
        self.calls += 1
        if self.error:
            raise self.error
        return deepcopy(self.rows)

    def inspect(self, *_):
        raise AssertionError('DISCOVERY_MUST_NOT_INSPECT_OR_APPROVE')

    def chat(self, *_):
        raise AssertionError('DISCOVERY_MUST_NOT_SEND')


class DiscoveryEndpointTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.app = create_app(Path(self.tmp.name) / 'state')
        self.editor = self.app.state.editor
        self.fake = FakeCatalog()
        self.editor._ollama = LocalOllama(self.editor, self.fake)
        # The shared handler is qualified under the maintained editor guards;
        # root wiring may already contain this same route while we run offline.
        if not any(route.path == '/ollama/models' for route in self.app.routes):
            async def endpoint(request):
                return await models(self.editor, request)
            self.app.router.routes.append(Route('/ollama/models', endpoint, methods=['GET']))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app,
            client=('127.0.0.1', 9)), base_url=BASE)
        self.addAsyncCleanup(self.client.aclose)

    def snapshot(self):
        with closing(self.editor.store.connect()) as db:
            return '\n'.join(db.iterdump())

    async def test_success_empty_and_repeated_read_leave_custody_and_delivery_unchanged(self):
        before = self.snapshot()
        for _ in range(2):
            response = await self.client.get('/ollama/models')
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {'status': 'AVAILABLE', 'models': self.fake.rows})
            self.assertEqual(response.headers['cache-control'], 'no-store')
        self.fake.rows = []
        empty = await self.client.get('/ollama/models')
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json()['models'], [])
        self.assertEqual(self.fake.calls, 3)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

    async def test_unavailable_reply_is_sanitized_and_does_not_write_or_fallback(self):
        before = self.snapshot()
        self.fake.error = RuntimeError('PRIVATE_BACKEND_PAYLOAD_<secret>')
        response = await self.client.get('/ollama/models')
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()['status'], 'UNAVAILABLE')
        self.assertEqual(response.json()['models'], [])
        self.assertNotIn('PRIVATE_BACKEND', response.text)
        self.assertEqual(self.fake.calls, 1)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.editor.ollama.status()['delivery_enabled'])

    async def test_cross_origin_host_and_method_refused_before_catalog_contact(self):
        for headers in ({'Origin': 'https://outside.invalid'}, {'Host': 'localhost:8768'},
                {'Sec-Fetch-Site': 'cross-site'}):
            response = await self.client.get('/ollama/models', headers=headers)
            self.assertEqual(response.status_code, 403)
        response = await self.client.post('/ollama/models', headers={'Origin': BASE})
        self.assertEqual(response.status_code, 405)
        self.assertEqual(self.fake.calls, 0)

    async def test_authenticated_owner_mode_does_not_fallback_to_local_transport(self):
        self.editor.owner_bound = True
        before = self.snapshot()
        response = await self.client.get('/ollama/models')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['models'], [])
        self.assertEqual(self.fake.calls, 0)
        self.assertEqual(self.snapshot(), before)
