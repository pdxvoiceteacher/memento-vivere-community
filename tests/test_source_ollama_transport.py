"""Real adapter validation/request construction; fake HTTP result, no inference."""
from contextlib import nullcontext
from copy import deepcopy
import unittest
from unittest.mock import patch

from integrations.chatgpt.memento_events.ollama_local import LoopbackOllama, OllamaUnavailable
from integrations.chatgpt.memento_events.source_documents import SourceError


class SourceOllamaTransportTests(unittest.TestCase):
    def test_context_is_observed_and_bounded_without_global_configuration(self):
        host = LoopbackOllama()
        shown = {'model_info': {'general.architecture': 'llama', 'llama.context_length': 131072}}
        with patch.object(host, '_request', return_value=shown) as request:
            self.assertEqual(host.source_context('mistral'), 32768)
            request.assert_called_once_with('POST', '/api/show', {'model': 'mistral:latest', 'verbose': False})
        for info in ({}, {'general.architecture': 'llama', 'llama.context_length': True},
                     {'general.architecture': 'llama', 'llama.context_length': 2048}):
            with self.subTest(info=info), patch.object(host, '_request', return_value={'model_info': info}):
                with self.assertRaisesRegex(OllamaUnavailable, 'SOURCE_CONTEXT_UNAVAILABLE'):
                    host.source_context('mistral')
        with patch.object(host, '_request', return_value={**shown, 'remote_host': 'cloud'}):
            with self.assertRaisesRegex(OllamaUnavailable, 'LOCAL_MODEL_ONLY'):
                host.source_context('mistral')

    @staticmethod
    def complete():
        return {'model': 'mistral:latest', 'done': True, 'done_reason': 'stop', 'prompt_eval_count': 100,
                'message': {'role': 'assistant', 'content': 'A source-specific answer.'}}

    def test_source_chat_preserves_complete_text_and_native_body_fence(self):
        host = LoopbackOllama()
        messages = [{'role': 'user', 'content': 'Exact source text Café 🎵\n'}]
        with patch.object(host, '_request', return_value=self.complete()) as request:
            self.assertEqual(host.chat_sources('mistral:latest', messages, nullcontext, 4096),
                             'A source-specific answer.')
            args, kwargs = request.call_args
            self.assertEqual(args, ('POST', '/api/chat', {'model': 'mistral:latest', 'messages': messages,
                'stream': False, 'keep_alive': 0,
                'options': {'temperature': 0, 'num_predict': 1024, 'num_ctx': 4096}}))
            self.assertIs(kwargs['before_write'], nullcontext)
            self.assertEqual(kwargs['seconds'], 120)
        with patch.object(host, '_request') as request:
            with self.assertRaises(SourceError) as denied:
                host.chat_sources('mistral:latest', [{'content': 'x' * 4096}], nullcontext, 4096)
            self.assertEqual(denied.exception.code, 'SOURCE_CONTEXT_TOO_LARGE')
            request.assert_not_called()

    def test_incomplete_remote_tool_or_ambiguous_reply_is_rejected(self):
        host = LoopbackOllama()
        good = self.complete()
        bad = [{**good, 'done': False}, {**good, 'done_reason': 'length'},
               {**good, 'prompt_eval_count': None}, {**good, 'prompt_eval_count': True},
               {**good, 'prompt_eval_count': 3073}, {**good, 'model': 'other'},
               {**good, 'message': {'role': 'assistant', 'content': 'tools', 'tool_calls': [{}]}},
               {**good, 'message': {'role': 'assistant', 'content': ''}},
               {**good, 'remote_model': 'cloud'}]
        for result in bad:
            with self.subTest(result=result), patch.object(host, '_request', return_value=deepcopy(result)):
                with self.assertRaises(OllamaUnavailable):
                    host.chat_sources('mistral:latest', [], nullcontext, 4096)
