import unittest
from integrations.chatgpt.memento_events.connection_plan import assess


class ConnectionPlanTests(unittest.TestCase):
    def test_missing_metadata_cannot_claim_connection(self):
        result = assess({'issuer': 'https://issuer.example/', 'oauth_client': 'client',
            'resource': 'https://resource.example/mcp'}, {}, {})
        self.assertEqual(result['status'], 'BLOCKED')
        self.assertFalse(result['network_attempted'])

    def test_matching_declarations_still_are_not_connection_proof(self):
        config = {'issuer': 'https://issuer.example/', 'oauth_client': 'client', 'resource': 'https://resource.example/mcp'}
        metadata = {'issuer': config['issuer'], 'authorization_endpoint': 'https://issuer.example/authorize',
            'token_endpoint': 'https://issuer.example/token', 'jwks_uri': 'https://issuer.example/keys',
            'code_challenge_methods_supported': ['S256'], 'grant_types_supported': ['authorization_code', 'refresh_token'],
            'response_types_supported': ['code'], 'scopes_supported': ['control-anchor:read'],
            'token_endpoint_auth_methods_supported': ['none']}
        client = {'client_id': 'client', 'redirect_uris': ['https://chatgpt.com/actual-redirect'],
            'token_endpoint_auth_method': 'none', 'registration_mode': 'predefined', 'resource': config['resource']}
        result = assess(config, metadata, client)
        self.assertEqual(result['status'], 'METADATA_DECLARED_NOT_CONNECTED')
        metadata['issuer'] = 'https://issuer.example'
        self.assertEqual(assess(config, metadata, client)['status'], 'BLOCKED')

    def test_malformed_objects_and_exact_array_shapes(self):
        config = {'issuer': 'https://issuer.example/', 'oauth_client': 'client', 'resource': 'https://resource.example/mcp'}
        for obj in (None, 'metadata', [], 42):
            self.assertEqual(assess(config, obj, {})['status'], 'BLOCKED')
            self.assertEqual(assess(config, {}, obj)['status'], 'BLOCKED')
        for field in ('code_challenge_methods_supported', 'grant_types_supported', 'response_types_supported', 'scopes_supported', 'token_endpoint_auth_methods_supported'):
            for malformed in (None, 'S256 authorization_code refresh_token code control-anchor:read none', [None], [1], {'S256': True}):
                self.assertEqual(assess(config, {field: malformed}, {})['status'], 'BLOCKED')
        self.assertEqual(assess(config, {}, {'redirect_uris': None})['status'], 'BLOCKED')
