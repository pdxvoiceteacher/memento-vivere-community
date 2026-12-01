"""Offline comparison of operator-supplied PUBLIC OAuth metadata.

Never discovers URLs, registers clients, fetches keys, reads bearer tokens or
starts a tunnel. Metadata assertions are not proof of provider behavior.
"""
from urllib.parse import urlsplit
from integrations.chatgpt.request_auth import READ_SCOPE


def assess(config, metadata, client):
    if type(config) is not dict or type(metadata) is not dict or type(client) is not dict:
        return {'status': 'BLOCKED', 'reason': 'METADATA_OBJECTS_REQUIRED', 'network_attempted': False}
    if any(type(config.get(k)) is not str for k in ('issuer', 'oauth_client', 'resource')):
        return {'status': 'BLOCKED', 'reason': 'CONFIGURATION_STRINGS_REQUIRED', 'network_attempted': False}
    arrays = ('code_challenge_methods_supported', 'grant_types_supported',
        'response_types_supported', 'scopes_supported', 'token_endpoint_auth_methods_supported')
    for obj, keys in ((metadata, arrays), (client, ('redirect_uris',))):
        for key in keys:
            value = obj.get(key, [])
            if type(value) is not list or any(type(item) is not str or not item for item in value):
                return {'status': 'BLOCKED', 'reason': 'EXACT_STRING_ARRAY_REQUIRED', 'network_attempted': False}
    checks = []

    def require(name, condition):
        checks.append({'check': name, 'status': 'DECLARED' if condition else 'MISSING_OR_MISMATCH'})

    def https(value):
        if not isinstance(value, str):
            return False
        try:
            p = urlsplit(value)
            return p.scheme == 'https' and bool(p.hostname) and not p.username and not p.password and not p.fragment
        except ValueError:
            return False

    require('exact_issuer', metadata.get('issuer') == config['issuer'])
    for field in ('authorization_endpoint', 'token_endpoint', 'jwks_uri'):
        require(field, https(metadata.get(field)))
    require('pkce_s256', 'S256' in metadata.get('code_challenge_methods_supported', []))
    require('authorization_code', 'authorization_code' in metadata.get('grant_types_supported', []))
    require('refresh_token', 'refresh_token' in metadata.get('grant_types_supported', []))
    require('code_response', 'code' in metadata.get('response_types_supported', []))
    require('read_scope', READ_SCOPE in metadata.get('scopes_supported', []))
    require('exact_client_id', client.get('client_id') == config['oauth_client'])
    redirects = client.get('redirect_uris')
    require('exact_redirect_allowlist_supplied', isinstance(redirects, list) and len(redirects) == 1 and https(redirects[0]))
    method = client.get('token_endpoint_auth_method')
    require('token_endpoint_auth_method', method in ('none', 'private_key_jwt', 'client_secret_post', 'client_secret_basic') and
        method in metadata.get('token_endpoint_auth_methods_supported', []))
    registration = client.get('registration_mode')
    require('registration_path', registration == 'predefined' or
        (registration == 'cimd' and metadata.get('client_id_metadata_document_supported') is True and
         https(client.get('client_id')) and method in ('none', 'private_key_jwt')) or
        (registration == 'dcr' and https(metadata.get('registration_endpoint'))))
    require('resource_binding', client.get('resource') == config['resource'])
    return {'status': 'METADATA_DECLARED_NOT_CONNECTED' if all(c['status'] == 'DECLARED' for c in checks) else 'BLOCKED',
        'checks': checks, 'protected_resource_metadata': {
            'resource': config['resource'], 'authorization_servers': [config['issuer']],
            'scopes_supported': [READ_SCOPE]},
        'still_requires': ['Authenticate public verification key and kid outside this app',
            'Verify issued AND refreshed RS256 at+jwt access-token claims against exact local owner mapping',
            'Verify actual ChatGPT client redirect URI and resource parameter handling',
            'Verify target Dot account and tunnel workspace association',
            'Qualify native host before approved launch; verify public metadata routing',
            'Establish one Dot subscription and independently observe receipt and action'],
        'network_attempted': False, 'credentials_created': False, 'listener_started': False}
