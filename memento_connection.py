"""Print an offline connection readiness report from explicit public inputs."""
from pathlib import Path
import argparse
import json
import sys

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT), str(ROOT / 'src')]

from integrations.chatgpt.memento_events.connection_plan import assess
from integrations.chatgpt.memento_events.host_paths import read_configuration_file
from integrations.chatgpt.memento_events.standalone_host import read_configuration
from triadicbrain.assurance.linux_store import wire_object


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--issuer-metadata', type=Path, required=True, help='Saved public provider discovery JSON; no tokens')
    parser.add_argument('--client-metadata', type=Path, required=True, help='Public client configuration; no secret')
    args = parser.parse_args()
    try:
        config, _, _ = read_configuration(read_configuration_file(args.config), require_enabled=False)
        metadata = wire_object(read_configuration_file(args.issuer_metadata), maximum_bytes=65536)
        client = wire_object(read_configuration_file(args.client_metadata), maximum_bytes=65536)
        allowed = {'client_id', 'redirect_uris', 'token_endpoint_auth_method', 'registration_mode', 'resource'}
        if set(client) != allowed:
            raise ValueError('PUBLIC_CLIENT_FIELDS_ONLY')
        result = assess(config, metadata, client)
    except (ValueError, PermissionError, OSError, TypeError, KeyError):
        result = {'status': 'BLOCKED', 'reason': 'PUBLIC_CONFIGURATION_OR_ADMISSION_INVALID',
                  'network_attempted': False}
    print(json.dumps(result, indent=2))
    return 2 if result['status'] == 'BLOCKED' else 0


if __name__ == '__main__':
    raise SystemExit(main())
