"""Source-bound, network/listener-free standalone auth qualification."""
from pathlib import Path
import importlib.metadata
import json
import socket
import sys
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
assert sys.flags.isolated and sys.dont_write_bytecode, 'Use python -I -B tests/run_standalone_host_checks.py'
sys.path[:0]=[str(ROOT),str(ROOT/'src'),str(ROOT/'tests')]
with patch.object(socket.socket,'connect',side_effect=AssertionError('NO_NETWORK')),patch.object(socket.socket,'bind',side_effect=AssertionError('NO_LISTENER')):
    suite=unittest.defaultTestLoader.loadTestsFromNames(['test_standalone_host', 'test_subscriptions', 'test_owner_editor', 'test_host_paths'])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
for name,module in sys.modules.items():
    if name.split('.')[0] not in {'integrations','triadicbrain'}:continue
    path=getattr(module,'__file__',None)
    if path:assert Path(path).resolve().is_relative_to(ROOT),'Outside-tree project import: '+name
print(json.dumps({'tests_run':result.testsRun,'passed':result.wasSuccessful(),
    'mcp':importlib.metadata.version('mcp'),'network_and_listener_calls':'BLOCKED',
    'scope':'actual MCP ASGI JWT owner read/subscription/cadence/dispatch + registry and editor regressions; controlled callback IO; no installed issuer/tunnel',
    'dependencies':{name:importlib.metadata.version(name) for name in ('mcp','PyJWT','cryptography','pydantic','anyio','standardwebhooks','starlette','uvicorn','httpx')}},indent=2))
raise SystemExit(not result.wasSuccessful())
