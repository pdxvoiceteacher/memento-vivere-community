"""Bounded, listener-free source-bundle checks. Run with python -I -B."""
from contextlib import ExitStack
import importlib.abc
import importlib.machinery
import importlib.metadata
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if not sys.flags.isolated or not sys.dont_write_bytecode:
    raise SystemExit('Run: python -I -B tests/run_checks.py')
sys.path[:0] = [str(ROOT / 'src'), str(ROOT), str(ROOT / 'tests')]
PROJECTS = {'triadicbrain', 'integrations', 'uvlm_module_contract', 'uvlm_tiaip_cl_module', 'coherence'}
reads = set()


class BundleOnlyImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] not in PROJECTS:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is None:
            raise ImportError(f'Project dependency absent from bundle: {fullname}')
        locations = ([spec.origin] if spec.origin else []) + list(spec.submodule_search_locations or [])
        for value in locations:
            if not Path(value).resolve().is_relative_to(ROOT):
                raise ImportError(f'Outside-tree project dependency: {fullname}')
        return spec


def audit(event, args):
    # Native custody also opens names relative to a directory file descriptor;
    # those names must not be misreported as paths relative to this checkout.
    if event == 'open' and isinstance(args[0], str) and Path(args[0]).is_absolute():
        path = Path(args[0]).resolve()
        if path.is_relative_to(ROOT):
            reads.add(str(path.relative_to(ROOT)))


sys.meta_path.insert(0, BundleOnlyImports())
sys.addaudithook(audit)
with ExitStack() as stack:
    stack.enter_context(patch.object(socket.socket, 'connect', side_effect=AssertionError('NO_NETWORK')))
    stack.enter_context(patch.object(socket.socket, 'bind', side_effect=AssertionError('NO_LISTENER')))
    from integrations.chatgpt.memento_events.local_ui import create_app
    assert not any('fixture' in name or '.test_' in name for name in sys.modules
                   if name.split('.')[0] in PROJECTS), 'Production imported a fixture/test'
    suite = unittest.defaultTestLoader.loadTestsFromName('integrations.chatgpt.memento_events.test_local_ui')
    from test_principle_editor import PrincipleEditorTests
    suite.addTests(PrincipleEditorTests(name) for name in sorted(PrincipleEditorTests.__dict__)
                   if name.startswith('test_principle_'))
    from test_variable_input import VariableInputTests
    suite.addTests(VariableInputTests(name) for name in sorted(VariableInputTests.__dict__)
                   if name.startswith('test_variable_'))
    from test_cadence_delivery import CadenceDeliveryTests, TransportTests
    suite.addTests(CadenceDeliveryTests(name) for name in sorted(CadenceDeliveryTests.__dict__)
                   if name.startswith(('test_cadence_', 'test_delivery_')))
    suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(TransportTests))
    result = unittest.TextTestRunner(verbosity=2).run(suite)

project_modules = {}
for name, module in sorted(sys.modules.items()):
    if name.split('.')[0] not in PROJECTS:
        continue
    filename = getattr(module, '__file__', None)
    if filename:
        path = Path(filename).resolve()
        assert path.is_relative_to(ROOT), f'Outside-tree dependency: {name}'
        project_modules[name] = str(path.relative_to(ROOT))
resources = sorted(path for path in reads if not path.endswith(('.py', '.pyc')))
assert not resources, f'Unexpected bundled resource reads: {resources}'
print(json.dumps({'tests_run': result.testsRun, 'passed': result.wasSuccessful(),
    'python': sys.version.split()[0],
    'dependencies': {p: importlib.metadata.version(p) for p in ('starlette','uvicorn','jsonschema','httpx')},
    'project_modules': project_modules, 'bundled_non_python_resource_reads': resources,
    'network_and_listener_calls': 'BLOCKED',
    'outside_tree_project_imports': 'REJECTED'}, indent=2))
raise SystemExit(not result.wasSuccessful())
