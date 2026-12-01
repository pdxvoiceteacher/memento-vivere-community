"""Optional test-only Standard Webhooks gate; requires requirements-interop.txt."""
from contextlib import ExitStack
import importlib.metadata
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if not sys.flags.isolated or not sys.dont_write_bytecode:
    raise SystemExit("Run: python -I -B tests/run_standardwebhooks_interop.py")
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
if importlib.metadata.version("standardwebhooks") != "1.1.0":
    raise SystemExit("The optional gate requires pinned standardwebhooks 1.1.0")
with ExitStack() as stack:
    for target in ("socket.socket.connect", "socket.socket.bind", "socket.getaddrinfo"):
        stack.enter_context(patch(target, side_effect=AssertionError("NO_NETWORK_OR_LISTENER")))
    suite = unittest.defaultTestLoader.loadTestsFromName("test_standardwebhooks_interop")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not result.wasSuccessful())
