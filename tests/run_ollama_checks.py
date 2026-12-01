"""Focused local-model join; fake Ollama, no model/listener/credential operation."""
from pathlib import Path
import sys

if not sys.flags.isolated or not sys.dont_write_bytecode:
    raise SystemExit('Use python -I -B tests/run_ollama_checks.py')
sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_journey_checks import worker

raise SystemExit(worker(['test_ollama_local', 'test_ollama_ui', 'test_ollama_lifecycle']))
