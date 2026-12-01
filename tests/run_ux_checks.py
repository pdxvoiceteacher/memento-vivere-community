"""Focused guided-editor regressions; fake transport and no application network."""
from pathlib import Path
import sys

if not sys.flags.isolated or not sys.dont_write_bytecode:
    raise SystemExit('Use python -I -B tests/run_ux_checks.py')
sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_journey_checks import worker

raise SystemExit(worker(['integrations.chatgpt.memento_events.test_local_ui',
    'test_records', 'test_owner_editor', 'test_guided_ux', 'test_agent_guide', 'test_setup_draft', 'test_setup_assistant', 'test_setup_timezone', 'test_setup_timing_intent', 'test_wall_interval',
    'test_ollama_ui', 'test_ollama_local', 'test_ollama_lifecycle']))
