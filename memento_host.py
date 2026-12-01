"""Run the opt-in authenticated host; no credentials are created by this CLI."""
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
if __name__ == '__main__':
    if sys.version_info < (3, 12):
        raise SystemExit('Memento Vivere requires Python 3.12 or newer.')
    from integrations.chatgpt.memento_events.standalone_cli import main
    main()
