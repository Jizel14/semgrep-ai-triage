"""Started with `python3 -I` so that files in the scanned repository are never imported."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from triage.cli import main  # noqa: E402

sys.exit(main(["action"]))
