"""Absolute-path Git hook entry point, bundled with installed distributions."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sgsc.cli import main

sys.exit(main())
