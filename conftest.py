"""Ensure `import discover` resolves to src/discover when running pytest
from the repo root (project uses src layout, not installed)."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
