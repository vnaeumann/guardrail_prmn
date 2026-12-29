"""Make ``eval`` importable when pytest is run from the repo root."""
import sys
from pathlib import Path

V51 = Path(__file__).resolve().parents[2]
if str(V51) not in sys.path:
    sys.path.insert(0, str(V51))
