"""Test fixtures for ProofStack."""

from pathlib import Path

# Fixture paths
FIXTURES_DIR = Path(__file__).parent

EMPTY_PROJECT = FIXTURES_DIR / "empty_project"
PYTHON_PROJECT = FIXTURES_DIR / "python_project"
JAVASCRIPT_PROJECT = FIXTURES_DIR / "javascript_project"
MIXED_PROJECT = FIXTURES_DIR / "mixed_project"
MALFORMED_PROJECT = FIXTURES_DIR / "malformed_project"

__all__ = [
    "FIXTURES_DIR",
    "EMPTY_PROJECT",
    "PYTHON_PROJECT",
    "JAVASCRIPT_PROJECT",
    "MIXED_PROJECT",
    "MALFORMED_PROJECT",
]
