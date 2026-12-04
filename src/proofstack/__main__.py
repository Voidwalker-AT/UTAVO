"""Backward-compatible module entry point for UTAVO (legacy `python -m proofstack`)."""

from utavo.cli.main import app

if __name__ == "__main__":
    app()
