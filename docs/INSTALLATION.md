# UTAVO Installation & Configuration Guide

## Prerequisites
- **Python**: `>= 3.12` (verified on Python 3.12 and 3.13)
- **ULVO**: Stable CLI `v1.2.0` (`ulvo.exe` on PATH or set via `UTAVO_CANDIDATE_ULVO`)

## Install from Verified Release Wheel
1. Download `utavo-0.1.0b1-py3-none-any.whl` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/Voidwalker-AT/UTAVO/releases).
2. Verify the SHA-256 hash matches `SHA256SUMS.txt`.
3. Install into an isolated environment outside any source checkout:
   ```bash
   python -m venv .utavo-env
   .utavo-env/Scripts/pip install utavo-0.1.0b1-py3-none-any.whl
   ```

## Verify Installation (`utavo doctor`)
```bash
utavo --version
utavo doctor
utavo doctor --json
```
Exit code `0` indicates Python, SQLite persistence, the bundled central catalog, and ULVO discovery are healthy.

## Configuration
- `--db-path <PATH>` or `UTAVO_DB_PATH`: SQLite database location (defaults to user data directory).
- `UTAVO_CANDIDATE_ULVO`: Explicit path to the `ulvo` executable when not on `PATH`.

## Upgrade & Uninstall
- **Upgrade**: `pip install --upgrade utavo-<version>-py3-none-any.whl` (existing SQLite schemas migrate forward automatically).
- **Uninstall**: `pip uninstall utavo` ? leaves your SQLite database and evidence directories intact unless you delete them manually.
