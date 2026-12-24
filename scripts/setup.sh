#!/usr/bin/env bash
# One command to set up a fresh clone: backend, scanners, CLI and frontend.
#
#   ./scripts/setup.sh
#
# It creates .venv, installs the pinned backend requirements, installs Semgrep
# and restores the two versions FastAPI needs, installs the `shipsafe` command,
# and builds the frontend. Nothing from a scanned project is involved: this
# script only touches this repository's own dependency files.
#
# Requirements: Python 3.11+, Node.js 20+, npm, and network access to PyPI and
# the npm registry.

set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

venv="${SHIPSAFE_VENV:-$repo_root/.venv}"

say() { printf '\n== %s\n' "$1"; }

say "Checking the tools this script needs"
for tool in python3 npm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'setup: %s was not found on PATH. Install it and run this script again.\n' "$tool" >&2
    exit 1
  fi
done
python3 - <<'PY'
import sys
if sys.version_info < (3, 11):
    sys.exit("setup: Python 3.11 or newer is required.")
PY

say "Creating the virtual environment at $venv"
python3 -m venv "$venv"
python="$venv/bin/python"

say "Installing the backend requirements"
"$python" -m pip install --upgrade pip
"$python" -m pip install -r backend/requirements.txt

say "Installing Semgrep for the risky-code scanner"
# Semgrep brings its own starlette and pydantic, which cannot be resolved
# together with FastAPI 0.115.6's pins, so it is installed on its own and the
# two server versions are restored afterwards.
"$python" -m pip install -r backend/requirements-semgrep.txt
"$python" -m pip install "starlette>=0.40.0,<0.42.0" "pydantic==2.10.4"

say "Installing the shipsafe command"
"$python" -m pip install .

say "Building the frontend"
( cd frontend && npm ci && npm run build )

say "Checking the command works"
"$venv/bin/shipsafe" --help >/dev/null

cat <<EOF

Setup finished.

  Scan the folder you are standing in:   $venv/bin/shipsafe
  Full JSON report:                      $venv/bin/shipsafe scan . --output shipsafe-report.json
  Self-contained HTML report:            $venv/bin/shipsafe scan . --html shipsafe-report.html

  Start the web application:
    cd backend && APP_PASSWORD='choose-a-password' APP_PORT=8080 $python -m app.main

  Run the tests:
    cd backend && $python -m pytest -q
EOF
