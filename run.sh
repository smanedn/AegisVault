#!/usr/bin/env bash
# Run AegisVault: opens the Configuration & Settings UI with no args,
# or executes CLI commands directly when arguments are provided.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  PYTHON="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON="python"
else
  echo "Error: Python 3.11+ was not found on PATH." >&2
  exit 1
fi

cd "$REPO_ROOT"
exec "$PYTHON" "$REPO_ROOT/run.py" "$@"
