#!/usr/bin/env bash
# Run AegisVault with its default configuration (aegisvault.toml or bundled demo config).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMAND="${1:-audit}"
if [[ $# -gt 0 ]]; then
  shift
fi

if command -v python3 >/dev/null 2>&1; then
  PYTHON="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON="python"
else
  echo "Error: Python 3.11+ was not found on PATH." >&2
  exit 1
fi

ARGS=(-m aegisvault "$COMMAND")

case "$COMMAND" in
  audit|verify-restore|ledger)
    HAS_CONFIG=false
    for arg in "$@"; do
      if [[ "$arg" == "-c" || "$arg" == "--config" || "$arg" == --config=* ]]; then
        HAS_CONFIG=true
        break
      fi
    done
    if [[ "$HAS_CONFIG" == false ]]; then
      if [[ -f "$REPO_ROOT/aegisvault.toml" ]]; then
        ARGS+=(--config "$REPO_ROOT/aegisvault.toml")
      else
        echo "[AegisVault] No local 'aegisvault.toml' found; using bundled default demo config." >&2
        echo "[AegisVault] Tip: run './run.sh init-config' to generate your own aegisvault.toml." >&2
        echo "" >&2
        ARGS+=(--config "$REPO_ROOT/tests/fixtures/sample_aegisvault.toml")
      fi
    fi
    ;;
esac

cd "$REPO_ROOT"
exec "$PYTHON" "${ARGS[@]}" "$@"
