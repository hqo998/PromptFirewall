#!/usr/bin/env bash
# =============================================================================
# prompt_firewall E2E Test Runner Harness
# =============================================================================
# Discovers a valid arm64 Python 3 interpreter (bypassing legacy crashing 3.6),
# bootstraps dependencies if necessary, configures environment variables,
# and executes the pytest test suite with all forwarded arguments.
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# -----------------------------------------------------------------------------
# Environment Defaults
# -----------------------------------------------------------------------------
export PYTHONPATH="$PROJECT_ROOT:${PYTHONPATH:-}"
export PROMPT_FIREWALL_URL="${PROMPT_FIREWALL_URL:-http://127.0.0.1:3000}"
export FIREWALL_API_KEY="${FIREWALL_API_KEY:-}"
PYTEST_ARGS="${PYTEST_ARGS:-}"

# -----------------------------------------------------------------------------
# Python Interpreter Discovery (arm64 & Python >= 3.8)
# -----------------------------------------------------------------------------
CANDIDATES=(
  "${VIRTUAL_ENV:-}/bin/python3"
  "$PROJECT_ROOT/.venv/bin/python3"
  "$SCRIPT_DIR/.venv/bin/python3"
  "/opt/homebrew/bin/python3"
  "/usr/local/bin/python3"
  "/usr/bin/python3"
  "$(which python3 2>/dev/null || true)"
)

VALID_PYTHON=""
for cand in "${CANDIDATES[@]}"; do
  [ -z "$cand" ] && continue
  [ ! -x "$cand" ] && continue
  # Test candidate runs and is at least Python 3.8 (avoids legacy SIGKILL 137 binaries)
  if "$cand" -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" 2>/dev/null; then
    VALID_PYTHON="$cand"
    break
  fi
done

if [ -z "$VALID_PYTHON" ]; then
  echo "[-] ERROR: No functional Python 3 (>= 3.8) interpreter found on system." >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# Dependency Check & Virtual Environment Bootstrapping
# -----------------------------------------------------------------------------
PYTHON_EXEC="$VALID_PYTHON"
VENV_DIR="${VENV_DIR:-$PROJECT_ROOT/.venv}"

# Check if current interpreter has all required modules
if ! "$VALID_PYTHON" -c "import pytest, requests, sseclient" 2>/dev/null; then
  # Check if existing .venv has all required modules
  if [ -x "$VENV_DIR/bin/python" ] && "$VENV_DIR/bin/python" -c "import pytest, requests, sseclient" 2>/dev/null; then
    PYTHON_EXEC="$VENV_DIR/bin/python"
  else
    # Need to bootstrap virtualenv
    UV_BIN="$(which uv 2>/dev/null || echo "/opt/homebrew/bin/uv")"
    if [ -x "$UV_BIN" ]; then
      echo "[+] Bootstrapping virtual environment via uv at $VENV_DIR..."
      "$UV_BIN" venv "$VENV_DIR" --python "$VALID_PYTHON" --quiet
      "$UV_BIN" pip install --python "$VENV_DIR/bin/python" -r "$SCRIPT_DIR/requirements.txt" --quiet
    else
      echo "[+] Bootstrapping virtual environment via python3 -m venv at $VENV_DIR..."
      "$VALID_PYTHON" -m venv "$VENV_DIR"
      "$VENV_DIR/bin/pip" install --upgrade pip --quiet
      "$VENV_DIR/bin/pip" install -r "$SCRIPT_DIR/requirements.txt" --quiet
    fi
    PYTHON_EXEC="$VENV_DIR/bin/python"
  fi
fi

# -----------------------------------------------------------------------------
# Execute Pytest
# -----------------------------------------------------------------------------
# Default to running tests/e2e if no specific file/directory argument passed
has_target=0
for arg in "$@"; do
  if [ -e "$arg" ] || [ -e "$PROJECT_ROOT/$arg" ]; then
    has_target=1
    break
  fi
done

if [ $has_target -eq 0 ]; then
  set -- "$SCRIPT_DIR" "$@"
fi

echo "[*] Using Python: $("$PYTHON_EXEC" --version 2>&1) ($PYTHON_EXEC)"
echo "[*] Target Firewall URL: $PROMPT_FIREWALL_URL"

exec "$PYTHON_EXEC" -m pytest "$@" ${PYTEST_ARGS}
