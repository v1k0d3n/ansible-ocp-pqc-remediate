#!/usr/bin/env bash
# Create or update the project virtualenv (.venv) and install everything the
# playbooks need into it. Never installs into your system or user Python.
#
# Usage: scripts/setup.sh [--dev] [--recreate]
#   --dev       also install lint and test tools (requirements-dev.txt)
#   --recreate  delete .venv first
#   PYTHON=/path/to/python3.13  choose the interpreter (3.13 or newer)
set -euo pipefail
cd "$(dirname "$0")/.."

DEV=0 RECREATE=0
for arg in "$@"; do
  case "$arg" in
    --dev) DEV=1 ;;
    --recreate) RECREATE=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

MIN_MAJOR=3 MIN_MINOR=13   # ansible-core 2.22 needs Python 3.13+
VENV=.venv

py_ok() { # <python> -> 0 if new enough
  "$1" -c "import sys; sys.exit(0 if sys.version_info >= ($MIN_MAJOR, $MIN_MINOR) else 1)" 2>/dev/null
}

find_python() {
  local c
  for c in "${PYTHON:-}" python3.14 python3.13 python3; do
    [[ -n $c ]] || continue
    if command -v "$c" >/dev/null 2>&1 && py_ok "$c"; then command -v "$c"; return 0; fi
  done
  return 1
}

if [[ $RECREATE -eq 1 && -d $VENV ]]; then
  echo "== removing $VENV"
  rm -rf "$VENV"
fi

if [[ -x $VENV/bin/python ]] && ! py_ok "$VENV/bin/python"; then
  echo "error: $VENV uses Python older than $MIN_MAJOR.$MIN_MINOR. Run: scripts/setup.sh --recreate" >&2
  exit 1
fi

if [[ ! -x $VENV/bin/python ]]; then
  PY=$(find_python) || {
    echo "error: Python $MIN_MAJOR.$MIN_MINOR or newer not found. Install it (RHEL 9: sudo dnf install python3.14;" >&2
    echo "       macOS: brew install python@3.14), or set PYTHON=/path/to/python3.14." >&2
    exit 1
  }
  echo "== creating $VENV with $PY ($("$PY" --version 2>&1))"
  "$PY" -m venv "$VENV"
fi

# From here on only the venv's own tools are used.
VPY=$VENV/bin/python
echo "== upgrading pip in $VENV"
"$VPY" -m pip install --quiet --upgrade pip
REQ=requirements.txt; [[ $DEV -eq 1 ]] && REQ=requirements-dev.txt
echo "== installing $REQ into $VENV"
"$VPY" -m pip install --quiet --require-virtualenv -r "$REQ"

echo "== installing collections into .ansible/collections"
"$VENV/bin/ansible-galaxy" collection install --upgrade -r collections/requirements.yml \
  -p .ansible/collections >/dev/null

# Stamp what was installed so scripts/doctor.sh can detect drift.
"$VPY" scripts/dependency-stamp.py "$DEV" > "$VENV/.pqc-stamp"
if [[ $DEV -eq 1 ]]; then
  touch "$VENV/.pqc-dev"
else
  rm -f "$VENV/.pqc-dev"
fi

echo
echo "Ready. $("$VENV/bin/ansible" --version | head -1), $("$VPY" --version)"
echo "Next: just doctor   (or: scripts/doctor.sh)"
