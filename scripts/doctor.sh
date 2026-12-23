#!/usr/bin/env bash
# Check that this workstation is ready to run the playbooks. Read-only: it
# changes nothing on the machine or the cluster.
#
# Usage: scripts/doctor.sh [--offline]
#   --offline  skip the cluster checks (login, API reachability)
# Exit: 0 ready, 1 problems found (each with the command that fixes it).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

OFFLINE=0; [[ ${1:-} == --offline ]] && OFFLINE=1
PROBLEMS=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n        fix: %s\n' "$1" "$2"; PROBLEMS=$((PROBLEMS + 1)); }
warn() { printf '  warn  %s\n' "$1"; }

echo "== virtualenv"
if [[ -x .venv/bin/python ]]; then
  ok ".venv exists ($(.venv/bin/python --version 2>&1))"
  if .venv/bin/python -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)'; then
    ok ".venv is an isolated virtualenv"
  else
    bad ".venv/bin/python is not a virtualenv" "scripts/setup.sh --recreate"
  fi
  dev=0; [[ -f .venv/.pqc-dev ]] && dev=1
  want=$(.venv/bin/python scripts/dependency-stamp.py "$dev")
  if [[ -n $want && -f .venv/.pqc-stamp && $(cat .venv/.pqc-stamp) == "$want" ]]; then
    ok "installed packages match the pinned requirements"
  else
    if [[ -f .venv/.pqc-dev ]]; then fix="scripts/setup.sh --dev"; else fix="scripts/setup.sh"; fi
    bad "requirements changed since the last setup" "$fix"
  fi
  for mod in ansible kubernetes cryptography yaml; do
    if .venv/bin/python -c "import $mod" 2>/dev/null; then ok "python module $mod"; else bad "python module $mod missing" "scripts/setup.sh"; fi
  done
  if [[ -d .ansible/collections/ansible_collections/kubernetes/core ]]; then
    ok "collection kubernetes.core $(.venv/bin/python -c 'import json;print(json.load(open(".ansible/collections/ansible_collections/kubernetes/core/MANIFEST.json"))["collection_info"]["version"])')"
  else
    bad "collection kubernetes.core missing" "scripts/setup.sh"
  fi
else
  bad ".venv not found" "scripts/setup.sh   (or: just setup)"
fi

if [[ -n ${VIRTUAL_ENV:-} && $VIRTUAL_ENV != "$PWD/.venv" ]]; then
  warn "another virtualenv is active ($VIRTUAL_ENV); the just recipes use .venv regardless"
fi

echo "== tools"
if command -v oc >/dev/null; then ok "oc $(oc version --client 2>/dev/null | awk '/Client Version/{print $3}')"; else
  warn "oc not found: optional for the playbooks, needed for login and the restore steps in docs/ETCD-BACKUP.md"; fi
if command -v just >/dev/null; then ok "just $(just --version | awk '{print $2}')"; else warn "just not found (optional). macOS: brew install just; RHEL: https://github.com/casey/just/releases"; fi
if [[ $OFFLINE -eq 0 ]]; then
  echo "== cluster"
  KCFG=${K8S_AUTH_KUBECONFIG:-${KUBECONFIG:-$HOME/.kube/config}}
  if [[ -n ${K8S_AUTH_HOST:-} ]]; then
    ok "using K8S_AUTH_HOST / K8S_AUTH_API_KEY from the environment (token auth)"
  elif [[ -f ${KCFG%%:*} ]]; then
    ok "kubeconfig: ${KCFG%%:*}"
  else
    bad "no kubeconfig and no K8S_AUTH_HOST" "oc login --web https://api.<cluster>:6443   (see docs/AUTHENTICATION.md)"
  fi
  if command -v oc >/dev/null; then
    if user=$(oc whoami 2>/dev/null); then
      ok "logged in as $user to $(oc whoami --show-server 2>/dev/null)"
      if v=$(oc get clusterversion version -o jsonpath='{.status.desired.version}' 2>/dev/null) && [[ -n $v ]]; then
        ok "cluster version $v"
      else
        warn "cannot read ClusterVersion: run 'just access' to see which permissions are missing"
      fi
    else
      bad "not logged in (or the token expired)" "oc login --web https://api.<cluster>:6443"
    fi
  fi
fi

echo
if [[ $PROBLEMS -eq 0 ]]; then echo "doctor: ready"; else echo "doctor: $PROBLEMS problem(s)"; fi
exit $(( PROBLEMS > 0 ))
