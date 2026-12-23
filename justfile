# OpenShift PQC remediation: run `just` for the menu, `just --list` for all recipes.
# Every Python and Ansible command runs from .venv (created by `just setup`).

set shell := ["bash", "-uc"]
set positional-arguments := true

export ANSIBLE_CONFIG := justfile_directory() / "ansible.cfg"
# ansible-core imports a deprecated DSA helper; hide that noise only.
export PYTHONWARNINGS := "ignore:DSA is deprecated"

venv := justfile_directory() / ".venv/bin"
play := venv / "ansible-playbook"

# Interactive menu (plain list when not on a terminal)
[private]
default:
    @if [[ -t 0 && -t 1 ]]; then scripts/menu.sh; else just --list; fi

# Interactive menu
[group('start here')]
menu:
    @scripts/menu.sh

# Create or update .venv and install pinned dependencies (never touches system Python)
[group('start here')]
setup:
    scripts/setup.sh

# Check workstation, virtualenv, login and cluster reachability (read-only)
[group('start here')]
doctor:
    scripts/doctor.sh

# Log in to a cluster in the browser: just login https://api.<cluster>:6443
[group('cluster access')]
login server:
    oc login --web "$1"

# Show who you are logged in as, and where
[group('cluster access')]
whoami:
    @oc whoami && oc whoami --show-server

# Check the permissions the etcd backup needs (SelfSubjectAccessReview, read-only)
[group('cluster access')]
access: _venv
    {{ play }} access_check.yml

# Check the permissions the TLS 1.3 steps need (read-only)
[group('cluster access')]
access-tls: _venv
    {{ play }} access_check.yml -e access_check_profile=tls

# Show what the etcd backup would do, and anything that blocks it (read-only)
[group('etcd backup')]
etcd-backup-plan *args: _venv
    {{ play }} etcd_backup.yml -e etcd_backup_plan_only=true "$@"

# Take an etcd backup and copy it off the node (shows the plan, then asks)
[group('etcd backup')]
etcd-backup *args: _venv
    #!/usr/bin/env bash
    set -euo pipefail
    {{ play }} etcd_backup.yml -e etcd_backup_plan_only=true "$@"
    read -r -p "Take the backup now? Type yes: " answer
    [[ $answer == yes ]] || { echo "Not taken."; exit 1; }
    {{ play }} etcd_backup.yml -e etcd_backup_confirm=true "$@"

# List local backups
[group('etcd backup')]
backups:
    @ls -1 backups 2>/dev/null || echo "No backups yet: just etcd-backup"

# Check a local backup against its SHA256SUMS.txt (default: newest)
[group('etcd backup')]
verify-backup run="":
    #!/usr/bin/env bash
    set -euo pipefail
    run="{{ run }}"; [[ -n $run ]] || run=$(ls -1 backups 2>/dev/null | tail -1)
    [[ -n $run ]] || { echo "No backups yet: just etcd-backup"; exit 1; }
    cd "backups/$run"
    if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS.txt; else shasum -a 256 -c SHA256SUMS.txt; fi

# Check whether each TLS 1.3 step can run, and why not (changes nothing)
[group('tls 1.3')]
tls-preflight *args: _venv
    {{ play }} tls_preflight.yml "$@"

# Unit tests
[group('develop')]
test: _venv
    {{ venv }}/pytest

# Lint YAML, Ansible and shell
[group('develop')]
lint: _venv
    {{ venv }}/yamllint -s .
    {{ venv }}/ansible-lint --offline -q
    @if command -v shellcheck >/dev/null; then shellcheck scripts/*.sh .githooks/pre-commit; else echo "shellcheck not installed: skipped (CI runs it)"; fi

# ansible-test sanity on the collection (slow: builds its own venvs)
[group('develop')]
sanity: _venv
    @# ansible-test finds dependencies only next to the tested collection.
    ln -sfn ../../.ansible/collections/ansible_collections/kubernetes collections/ansible_collections/kubernetes
    cd collections/ansible_collections/v1k0d3n/ocp_pqc_remediate && {{ venv }}/ansible-test sanity --venv --python "$({{ venv }}/python -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"

# Scan tracked files for secrets and lab details
[group('develop')]
public-safe:
    scripts/check-public-safe.sh

# The fast CI checks (CI also runs sanity)
[group('develop')]
check: public-safe test lint
    {{ play }} --syntax-check access_check.yml etcd_backup.yml tls_preflight.yml

# Install dev tools too (lint, tests)
[group('develop')]
setup-dev:
    scripts/setup.sh --dev

[private]
_venv:
    @[[ -x {{ play }} ]] || { echo "No .venv yet. Run: just setup"; exit 1; }
