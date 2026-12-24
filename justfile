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
    @if [[ -t 0 && -t 1 ]]; then scripts/menu.sh; else scripts/menu.sh --workflow; echo; just --list; fi

# Interactive menu
[group('start here')]
menu:
    @scripts/menu.sh

# Show the typical order of work, from setup to verify
[group('start here')]
workflow:
    @scripts/menu.sh --workflow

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

# Check SSH as core to every control-plane node, and the recovery kubeconfig on it (break-glass access)
[group('cluster access')]
ssh-verify *args: _venv
    {{ play }} ssh_verify.yml "$@"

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

# Test real TLS handshakes on every surface the four steps change (changes nothing)
[group('tls 1.3')]
tls-verify *args: _venv
    {{ play }} tls_verify.yml "$@"

# List the states saved by the apply commands
[group('tls 1.3')]
tls-backup-list:
    @ls -1 tls-backups 2>/dev/null || echo "No TLS backups yet. They are written by the apply commands."

# Step 1: show the change to the IngressController and try it with a server-side dry run (changes nothing)
[group('tls 1.3 step 1: ingress')]
tls-ingress-dry-run *args: _venv
    {{ play }} tls_apply.yml -e tls_step=1 -e tls_dry_run=true "$@"

# Step 1: move the IngressController to TLS 1.3 (asks first, backs up, applies, waits, verifies). Router pods redeploy
[group('tls 1.3 step 1: ingress')]
tls-ingress-apply *args: _venv
    {{ play }} tls_apply.yml -e tls_step=1 "$@"

# Step 1: test real TLS handshakes on this step's endpoints (changes nothing)
[group('tls 1.3 step 1: ingress')]
tls-ingress-verify *args: _venv
    {{ play }} tls_verify.yml -e tls_step=1 "$@"

# Step 1: undo the change from its backup (asks first, restores, waits)
[group('tls 1.3 step 1: ingress')]
tls-ingress-rollback *args: _venv
    {{ play }} tls_rollback.yml -e tls_step=1 "$@"

# Step 2: show the change to the kubelets of the compute pool and try it with a server-side dry run (changes nothing)
[group('tls 1.3 step 2: kubelet, compute nodes')]
tls-kubelet-worker-dry-run *args: _venv
    {{ play }} tls_apply.yml -e tls_step=2 -e tls_dry_run=true "$@"

# Step 2: move the kubelets of the compute pool to TLS 1.3 (asks first, backs up, applies, waits, verifies). The pool's nodes reboot, one at a time
[group('tls 1.3 step 2: kubelet, compute nodes')]
tls-kubelet-worker-apply *args: _venv
    {{ play }} tls_apply.yml -e tls_step=2 "$@"

# Step 2: test real TLS handshakes on this step's endpoints (changes nothing)
[group('tls 1.3 step 2: kubelet, compute nodes')]
tls-kubelet-worker-verify *args: _venv
    {{ play }} tls_verify.yml -e tls_step=2 "$@"

# Step 2: undo the change from its backup (asks first, restores, waits)
[group('tls 1.3 step 2: kubelet, compute nodes')]
tls-kubelet-worker-rollback *args: _venv
    {{ play }} tls_rollback.yml -e tls_step=2 "$@"

# Step 3: show the change to the kubelets of the control-plane pool and try it with a server-side dry run (changes nothing)
[group('tls 1.3 step 3: kubelet, control-plane nodes')]
tls-kubelet-master-dry-run *args: _venv
    {{ play }} tls_apply.yml -e tls_step=3 -e tls_dry_run=true "$@"

# Step 3: move the kubelets of the control-plane pool to TLS 1.3 (asks first, backs up, applies, waits, verifies). The pool's nodes reboot, one at a time
[group('tls 1.3 step 3: kubelet, control-plane nodes')]
tls-kubelet-master-apply *args: _venv
    {{ play }} tls_apply.yml -e tls_step=3 "$@"

# Step 3: test real TLS handshakes on this step's endpoints (changes nothing)
[group('tls 1.3 step 3: kubelet, control-plane nodes')]
tls-kubelet-master-verify *args: _venv
    {{ play }} tls_verify.yml -e tls_step=3 "$@"

# Step 3: undo the change from its backup (asks first, restores, waits)
[group('tls 1.3 step 3: kubelet, control-plane nodes')]
tls-kubelet-master-rollback *args: _venv
    {{ play }} tls_rollback.yml -e tls_step=3 "$@"

# Step 4: show the change to the API server and control plane and try it with a server-side dry run (changes nothing)
[group('tls 1.3 step 4: API server and control plane')]
tls-api-dry-run *args: _venv
    {{ play }} tls_apply.yml -e tls_step=4 -e tls_dry_run=true "$@"

# Step 4: move the API server and control plane to TLS 1.3 (asks first, backs up, applies, waits, verifies). The control plane rolls out, then nodes reboot
[group('tls 1.3 step 4: API server and control plane')]
tls-api-apply *args: _venv
    {{ play }} tls_apply.yml -e tls_step=4 "$@"

# Step 4: test real TLS handshakes on this step's endpoints (changes nothing)
[group('tls 1.3 step 4: API server and control plane')]
tls-api-verify *args: _venv
    {{ play }} tls_verify.yml -e tls_step=4 "$@"

# Step 4: undo the change from its backup (asks first, restores, waits)
[group('tls 1.3 step 4: API server and control plane')]
tls-api-rollback *args: _venv
    {{ play }} tls_rollback.yml -e tls_step=4 "$@"

# Step 4: print the node-level restore of the API server TLS profile, for when the API is unreachable (changes nothing)
[group('tls 1.3 step 4: API server and control plane')]
tls-api-break-glass *args: _venv
    {{ play }} tls_break_glass.yml "$@"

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

# Check this project against its companion, ansible-ocp-pqc-compliance (default: ../ansible-ocp-pqc-compliance)
[group('develop')]
companion *args: _venv
    {{ venv }}/python scripts/check-companion.py "$@"

# The fast CI checks (CI also runs sanity)
[group('develop')]
check: public-safe test lint companion
    {{ play }} --syntax-check access_check.yml etcd_backup.yml tls_preflight.yml tls_apply.yml tls_rollback.yml tls_verify.yml tls_break_glass.yml ssh_verify.yml

# Install dev tools too (lint, tests)
[group('develop')]
setup-dev:
    scripts/setup.sh --dev

[private]
_venv:
    @[[ -x {{ play }} ]] || { echo "No .venv yet. Run: just setup"; exit 1; }
