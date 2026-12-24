# Development

```sh
just setup-dev     # .venv with lint and test tools
just check         # public-safety scan, unit tests, lint, companion check, syntax check
just sanity        # ansible-test sanity (slow)
git config core.hooksPath .githooks   # once per clone: scan before every commit
```

| Check | What it covers |
|---|---|
| Unit tests | Backup: every reason it refuses to run, node choice, proxy settings, free space, command quoting, checksum parsing. TLS preflight: every status a step can get, every failed read, KubeletConfig ownership, node files that follow the TLS profile in each encoding. TLS apply and rollback: when a step may run, the change and its saved state, which backup a rollback uses and when it refuses, each rollout check, handshake classification. SSH check: which nodes, the command, every way a login can fail, key fingerprints (against `ssh-keygen`), which local key matches, nodes that accept no key. Companion: `companion.yml` against this project, and the comparison script against every kind of difference |
| CI | On RHEL 9 (UBI 9, RHEL's own Python 3.12 and 3.14), every ansible-core release from 2.16 (AAP 2.5) to the current one: unit tests, syntax check, `ansible-test sanity`. Lint on the current release. Plain `scripts/setup.sh`, run twice, on RHEL 9 and macOS |
| Live | On a multi-node OpenShift 4.22 cluster (3 control-plane, 2 workers). `etcd_backup.yml`: backup, verified copy, node copy removed, failure path, namespace always deleted. `tls_preflight.yml`: with and without the node check, a degraded operator, a recent backup found. `tls_apply.yml` and `tls_rollback.yml`, the full sequence: steps 1, 2, 3 and 4 applied in order, each verified with real handshakes, then rolled back in the order 4, 3, 2, 1. Apply times: Step 1 4 minutes, Step 3 24 minutes (3 control-plane nodes rebooted), Step 4 35 minutes (control plane rolled out, all 5 nodes rebooted). Rollback times: 31, 22, 14 and 2 minutes. With all four applied, `tls_verify.yml` passed on all 8 endpoints (TLS 1.2 rejected, X25519MLKEM768 negotiated), and the audit showed 19 TLS findings resolved and none regressed. After the rollbacks every endpoint accepted TLS 1.2 again and the audit matched the baseline on every TLS finding. Also live: refusal of a `RISK` step; Step 4 refused without break-glass access, also with risks accepted; `tls_break_glass.yml`, `ssh_verify.yml` (passing, and with a key no node accepts: it listed the three accepted keys, the same three the audit reports, and named the matching key file), `tls_rollback.yml` without a backup, every `tls_rollout` check. The first Step 2 apply stalled: the cluster's nodes could not pull images, the drained pods never started elsewhere, the drain of the second node waited on their disruption budgets, and the apply stopped with the rollback command when the pool went Degraded. It finished by itself once the nodes could pull again, and its backup later rolled back cleanly. This is why the preflight checks image pulls; that check was seen both blocking and passing on the same cluster. All live runs were made from a macOS workstation. Not tested live: Ansible Automation Platform (no playbook has run there), a RHEL workstation (setup and every check run on RHEL 9 in CI), `tls_patch_existing`, `tls_take_ownership`, a single-node cluster, a cluster-wide proxy, hosted control planes, custom ingress or API certificates, control-plane nodes that accept no SSH key |

## Companion project

This project and
[ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance)
name each other's commands, docs and controls, print the same restore
commands, and say the same thing when the cluster login cannot be used.
`companion.yml` in each project records that.

- Renaming a recipe, a doc, a step or a restore command: change
  `companion.yml` in both projects, in the same piece of work.
- Changing what is said about a login that cannot be used: change
  `shared.login_problems` in both files. Each lists the sentence and the
  API errors that must produce it; the tests of each project run those
  errors through its own code.
- `tests/unit/test_companion.py` holds this project to its own file.
- `just companion` compares the two files. It needs the other project
  checked out next to this one (`../ansible-ocp-pqc-compliance`), or its
  path as an argument. Without it the check says "skipped". CI clones the
  companion and requires the check.
- `scripts/check-companion.py` is the same file in both projects.

## Rules

- This repository is public. Never commit secrets, hostnames, IP addresses,
  names or other details from any environment. Use `example.com` and the
  documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- `main` is protected. Every change goes through a pull request that
  passes CI (`ci-passed`). Nobody pushes to `main`, maintainers included.
- Licence: a new file is Apache-2.0 and says so in its header. The files the
  README names under License are GPL-3.0-or-later. `LICENSE` and `COPYING`
  are kept twice, in the repository and in the collection folder, so the
  built collection file has them. A unit test holds all of this together.
- Every playbook that changes the cluster shows its plan first and needs
  confirmation (`*_confirm: true`). A check may start a temporary helper
  pod, and must remove it.
- Keep decisions in `plugins/plugin_utils/` as plain Python with unit
  tests; keep the roles thin.
