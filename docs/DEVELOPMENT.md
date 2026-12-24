# Development

```sh
just setup-dev     # .venv with lint and test tools
just check         # public-safety scan, unit tests, lint, syntax check
just sanity        # ansible-test sanity (slow)
git config core.hooksPath .githooks   # once per clone: scan before every commit
```

| Check | What it covers |
|---|---|
| Unit tests | Backup: every reason it refuses to run, node choice, proxy settings, free space, command quoting, checksum parsing. TLS preflight: every status a step can get, every failed read, KubeletConfig ownership, node files that follow the TLS profile in each encoding. TLS apply and rollback: when a step may run, the change and its saved state, which backup a rollback uses and when it refuses, each rollout check, handshake classification. SSH check: which nodes, the command, every way a login can fail |
| CI | On RHEL 9 (UBI 9, RHEL's own Python 3.12 and 3.14), every ansible-core release from 2.16 (AAP 2.5) to the current one: unit tests, syntax check, `ansible-test sanity`. Lint on the current release. Plain `scripts/setup.sh`, run twice, on RHEL 9 and macOS |
| Live | On a multi-node OpenShift 4.22 cluster (3 control-plane, 2 workers). `etcd_backup.yml`: backup, verified copy, node copy removed, failure path, namespace always deleted. `tls_preflight.yml`: with and without the node check, a degraded operator, a recent backup found. `tls_apply.yml`: Step 1 applied, verified and rolled back, then applied again; Step 2 applied and verified; Step 3 applied and verified (24 minutes, the three control-plane nodes rebooted one at a time); dry run of Step 4; refusal of a `RISK` step; Step 4 refused without break-glass access, also with risks accepted. `tls_verify.yml`, `tls_break_glass.yml`, `ssh_verify.yml`, `tls_rollback.yml` without a backup, every `tls_rollout` check. The first Step 2 apply stalled: the cluster's nodes could not pull images, the drained pods never started elsewhere, the drain of the second node waited on their disruption budgets, and the apply stopped with the rollback command when the pool went Degraded. It finished by itself once the nodes could pull again. This is why the preflight checks image pulls; that check was then seen both blocking and passing on the same cluster. Not yet completed live: Step 4, and the rollback of steps 2, 3 and 4 |

## Rules

- This repository is public. Never commit secrets, hostnames, IP addresses,
  names or other details from any environment. Use `example.com` and the
  documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Every playbook that changes the cluster shows its plan first and needs
  confirmation (`*_confirm: true`).
- Keep decisions in `plugins/plugin_utils/` as plain Python with unit
  tests; keep the roles thin.
