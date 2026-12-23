# Development

```sh
just setup-dev     # .venv with lint and test tools
just check         # public-safety scan, unit tests, lint, syntax check
just sanity        # ansible-test sanity (slow)
git config core.hooksPath .githooks   # once per clone: scan before every commit
```

| Check | What it covers |
|---|---|
| Unit tests | Every reason the backup refuses to run, node choice, proxy settings, free space, command quoting, checksum parsing |
| CI | On RHEL 9 (UBI 9, RHEL's own Python 3.12 and 3.14), every ansible-core release from 2.16 (AAP 2.5) to the current one: unit tests, syntax check, `ansible-test sanity`. Lint on the current release. Plain `scripts/setup.sh`, run twice, on RHEL 9 and macOS |
| Live | `etcd_backup.yml` on a multi-node OpenShift 4.22 cluster (3 control-plane, 2 workers): backup, verified copy, node copy removed, failure path, namespace always deleted |

## Rules

- This repository is public. Never commit secrets, hostnames, IP addresses,
  names or other details from any environment. Use `example.com` and the
  documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Every playbook that changes the cluster shows its plan first and needs
  confirmation (`*_confirm: true`).
- Keep decisions in `plugins/plugin_utils/` as plain Python with unit
  tests; keep the roles thin.
