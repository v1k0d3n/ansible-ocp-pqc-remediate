# OpenShift PQC Remediation

Make changes to your OpenShift cluster safely: back up first, check before,
verify after.

This pairs with
[ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance),
the read-only audit. The audit tells you what to fix. This project changes
the cluster, so it needs cluster-admin, and every playbook shows its plan
and asks before it changes anything.

Version 0.2.0: etcd backup, and the preflight for the TLS 1.3 change.
Applying and rolling back the TLS change come next. Until then, apply it
with [ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades).

## Take an etcd backup

You need Python 3.13 or newer, [`oc`](https://mirror.openshift.com/pub/openshift-v4/clients/ocp/stable/)
and [`just`](https://github.com/casey/just):

- RHEL 9: `sudo dnf install python3.14 git`, and `just` from its
  [releases page](https://github.com/casey/just/releases).
- macOS: `brew install python@3.14 just`.

```sh
git clone https://github.com/v1k0d3n/ansible-ocp-pqc-remediate.git
cd ansible-ocp-pqc-remediate

just setup                                 # installs everything into .venv
just login https://api.<cluster>:6443      # opens your browser to log in
just access                                # confirms you have the permissions
just etcd-backup                           # shows the plan, asks, backs up
just verify-backup                         # checks the local copy
```

The backup lands in `backups/<run>/` and also stays on the node. It holds
every cluster secret: move it to encrypted storage.

## Check before the TLS 1.3 change

```sh
just tls-preflight
```

It changes nothing. It tells you which of the four steps can run now
(`READY`), which need a decision from you (`RISK`), and which will not run
and why (`BLOCK`). See [docs/TLS.md](docs/TLS.md).

Run `just` on its own for a menu.

## Docs

| To | Read |
|---|---|
| Understand the backup, its options, AAP, restore | [docs/ETCD-BACKUP.md](docs/ETCD-BACKUP.md) |
| Read the preflight, its settings, existing KubeletConfigs | [docs/TLS.md](docs/TLS.md) |
| Recover when the API is unreachable after a change | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Develop or run the checks | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## License

Apache 2.0. See [LICENSE](LICENSE).
