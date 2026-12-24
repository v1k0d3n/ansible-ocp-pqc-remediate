# OpenShift PQC Remediation

Make changes to your OpenShift cluster safely: back up first, check before,
verify after.

This pairs with
[ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance),
the read-only audit. The audit tells you what to fix. This project changes
the cluster, so it needs cluster-admin, and every playbook shows its plan
and asks before it changes anything.

Version 0.4.0: etcd backup, and the TLS 1.3 change with preflight, apply,
verify and rollback. It is not 1.0 yet: run it on a test cluster first.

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

## Move the cluster to TLS 1.3

Four steps, one at a time, in this order. Read [docs/TLS.md](docs/TLS.md)
before the first one.

| Step | Commands start with | Effect |
|---|---|---|
| 1 | `tls-ingress` | Router pods redeploy |
| 2 | `tls-kubelet-worker` | Compute nodes reboot, one at a time |
| 3 | `tls-kubelet-master` | Control-plane nodes reboot, one at a time |
| 4 | `tls-api` | The control plane rolls out, then nodes reboot |

Each step has the same four commands:

```sh
just tls-preflight            # which steps can run, and why not (changes nothing)
just tls-ingress-dry-run      # shows the change, server-side dry run (changes nothing)
just tls-ingress-apply        # asks, backs up, applies, waits, verifies
just tls-ingress-verify       # tests real TLS handshakes (changes nothing)
just tls-ingress-rollback     # asks, restores the saved state, waits
```

Finish one step before you start the next. Undo in reverse order.

A failed step stops and prints the rollback command. Nothing rolls back by
itself.

Step 4 runs only when you can reach every control-plane node over SSH. That
is the way back if the API stops answering. `just tls-preflight` checks it;
`just ssh-verify` checks only that, and tells you which of your keys the
nodes accept.

Run `just` on its own for a menu, or `just workflow` for the typical order
of work.

## Audit before and after

[ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance)
reports what is still open. Run it before the first step and after the
last:

```sh
just audit        # in ansible-ocp-pqc-compliance, before
just audit        # after
just compare      # what was fixed, what regressed
```

## Docs

| To | Read |
|---|---|
| Understand the backup, its options, AAP, restore | [docs/ETCD-BACKUP.md](docs/ETCD-BACKUP.md) |
| Apply, verify and roll back the TLS 1.3 change, its settings, AAP | [docs/TLS.md](docs/TLS.md) |
| Recover when the API is unreachable after a change | [docs/BREAK-GLASS.md](docs/BREAK-GLASS.md) |
| Develop or run the checks | [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) |

## License

Apache 2.0. See [LICENSE](LICENSE).
