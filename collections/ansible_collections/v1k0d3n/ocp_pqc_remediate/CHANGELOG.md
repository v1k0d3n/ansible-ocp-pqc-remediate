# Changelog

## 0.2.1

- The preflight kept a check result under the name `tls_backup_dir`. A role
  setting of the same name would have been replaced by it for the rest of
  the run. 0.2.0 has no such setting, so nothing went wrong there. Renamed.
- New tests: no task may keep a result under the name of a role setting,
  and every `when` must be a true or false value (ansible-core 2.19 and
  later stop on anything else).

## 0.2.0

The preflight for the TLS 1.3 change, ported from ocp-pqc-upgrades.

- `tls` role and `tls_preflight.yml`: read-only checks before any TLS
  change. Gives each of the four steps (ingress, compute kubelets,
  control-plane kubelets, control plane) a status: READY, DONE, SKIP, RISK
  or BLOCK, with every reason. A failed health check or a failed read blocks
  every step. Each step is tried with a server-side dry run.
- New over the original: a verified local etcd backup from the last 24
  hours satisfies the Step 4 backup check; `tls_ignore_operators` for an
  operator that is always degraded (listed as WARN; the operators the steps
  depend on cannot be ignored); hosted control planes are blocked outright.
- `node_pod` role: the temporary privileged pod (as `oc debug node`) that
  the backup and the preflight share.
- `access_check`: new `tls` profile (`just access-tls`).
- `docs/TLS.md`, `docs/BREAK-GLASS.md`.

## 0.1.0

First release: etcd backup.

- `etcd_backup` role and `etcd_backup.yml`: checks the cluster first (etcd
  and kube-apiserver healthy, no update running, etcd encryption not
  changing, free space on the node), shows the plan and needs confirmation.
  Runs OpenShift's `cluster-backup.sh` on one control-plane node from a
  temporary privileged pod (as `oc debug node`), copies both files off the
  node, and fails unless their SHA-256 matches the node. The temporary
  namespace is always deleted.
- `access_check` role and `access_check.yml`: the permissions the backup
  needs, checked with SelfSubjectAccessReview.
