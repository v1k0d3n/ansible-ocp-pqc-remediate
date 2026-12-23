# Changelog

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
