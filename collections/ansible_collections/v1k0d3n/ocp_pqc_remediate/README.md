# v1k0d3n.ocp_pqc_remediate

Roles and filters behind the playbooks in this repository. See the
repository README for usage.

| Role | Does | Changes the cluster |
|---|---|---|
| `access_check` | Asks the cluster whether the current identity may run a playbook | No |
| `etcd_backup` | Takes an etcd backup with OpenShift's `cluster-backup.sh` and copies it off the node, checksum-verified | Yes: a temporary namespace and pod, and the backup files on one control-plane node |

The read-only audit is a separate collection, `v1k0d3n.ocp_pqc`
(ansible-ocp-pqc-compliance).
