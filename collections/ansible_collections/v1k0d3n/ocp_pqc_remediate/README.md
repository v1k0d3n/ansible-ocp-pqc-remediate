# v1k0d3n.ocp_pqc_remediate

Roles and filters behind the playbooks in this repository. See the
repository README for usage.

| Role | Does | Changes the cluster |
|---|---|---|
| `access_check` | Asks the cluster whether the current identity may run a playbook | No |
| `tls` | The TLS 1.3 change, by `tls_action`: `preflight`, `apply`, `verify`, `rollback`, `break_glass` | `apply` and `rollback`: yes, the TLS profile of one object, after a typed confirmation. The others: no, except a temporary namespace and pod for checks on a node |
| `ssh_check` | Checks SSH from here to every control-plane node, and the recovery kubeconfig on it. When a key is refused: which keys the nodes accept, and which of yours match | No. Each login is recorded on the node like any SSH login |
| `node_pod` | Starts and removes one temporary privileged pod on one node (as `oc debug node`) for the other roles | Yes: a temporary namespace and pod |
| `etcd_backup` | Takes an etcd backup with OpenShift's `cluster-backup.sh` and copies it off the node, checksum-verified | Yes: a temporary namespace and pod, and the backup files on one control-plane node |

| Module | Does | Changes the cluster |
|---|---|---|
| `pod_file_fetch` | Copies one file out of a pod and verifies its SHA-256 | No |
| `tls_rollout` | One check of whether a rollout has settled, for `until` loops | No |

The read-only audit is a separate collection, `v1k0d3n.ocp_pqc`
(ansible-ocp-pqc-compliance).
