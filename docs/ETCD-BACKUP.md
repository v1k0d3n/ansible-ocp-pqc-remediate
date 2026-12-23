# etcd backup

Take one before any change to the cluster. It is your way back if a change
goes wrong.

## Take a backup

```sh
just access              # checks you have the permissions (read-only)
just etcd-backup-plan    # shows what it will do, and anything that blocks it
just etcd-backup         # shows the plan again, asks, then backs up
just verify-backup       # checks the local copy against its checksums
```

The result is in `backups/<run>/`:

| File | What it is |
|---|---|
| `snapshot_<time>.db` | The etcd database |
| `static_kuberesources_<time>.tar.gz` | The control-plane static pod resources, including the etcd encryption keys |
| `SHA256SUMS.txt` | Checksums, equal to the files on the node |
| `backup.json` | Cluster ID and version, node, path on the node |

A restore needs both data files.

**The backup holds every secret in the cluster.** The folder is readable by
you only and git-ignored. Move it to encrypted storage. Never put it in a
repository, ticket or chat.

## What it does

1. Reads the cluster and stops if:
   - etcd or kube-apiserver is not Available, or is Degraded
   - the cluster is updating (`etcd_backup_allow_progressing=true` to override)
   - etcd encryption or decryption is still running
   - no control-plane node is Ready
2. Shows the plan and waits for you to type `yes`.
3. Creates a temporary namespace with one privileged pod on one Ready
   control-plane node. This is what `oc debug node` does.
4. Checks the node has `/usr/local/bin/cluster-backup.sh` and enough free
   space: the etcd database size plus 1 GiB.
5. Runs OpenShift's own `cluster-backup.sh` into
   `/home/core/assets/backup/<run>/`.
6. Copies both files to `backups/<run>/`. It keeps a file only when its
   SHA-256 matches the node, and retries up to 3 times.
7. Deletes the temporary namespace, whether the run succeeded or failed.

The backup stays on the node too. Red Hat's restore runs from a
control-plane node. To remove the node copy after a verified local copy:

```sh
just etcd-backup -e etcd_backup_keep_on_node=false
```

If a run fails after the backup was taken, the message names the node and
folder that hold it.

## Options

Pass with `-e name=value`.

| Variable | Default | Does |
|---|---|---|
| `etcd_backup_node` | first Ready, uncordoned control-plane node | Node to back up |
| `etcd_backup_node_dir` | `/home/core/assets/backup` | Folder on the node |
| `etcd_backup_local_dir` | `backups/` in this repository | Local folder. Empty: do not copy |
| `etcd_backup_keep_on_node` | `true` | Keep the node copy after a verified local copy |
| `etcd_backup_allow_progressing` | `false` | Allow a backup while the cluster updates |

## Ansible Automation Platform

1. Job template: playbook `etcd_backup.yml`, a cluster-admin
   "OpenShift or Kubernetes API Bearer Token" credential.
2. Set `etcd_backup_confirm: true` in the template or a survey. Without it
   the job shows the plan and stops.
3. The job's filesystem is discarded when the job ends. Either set
   `etcd_backup_local_dir` to storage mounted into the execution
   environment, or keep the default `etcd_backup_keep_on_node: true` and copy
   the node folder with your own process.

## Without this project

Red Hat's manual method, on one control-plane node:

```sh
oc debug --as-root node/<control-plane-node>
chroot /host
# With a cluster-wide proxy, first export NO_PROXY, HTTP_PROXY and HTTPS_PROXY.
/usr/local/bin/cluster-backup.sh /home/core/assets/backup
```

## Restore

A restore is a last resort. It returns the whole cluster to the moment of
the backup. Everything changed since then is lost.

1. Stop. For a production cluster, open a Red Hat support case first
   (severity 1) and say you have a backup from `cluster-backup.sh`.
2. Follow Red Hat's "Restoring to a previous cluster state" procedure in the
   Backup and restore guide for your exact OpenShift version
   ([docs.redhat.com](https://docs.redhat.com/en/documentation/openshift_container_platform/)).
3. It runs `/usr/local/bin/cluster-restore.sh <folder>` on one control-plane
   node. That folder must contain both files from the same backup. If you
   removed the node copy, copy `backups/<run>/` back to that node first.

Do not use a backup from another cluster, or from before an etcd encryption
change finished.
