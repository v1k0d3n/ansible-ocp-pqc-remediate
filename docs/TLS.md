# TLS 1.3 preflight

Moving a cluster to TLS 1.3 only (the `Modern` TLS profile) is four changes.
The preflight tells you which of them can run now, and why not.

| Step | Changes | Effect |
|---|---|---|
| 1 | IngressController | Router pods redeploy |
| 2 | Kubelet, compute pool | Every node in the pool is drained and rebooted, one at a time |
| 3 | Kubelet, control-plane pool | Every node in the pool is drained and rebooted, one at a time |
| 4 | APIServer (control plane) | The control plane rolls out, then pools whose node files follow the profile reboot |

This version checks. It does not apply the steps yet: use
[ocp-pqc-upgrades](https://github.com/v1k0d3n/ocp-pqc-upgrades) to apply
them until they are added here.

## Run it

```sh
just tls-preflight
```

It changes nothing. Every call is a get, a list or a server-side dry run.
One temporary pod reads three facts from a control-plane node and is
removed. To create nothing at all:

```sh
just tls-preflight -e tls_node_checks=false
```

## Read the result

Each line starts with its level:

| Level | Means |
|---|---|
| `PASS` | Checked and fine |
| `----` | Information |
| `WARN` | Look at this |
| `FAIL` | The cluster is not healthy, or something could not be read. No step may run. Fix it and run again |
| `RISK` | The step can run only after you checked this line and accept it |
| `BLOCK` | The step will not run. The line says what to do |

The summary gives each step one status:

| Status | Means |
|---|---|
| `READY` | Safe to apply |
| `DONE` | Already applied |
| `SKIP` | Nothing to do, for example a pool with no machines |
| `RISK` | Has `RISK` lines to check first |
| `BLOCK` | Has a `BLOCK` line, or the preflight has a `FAIL` |

The command exits non-zero when there is a `FAIL`.

## What it checks

1. You have the permissions (`just access-tls` runs only this).
2. Health: every ClusterOperator Available, not Degraded, not Progressing;
   every node Ready; every MachineConfigPool updated; control-plane static
   pods at their latest revision.
3. Step 1: the IngressController exists, its current profile, a route to
   test afterwards.
4. Steps 2 and 3: the pool exists, is not paused, has machines, and no other
   KubeletConfig would be overridden. PodDisruptionBudgets that would stall a
   drain.
5. Step 4: the API load balancer, which pools it reboots, break-glass access
   on a control-plane node, an etcd backup from the last 24 hours.
6. Whether GitOps or a policy manages the object and may revert the change.
7. A server-side dry run of each step.

## Step 4 needs a backup

Step 4 is `RISK` until there is an etcd backup from the last 24 hours:

```sh
just etcd-backup
just tls-preflight
```

The preflight accepts a verified local copy in `backups/` for this cluster,
or a snapshot on the control-plane node.

## Settings

Pass with `-e name=value`.

| Variable | Default | Does |
|---|---|---|
| `tls_ingress_controller` | `default` | IngressController of Step 1 |
| `tls_worker_pool` | `worker` | MachineConfigPool of Step 2 |
| `tls_control_plane_pool` | `master` | MachineConfigPool of Step 3 |
| `tls_node_checks` | `true` | Start the temporary pod for the node checks |
| `tls_ignore_operators` | none | ClusterOperators whose state is not held against the cluster |
| `tls_etcd_backup_dir` | `backups/` | Where to look for local etcd backups |

### An operator that is always degraded

On a cluster with no route to Red Hat, `insights` is often Degraded. To
check the rest:

```sh
just tls-preflight -e tls_ignore_operators=insights
```

It is listed as `WARN`, never as `PASS`. Separate several names with
commas. The operators these steps depend on cannot be ignored: authentication, dns,
etcd, ingress, kube-apiserver, kube-controller-manager, kube-scheduler,
machine-config, network, openshift-apiserver.

## Existing KubeletConfig

The Machine Config Operator does not merge KubeletConfigs that target the
same pool: the newest one overrides the others. A new KubeletConfig would
drop the existing one's settings. The preflight finds them from the live
MachineConfigs and blocks the step.

- **One existing KubeletConfig on that pool:** the profile must be added to
  it. The preflight names it (`tls_patch_existing=<name>`; in
  ocp-pqc-upgrades: `--patch-existing <name>`). If GitOps or a policy
  manages it, change it at its source, or it is reverted.
- **Several, or a custom pool with its own KubeletConfig:** the step stays
  blocked. Add the profile to each KubeletConfig by hand, one at a time,
  waiting for each pool to finish. Or ask Red Hat support.

## A profile set by someone else

If another tool or person set the TLS profile field, the dry run reports a
field-manager conflict and the step is blocked. Confirm nothing will set it
back before taking it over (`tls_take_ownership=true`; in ocp-pqc-upgrades:
`--take-ownership`).

## Not supported

- Hosted control planes (HyperShift): every step is blocked. Kubelet and
  control-plane TLS are set on the HostedCluster and NodePool.
- Managed OpenShift (OSD, ROSA, ARO): steps 2 to 4 are `RISK`. Confirm with
  the provider first.

## Ansible Automation Platform

Job template: playbook `tls_preflight.yml`, a cluster-admin "OpenShift or
Kubernetes API Bearer Token" credential. The job fails when there is a
`FAIL`. Local etcd backups are not visible to a job unless
`tls_etcd_backup_dir` points at mounted storage; the snapshot on the node
is still found.
