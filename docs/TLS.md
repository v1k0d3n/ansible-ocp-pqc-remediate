# Move a cluster to TLS 1.3

TLS 1.3 only is the `Modern` TLS profile. It is four changes, applied one at
a time, in order:

| Step | Commands start with | Changes | Effect |
|---|---|---|---|
| 1 | `tls-ingress` | IngressController | Router pods redeploy |
| 2 | `tls-kubelet-worker` | Kubelet, compute pool | Every node in the pool is drained and rebooted, one at a time |
| 3 | `tls-kubelet-master` | Kubelet, control-plane pool | Every node in the pool is drained and rebooted, one at a time |
| 4 | `tls-api` | APIServer (control plane) | The control plane rolls out, then pools whose node files follow the profile reboot |

Each step has the same commands. For step 1:

| Command | Does | Changes the cluster |
|---|---|---|
| `just tls-ingress-dry-run` | Shows the change and tries it with a server-side dry run | No |
| `just tls-ingress-apply` | Asks, backs up, applies, waits, verifies | Yes |
| `just tls-ingress-verify` | Tests real TLS handshakes on this step's endpoints | No |
| `just tls-ingress-rollback` | Asks, restores the saved state, waits | Yes |

Finish one step, and its reboots, before you start the next.

"No" means nothing is left changed. The preflight, every dry run and every
verify start one temporary helper pod on a control-plane node, in its own
namespace, and remove it. The pod is privileged, like `oc debug node`.

Every apply:

1. Runs the preflight and refuses unless the step is allowed.
2. Shows the change and tries it with a server-side dry run.
3. Asks you to type a confirmation.
4. Saves the exact current state in `tls-backups/` (git-ignored).
5. Applies only the TLS profile field, and waits for the rollout with a time limit.
6. Tests real TLS handshakes.

If anything fails it stops. When it fails after the change was sent, it
prints the rollback command. It never rolls back by itself: a second change during a failing rollout can make things
worse, so that decision stays with you.

## 1. Check your clients

After Step 1, clients of edge and re-encrypt routes need TLS 1.3. After
Step 4, clients of the API server and OAuth need TLS 1.3.

These cannot do TLS 1.3:

- RHEL 7 and CentOS 7 system tools (OpenSSL 1.0.2): `curl`, Python, Ansible run there
- Anything built against OpenSSL older than 1.1.1
- Java 8 older than 8u261
- Windows 10 and Windows Server 2019 or earlier (Schannel): .NET, PowerShell
- Go programs built with Go 1.12 or older
- Load balancers that run HTTPS health checks or re-encrypt to the cluster,
  TLS-inspecting proxies and firewalls, monitoring, backup and SIEM agents

By default no cluster log records which TLS version a client used. Test
from each client host. `OK` means that host's TLS library can do TLS 1.3:

```sh
# API: replace the host
echo | openssl s_client -connect api.example.com:6443 -tls1_3 2>/dev/null \
  | grep -q 'TLSv1\.3' && echo OK || echo FAIL

# A route: replace the host
echo | openssl s_client -connect app.apps.example.com:443 -tls1_3 2>/dev/null \
  | grep -q 'TLSv1\.3' && echo OK || echo FAIL
```

This tests the host's OpenSSL. An application with its own TLS stack (Java,
.NET, Go, Node.js) must be checked against the list above. Upgrade or
replace every client that fails before you continue.

## 2. Run the preflight

```sh
just tls-preflight
```

It leaves nothing changed. Every call is a get, a list or a server-side dry
run. One temporary pod reads four facts from a control-plane node and is
removed.

`-e tls_node_checks=false` creates nothing at all. The node checks then do
not run, including the image pull test: it becomes a `WARN` and no longer
blocks a step.

It also logs in to every control-plane node over SSH. That is the way back
if Step 4 leaves the API unreachable. Step 4 is `BLOCK` until it works on
every node. See [SSH access](#ssh-access-to-the-control-plane-nodes).

Steps 2, 3 and 4 drain nodes, so it also checks that images can be pulled.
See [Image pulls](#image-pulls).

Each line starts with its level:

| Level | Means |
|---|---|
| `PASS` | Checked and fine |
| `----` | Information |
| `WARN` | Look at this |
| `FAIL` | The cluster is not healthy, or something could not be read. No step may run. Fix it and run again |
| `RISK` | The step runs only after you checked this line and accept it |
| `BLOCK` | The step will not run. The line says what to do |

The summary gives each step one status:

| Status | Means |
|---|---|
| `READY` | Safe to apply |
| `DONE` | Already applied |
| `SKIP` | Nothing to do, for example a pool with no machines |
| `RISK` | Has `RISK` lines to check first |
| `BLOCK` | Has a `BLOCK` line, or the preflight has a `FAIL` |

## 3. Apply steps 1 to 3

One step at a time, in order:

```sh
# Step 1: ingress
just tls-ingress-dry-run
just tls-ingress-apply
just tls-ingress-verify

# Step 2: kubelet, compute nodes (the pool reboots)
just tls-kubelet-worker-dry-run
just tls-kubelet-worker-apply
just tls-kubelet-worker-verify

# Step 3: kubelet, control-plane nodes (the pool reboots)
just tls-kubelet-master-dry-run
just tls-kubelet-master-apply
just tls-kubelet-master-verify
```

The apply tests its own endpoints at the end. Run the verify command to
test them again at any time.

How an apply ends:

| Last line | Means |
|---|---|
| `STEP <n> COMPLETE` | Applied, rolled out and verified |
| `STEP <n> DID NOT COMPLETE` | The change was sent, then something failed. Read the message and decide whether to run the printed rollback command |
| `STEP <n> WAS NOT APPLIED` | The change request itself failed. Nothing was changed |
| `Step <n> was not applied. Nothing was changed.` | The preflight did not allow the step |
| `Step <n> is DONE. Nothing to do.` (or `SKIP`) | Already applied, or not needed on this cluster |
| `Not confirmed. Nothing was changed.` | You did not confirm |

- **Step 1** changes only the client-facing side of the router. Passthrough
  routes and router-to-backend (re-encrypt) connections are not changed.
  More IngressControllers: run it again with `-e tls_ingress_controller=<name>`.
- **Step 2** is `SKIP` when the pool has no machines (single-node and
  compact clusters).
- **Steps 2 and 3** reboot every node of the pool, one at a time. A wait
  shows `FAILED - RETRYING` for each check: that is one check, not a
  failure. Watch progress in another terminal with `oc get mcp`.

A step with `RISK` lines runs only with `-e tls_accept_risks=true`, after
you have checked each line.

## 4. Apply step 4

Step 4 reboots nodes even after Steps 2 and 3. The Machine Config Operator
renders some node files from the APIServer TLS profile. On 4.22 one is the
CRI-O metrics proxy static pod, in every pool. The preflight lists every pool
and file that will change. Plan Step 4 like a node update.

1. Check the clients of the API and OAuth again (section 1): CI systems,
   automation, monitoring, and everyone's `oc` and `kubectl`.
2. Take an etcd backup: `just etcd-backup`.
3. Save the break-glass command. Keep a copy outside the cluster:

   ```sh
   just tls-api-break-glass
   ```

4. Run the preflight. Read every `RISK` line under Step 4.
5. Fix a `BLOCK` for break-glass access. Step 4 does not run until SSH from
   your workstation works on every control-plane node. See
   [SSH access](#ssh-access-to-the-control-plane-nodes).
6. Apply:

   ```sh
   just tls-api-dry-run -e tls_accept_risks=true
   just tls-api-apply -e tls_accept_risks=true
   just tls-api-verify
   ```

   The apply tests only the API server at its end. `just tls-api-verify`
   tests all five endpoints of Step 4.

While the control plane rolls out, your own `oc` commands can time out or
answer `Unauthorized` for a short time. The apply waits through this. Run
the command again a minute later.

## 5. Verify

```sh
just tls-verify               # every step
just tls-ingress-verify       # one step: also tls-kubelet-worker-verify,
                              # tls-kubelet-master-verify, tls-api-verify
```

It tests a real TLS 1.2 handshake against each surface the steps change,
from one control-plane node, with the node's own OpenSSL. It changes nothing
except one temporary pod. It exits non-zero unless every endpoint answered
and rejected TLS 1.2.

| Command | Endpoints |
|---|---|
| `tls-ingress-verify` | The router, through a route |
| `tls-kubelet-worker-verify` | The kubelet of one compute node |
| `tls-kubelet-master-verify` | The kubelet of one control-plane node |
| `tls-api-verify` | API server, OAuth, etcd, kube-controller-manager, kube-scheduler |

| RESULT | Means | Action |
|---|---|---|
| `READY (TLS 1.3 only, PQ hybrid)` | Done | None |
| `TLS 1.3 only, no PQ hybrid yet` | The component's TLS library does not offer ML-KEM yet | Plan the platform update with Red Hat |
| `ACTION: TLS 1.2 still accepted` | The step for that endpoint is not applied or not rolled out | Check that step |
| `TLS 1.3 only, PQ hybrid not tested (node OpenSSL has no ML-KEM)` | The test node's OpenSSL cannot offer ML-KEM, so that part was not tested | Test from a host whose OpenSSL offers ML-KEM, or with the audit's `just audit-measure` |
| `UNREACHABLE` | Not reachable from the test node | Check the address or network policy |
| `UNKNOWN: unexpected handshake result` | The answer was neither a TLS 1.2 handshake nor a refusal | Investigate before continuing |

`HYBRID` is the post-quantum hybrid group negotiated over TLS 1.3. It tests
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, when the
node's OpenSSL supports ML-KEM.

For every other endpoint (operators, passthrough routes, workloads) run the
audit: [ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance).

## Roll back

Undo in reverse order: 4, then 3 and 2, then 1.

```sh
just tls-api-rollback -e tls_dry_run=true     # server-side dry run, no change
just tls-api-rollback                         # asks, restores, waits, checks
just tls-kubelet-master-rollback
just tls-kubelet-worker-rollback
just tls-ingress-rollback
```

- It uses the newest backup of that step that was applied to this cluster.
  To name one: `-e tls_backup=tls-backups/<folder>`. `just tls-backup-list` lists them.
- A profile that was unset before is removed. A profile that was set before
  gets its exact previous value back.
- A KubeletConfig the apply created is deleted. An existing one it changed
  gets its previous value back.
- Kubelet rollbacks reboot the pool's nodes again.
- A rollback of steps 2, 3 or 4 drains nodes. It warns when pods cannot pull
  an image, and still runs. See [Image pulls](#image-pulls).
- A backup from another cluster is refused.

API unreachable: [BREAK-GLASS.md](BREAK-GLASS.md).

### Manual rollback

Without a backup (for example a change made by hand), return a surface to
the platform default (`Intermediate`, TLS 1.2 and later) by removing the
field:

```sh
oc patch ingresscontroller/<name> -n openshift-ingress-operator --type=json \
  -p '[{"op":"remove","path":"/spec/tlsSecurityProfile"}]'
oc patch apiserver cluster --type=json \
  -p '[{"op":"remove","path":"/spec/tlsSecurityProfile"}]'
oc delete kubeletconfig tls13-prep-<pool>
```

## SSH access to the control-plane nodes

SSH is the failsafe, not the normal way to a node. For everyday work use
`oc`, for example `oc debug node/<node>`. Red Hat's Support guide says
"Accessing cluster nodes by using SSH is not recommended", and keeps SSH for
when the API or the kubelet does not answer (OpenShift Container Platform
4.22, Support, Troubleshooting, "Verifying node health":
[documentation](https://docs.redhat.com/en/documentation/openshift_container_platform/)).

This project follows that. Everything it does goes through the API. The one
exception is the check below: it logs in to prove the failsafe works, and
runs one fixed read-only command.

The break-glass restore runs on a control-plane node. If the API stops
answering after Step 4 and you cannot get to a node, the change cannot be
undone. So this is checked before Step 4, not after:

- `just tls-preflight` runs the check and reports it under Step 4.
- `just tls-api-dry-run` and `just tls-api-apply` run it again and refuse
  when it fails. `tls_accept_risks` does not override it.
- Steps 1 to 3 do not need it: they are undone through the API.

Run the check on its own:

```sh
just ssh-verify
```

It logs in to every control-plane node as `core` and looks for the recovery
kubeconfig. It never asks for a password or to accept a host key: it fails
and says why. It exits non-zero unless every node answers.

- "The host key is unknown or changed": your workstation has never
  connected to that node. Connect once by hand, check the host key, and
  accept it: `ssh core@<node>`. Then run the check again.
- It changes nothing. Like any SSH login, each one is recorded in the node's
  logs.
- "The node did not accept your SSH key": the check then lists the keys the
  nodes accept and the public keys on your workstation (your SSH agent and
  `~/.ssh/*.pub`), and says which ones match:

  ```text
  Keys the control-plane nodes accept for core (rendered-master-<hash>):
    ssh-ed25519  SHA256:<fingerprint>
  Your keys on this workstation:
    not accepted  ssh-rsa      SHA256:<fingerprint>  SSH agent
    accepted      ssh-ed25519  SHA256:<fingerprint>  ~/.ssh/id_ed25519.pub
  Next:
    Use the key file that matches: just ssh-verify -e ssh_check_key=~/.ssh/id_ed25519
  ```

  It reads public keys only and prints the type and SHA-256 fingerprint,
  never the key's comment. To list your own fingerprints:

  ```sh
  ssh-add -l                          # keys in your SSH agent
  ssh-keygen -lf ~/.ssh/<name>.pub    # one key file
  ```

  The accepted keys come from the MachineConfig each control-plane node
  runs. They are set in `99-master-ssh`:

  ```sh
  oc get machineconfig 99-master-ssh -o jsonpath='{.spec.config.passwd.users[*].sshAuthorizedKeys}'
  ```

- "The control-plane nodes accept no SSH key": no key is set for `core`, so
  SSH break-glass is not possible. Add a public key to the
  `sshAuthorizedKeys` of `core` in `99-master-ssh`, or use console access
  (below). Red Hat: "Changing SSH keys by using a machine config is
  supported only for the core user", and the change is applied "without
  draining or rebooting the node" (OpenShift Container Platform 4.22,
  "Machine config overview", "What can you change with machine configs?":
  [documentation](https://docs.redhat.com/en/documentation/openshift_container_platform/4.22/configure-machine_config_overview_2)).
  The audit reports the same under PQC-OPS-03.

- Another key file: `-e ssh_check_key=<path>`.
- Another address or login: `-e ssh_check_address_type=Hostname`,
  `-e ssh_check_user=<name>`.
- Through a bastion: set `ProxyJump` for the nodes in `~/.ssh/config`.
- No SSH by design: log in on the console of every control-plane node and
  become root, to prove you can. `core` has no password unless you set one.
  Then pass `-e tls_break_glass_access=console`. Nothing is checked for
  you: Step 4 lists it as a `RISK` to accept.

## Settings

Pass with `-e name=value`.

| Variable | Default | Does |
|---|---|---|
| `tls_ingress_controller` | `default` | IngressController of Step 1 |
| `tls_worker_pool` | `worker` | MachineConfigPool of Step 2 |
| `tls_control_plane_pool` | `master` | MachineConfigPool of Step 3 |
| `tls_accept_risks` | `false` | Apply a step that has `RISK` lines |
| `tls_break_glass_access` | `ssh` | Step 4: `ssh` checks SSH to every control-plane node and blocks when it fails. `console`: you state console access; not checked |
| `tls_patch_existing` | none | Steps 2 and 3: add the profile to this existing KubeletConfig |
| `tls_take_ownership` | `false` | Take over a profile field set by another field manager |
| `tls_dry_run` | `false` | Show the change and dry-run it. No backup, no change |
| `tls_confirm` | `false` | Skip the typed confirmation (needed where there is no terminal) |
| `tls_backup` | newest applied | Rollback: the backup folder to restore |
| `tls_backup_dir` | `tls-backups/` | Where applies save their state. An absolute path |
| `tls_node_checks` | `true` | Preflight: start the temporary pod for the node checks. `false` also skips the image pull test |
| `tls_image_pull_check` | `true` | Preflight: ask the image registry for the release image from one node. A failure blocks the steps that drain nodes: 2, 3, and 4 when a pool will reboot. Needs `tls_node_checks` |
| `tls_ignore_operators` | none | ClusterOperators whose state is not held against the cluster |
| `tls_etcd_backup_dir` | `backups/` | Where the preflight looks for local etcd backups |
| `ssh_check_user`, `ssh_check_key`, `ssh_check_address_type`, `ssh_check_timeout` | `core`, none, `InternalIP`, `10` | The SSH check: login, key file, node address, seconds per node |
| `tls_wait_ingress_minutes` | `30` | Time limit for the router rollout |
| `tls_wait_pool_minutes` | 60 + 20 per machine | Time limit for a pool rollout |
| `tls_wait_control_plane_minutes` | 90 + 20 per machine | Time limit for the control-plane rollout waits of Step 4 |
| `tls_pod_timeout` | `300` | Seconds to wait for the temporary pod |

Three waits have fixed limits: 15 minutes for the Machine Config Operator
to render a new config (steps 2, 3 and 4), and 20 minutes for
kube-apiserver to observe the new profile (Step 4).

## Image pulls

Steps 2, 3 and 4 drain nodes. A drained pod starts on another node and
pulls its image there, unless that node already holds it. If the pull
fails, the pod never starts. Its PodDisruptionBudget then refuses to evict
the last running copy, and the drain of the next node stalls.

On a cluster with more than one node, the preflight checks this before any
of those steps:

| Line | Means |
|---|---|
| `BLOCK` `<node> could not reach the registry of the release image` | One control-plane node asked the registry for the release image, with the node's own pull secret, mirrors and proxy settings, and got no answer. Steps 2 and 3 will not run, nor Step 4 when a pool will reboot. `tls_accept_risks` does not change that |
| `RISK` `N pods cannot pull an image now` | Pending pods in `ImagePullBackOff` or `ErrImagePull`. One workload with a wrong image name is harmless. Many pods in many namespaces point at the registry, DNS or the pull secret |

The test downloads no image. It runs on one node, so it does not prove
that every node can pull.

Find the cause, fix it, and run the preflight again:

```sh
oc get pods -A | grep -E 'ImagePullBackOff|ErrImagePull'
oc describe pod -n <namespace> <pod>
```

If the nodes are not meant to reach the registry of the release image,
skip the test. It is then listed as `WARN`:

```sh
just tls-preflight -e tls_image_pull_check=false
```

A step that already stopped with `MachineConfigPool <pool> is Degraded`
may be waiting on such a drain. This shows what the drain waits for:

```sh
oc logs -n openshift-machine-config-operator deploy/machine-config-controller \
  -c machine-config-controller | grep -i evict | tail
```

Once the pods it names can start, the drain continues by itself.

## An operator that is always degraded

On a cluster with no route to Red Hat, `insights` is often Degraded. To
leave it out of the health checks and the final stability wait:

```sh
just tls-preflight -e tls_ignore_operators=insights
just tls-ingress-apply -e tls_ignore_operators=insights
```

It is listed as `WARN`, never as `PASS`. Separate several names with
commas. The operators these steps depend on cannot be ignored:
authentication, dns, etcd, ingress, kube-apiserver, kube-controller-manager,
kube-scheduler, machine-config, network, openshift-apiserver.

## Existing KubeletConfig

The Machine Config Operator does not merge KubeletConfigs that target the
same pool: the newest one overrides the others. A new KubeletConfig would
drop the existing one's settings. The preflight finds them from the live
MachineConfigs and blocks the step.

`tls_patch_existing` has unit tests only. It has not been run on a live
cluster yet: try it on a test cluster first.

**One existing KubeletConfig on that pool:** add the profile to it. The
preflight names it:

```sh
just tls-kubelet-worker-apply -e tls_patch_existing=<name>
```

The backup records its previous value, and the rollback restores it. If
GitOps or a policy manages it (the preflight says so), make the change at
its source instead. Otherwise it is reverted.

**Several, or a custom pool with its own KubeletConfig:** the step stays
blocked. Add the profile to each KubeletConfig by hand, one at a time,
waiting for each pool to finish. Or ask Red Hat support.

## A profile set by someone else

If another tool or person set the TLS profile field, the dry run reports a
field-manager conflict and the step is blocked. `tls_take_ownership` has
unit tests only. It has not been run on a live cluster yet. After you
confirm nothing will set the field back:

```sh
just tls-ingress-apply -e tls_take_ownership=true
```

The backup records the previous value, and the rollback restores it.

## Ansible Automation Platform

> **Not yet run in AAP.** The playbooks take every confirmation as a
> variable, and CI runs the unit tests, the syntax check and
> `ansible-test sanity` on ansible-core 2.16 (the AAP 2.5 version). No
> playbook has been run in AAP. Run each step from a workstation on a test
> cluster first.

What a job needs:

- An execution environment with the `kubernetes.core` collection
  ([collections/requirements.yml](../collections/requirements.yml)), the
  Python packages `kubernetes`, `jsonpatch` and `PyYAML`
  ([requirements.txt](../requirements.txt)), and `openssh-clients` for the
  SSH check. This project does not ship an execution environment
  definition yet.
- The inventory in `inventory/` (`localhost` only).
- A cluster-admin "OpenShift or Kubernetes API Bearer Token" credential.

| Playbook | Extra variables |
|---|---|
| `tls_preflight.yml` | none |
| `tls_apply.yml` | `tls_step` (1 to 4), `tls_confirm: true`, and `tls_accept_risks: true` when you accept the `RISK` lines |
| `tls_rollback.yml` | `tls_step` (1 to 4), `tls_confirm: true` |
| `tls_verify.yml` | none for every step, or `tls_step` (1 to 4) for one |
| `tls_break_glass.yml` | none |

The `just` commands pass the step for you: `tls-ingress` is 1,
`tls-kubelet-worker` is 2, `tls-kubelet-master` is 3, `tls-api` is 4.

A job's filesystem is discarded when it ends, and the rollback needs the
state the apply saved. Set `tls_backup_dir` to storage mounted into the
execution environment.

Run `tls_apply.yml` with `tls_dry_run: true` first. It shows the preflight
and the change without making it.

Before Step 4:

1. Run `tls_break_glass.yml` as a job and keep its output outside the
   cluster. It prints the break-glass command. The apply prints only the
   previous profile and the path of `break-glass.txt` inside
   `tls_backup_dir`.
2. Decide how Step 4 proves break-glass access. The SSH check runs from
   the execution environment. It needs a key the nodes accept and the
   nodes' host keys in `known_hosts`: it never accepts a host key by
   itself. Neither is in a fresh execution environment, and this path has
   not been tried in AAP. Until it has, confirm console access to every
   control-plane node yourself and set `tls_break_glass_access: console`.

## Not supported

- Hosted control planes (HyperShift): every step is blocked. Kubelet and
  control-plane TLS are set on the HostedCluster and NodePool.
- Managed OpenShift (OSD, ROSA, ARO): steps 2 to 4 are `RISK`. Confirm with
  the provider first.
