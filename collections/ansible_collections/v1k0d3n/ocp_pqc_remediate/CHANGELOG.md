# Changelog

## 0.4.2

- Fixed: when the cluster rejects the login and the `kubernetes.core`
  module crashes instead of failing cleanly, the access check now names the
  cause ("You are not logged in to the cluster, or the login has expired
  (401 Unauthorized).") instead of "MODULE FAILURE See stdout/stderr". Seen
  in AAP 2.7 with a rejected token, in ansible-ocp-pqc-compliance, which
  shares the wording and gets the same fix in 0.4.0.

## 0.4.1

Documentation corrected after a line-by-line review against the code. No
change to what the playbooks do.

- New: [docs/GUIDE.md](../../../../docs/GUIDE.md): who the project is for,
  who does what between this project and ansible-ocp-pqc-compliance, what
  to expect, what it does not do.
- Ansible Automation Platform: both AAP sections now say that nothing has
  been run in AAP, what a job needs, and that the SSH check of Step 4
  needs a key and host keys an execution environment does not have.
- Step 4 in AAP: the apply prints the path of `break-glass.txt`, not the
  command. Run `tls_break_glass.yml` first and keep its output.
- "Changes nothing" is now defined: the preflight, the dry runs and the
  verify commands start one temporary helper pod and remove it.
- docs/TLS.md: every way an apply can end, the missing RESULT row, what
  `tls_node_checks=false` turns off, the fixed wait limits, the host-key
  step for the SSH check, and that `tls_patch_existing` and
  `tls_take_ownership` have unit tests only.
- docs/ETCD-BACKUP.md: `etcd_backup_plan_only`, and that the default local
  folder is lost with an AAP job.
- Licence: unchanged, now stated and shipped in full. Everything is
  Apache-2.0 except the two modules, which import GPL code from
  `kubernetes.core` and are GPL-3.0-or-later. The README names them, the
  GPL text is added as `COPYING`, and both licence texts are now inside
  the collection file.
- CI: one result, `ci-passed`, for branch protection.

## 0.4.0

Break-glass access is easier to fix, and this project and the audit are
held in step. The TLS steps themselves are unchanged.

- `just ssh-verify`: when a node refuses your key, it lists the keys the
  control-plane nodes accept (read from the API) and the public keys on your
  workstation (SSH agent and `~/.ssh/*.pub`), says which ones match, and
  gives the command to use the matching key. It prints the key type and
  SHA-256 fingerprint only, never the key's comment, and reads no private
  key.
- When the control-plane nodes accept no SSH key at all, `just ssh-verify`
  and the Step 4 preflight say so: SSH break-glass is not possible until a
  key is added.
- An expired or missing cluster login is now one line with the command to
  log in, in every playbook. Before, `just ssh-verify`, `just etcd-backup`,
  `just tls-verify` and the rollbacks stopped with a Python traceback.
  `just tls-api-break-glass` says how to go on without the API.
- `docs/BREAK-GLASS.md` is the one recovery guide for this project and for
  ansible-ocp-pqc-compliance.
- `just workflow` and `w` in the menu show the typical order of work. The
  menu follows that order.
- `companion.yml` records what this project and ansible-ocp-pqc-compliance
  must keep the same: shared `just` recipes, the four step names, the
  restore commands, what is said when the cluster login cannot be used, and
  the commands, docs and controls each names from the other. Unit tests hold this project to it. `just companion` (part of
  `just check`, required in CI) compares the two projects.

## 0.3.0

Apply, verify and rollback of the TLS 1.3 change, ported from
ocp-pqc-upgrades.

- One `just` command for each step and action:
  `tls-<ingress|kubelet-worker|kubelet-master|api>-<dry-run|apply|verify|rollback>`.
- `tls_apply.yml` (`just tls-ingress-apply`, `just tls-ingress-dry-run`): runs
  the preflight, shows the change, tries it with a server-side dry run, asks
  for a typed confirmation, saves the exact previous state, applies only the
  TLS profile field, waits for the rollout with a time limit, and tests real
  TLS handshakes. A failure stops and prints the rollback command. Nothing
  rolls back by itself.
- `tls_rollback.yml` (`just tls-ingress-rollback`): restores the saved state.
  A profile that was unset is removed, one that was set gets its exact value
  back, a KubeletConfig the apply created is deleted. Refuses a backup from
  another cluster or another step.
- `tls_verify.yml` (`just tls-verify`, `just tls-ingress-verify`): TLS 1.2
  and post-quantum hybrid handshakes against every surface the steps change,
  or the surfaces of one step.
- `tls_break_glass.yml` (`just tls-api-break-glass`): prints the node-level
  restore of the control-plane profile. Needs no API access with a backup.
- `ssh_check` role and `ssh_verify.yml` (`just ssh-verify`): checks SSH as
  `core` to every control-plane node and the recovery kubeconfig on it, the
  access a break-glass restore needs. `ssh_check_key` picks the key file.
- The preflight runs that SSH check for Step 4 and blocks the step when it
  fails. `tls_accept_risks` does not override it. With console access to
  the nodes instead: `tls_break_glass_access=console`.
- The preflight checks image pulls before a step that drains nodes (2, 3
  and 4): one control-plane node asks the registry for the release image,
  and pending pods that cannot pull are listed. A node that cannot reach
  the registry is a `BLOCK`; pods that cannot pull are a `RISK`. Found on a
  live cluster: its nodes could not resolve the registry, the drained pods
  never started elsewhere, and the drain of the next node stalled. Skip the
  node test with `tls_image_pull_check=false`. The `tls` access profile now
  also needs to list pods. A rollback of steps 2 to 4 names such pods as a
  warning and is never refused for it.
- `tls_rollout` module: one read-only check of a rollout, for the waits. An
  unreachable API counts as "still running", not as a failure.
- `tls_patch_existing` and `tls_take_ownership` now work: add the profile
  to an existing KubeletConfig, or take over a field another manager set.
- New over the original: one playbook run instead of a dry-run and a second
  call; `tls_confirm` for runs without a terminal; `tls_ignore_operators`
  also applies to the final stability wait.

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
