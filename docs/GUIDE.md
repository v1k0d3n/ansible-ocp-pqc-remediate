# Guide: who this is for and how to use it

## What this project is

Playbooks that change an OpenShift cluster, with a backup before, a check
before, a verification after, and a way back. Today: an etcd backup, and
the move to TLS 1.3 in four steps.

It does not decide what needs changing. That is the job of
[ansible-ocp-pqc-compliance](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance),
the read-only audit. Its guide:
[docs/GUIDE.md](https://github.com/v1k0d3n/ansible-ocp-pqc-compliance/blob/main/docs/GUIDE.md).

## Who it is for

| You are | You use it to |
|---|---|
| Platform operations, cluster administrator | Take an etcd backup, apply the TLS 1.3 change one step at a time, verify it, roll it back |
| Change manager or reviewer | Read the preflight and the dry run before approving: what changes, what reboots, what is at risk |
| Security, audit or compliance team | Nothing here. Use ansible-ocp-pqc-compliance, and read this page to know what operations will do |

## Who does what

Two projects, two roles. Different people can run them with different
credentials.

| | This project | ansible-ocp-pqc-compliance |
|---|---|---|
| Job | Change and undo | Audit and report |
| Typical owner | Platform operations | Security, audit, compliance |
| Changes the cluster | Yes | No |
| Cluster access | cluster-admin, and SSH to the control-plane nodes for Step 4 | Read-only |
| Produces | An etcd backup, the saved state of each step, the change, the rollback | Reports, POA&M, CBOM, `break-glass.txt` |
| Decides | Whether and when to change, and whether to roll back | What is open, and how it maps to your frameworks |

How the two fit together:

- The audit names the fix. Each TLS finding in its report names a step and
  a command of this project.
- This project makes the change. It never marks a finding as fixed.
- The audit confirms it. Run `just audit` there before the first step and
  after the last (`just audit-measure` also tests real handshakes), then
  `just compare`.

## What you need

- A workstation with RHEL 9 or macOS, Python 3.13 or newer, `oc` and `just`.
- OpenShift 4.x. Tested live on 4.22, on a multi-node cluster.
- A cluster-admin login. `just access` and `just access-tls` list anything
  missing.
- For Step 4: SSH as `core` to every control-plane node from your
  workstation, with each node's host key already accepted, or console
  access to them. `just ssh-verify` checks the SSH logins.
- A test cluster first. This project is not 1.0.
- A maintenance window for steps 2 to 4. They reboot nodes.

## How to use it

1. Install and log in:

   ```sh
   just setup
   just login https://api.<cluster>:6443
   just access
   just access-tls
   ```

2. Back up etcd. Move the backup to encrypted storage: it holds every
   cluster secret. [ETCD-BACKUP.md](ETCD-BACKUP.md)

   ```sh
   just etcd-backup
   ```

3. Check that every client can do TLS 1.3. No cluster log tells you:
   [TLS.md](TLS.md#1-check-your-clients).
4. Check what can run, and the way back in:

   ```sh
   just tls-preflight
   just ssh-verify
   ```

5. Apply one step at a time, in this order: `ingress`, `kubelet-worker`,
   `kubelet-master`, `api`. For each:

   ```sh
   just tls-ingress-dry-run      # shows the change, changes nothing
   just tls-ingress-apply        # asks, saves the state, applies, waits, verifies
   ```

   Step 4 (`api`) has `RISK` lines on most clusters. Read them, then add
   `-e tls_accept_risks=true`: [TLS.md](TLS.md#4-apply-step-4).

6. Verify every step at once:

   ```sh
   just tls-verify
   ```

7. Ask for a new audit with ansible-ocp-pqc-compliance.

`just workflow` prints this order. `just` on its own shows a menu. Every
detail: [TLS.md](TLS.md).

## What to expect

- No lasting change without your confirmation: typed on a workstation, a
  variable in AAP. Every apply shows its plan first.
- The preflight, the dry runs and the verify commands leave nothing
  changed. They start one temporary helper pod on a control-plane node and
  remove it.
- Step 1 redeploys the router pods. Steps 2 and 3 drain and reboot every
  node of a pool, one at a time. Step 4 rolls out the control plane, then
  reboots nodes again.
- It takes time. On a five-node test cluster a step took between 4 and 35
  minutes, and a rollback between 2 and 31 minutes.
- After Step 1, clients of your routes need TLS 1.3. After Step 4, clients
  of the API and OAuth need TLS 1.3.
- A failed step stops. When the change was already sent, it prints the
  rollback command. Nothing rolls back by itself.
- Rollbacks restore the state the apply saved in `tls-backups/`. Keep that
  folder. Undo in reverse order.
- If the API stops answering after Step 4, recovery is on a control-plane
  node: [BREAK-GLASS.md](BREAK-GLASS.md).

## What it does not do

- It does not audit, score or report. It does not tell you whether you are
  compliant.
- It does not restore etcd. It takes the backup; the restore is Red Hat's
  procedure: [ETCD-BACKUP.md](ETCD-BACKUP.md#restore).
- It does not change certificates, SSH settings, FIPS mode or etcd
  encryption. The TLS steps set only the TLS profile of the
  IngressController, the kubelets (through a KubeletConfig, which it
  creates when the pool has none) and the APIServer.
- It does not support hosted control planes. On managed OpenShift, steps 2
  to 4 are marked as a risk: [TLS.md](TLS.md#not-supported).
- It does not roll back by itself, and it does not skip a failed check.

## Where it runs

| Where | Status |
|---|---|
| Workstation, macOS | Tested live |
| Workstation, RHEL 9 | Setup and every check run in CI. No live run yet |
| Ansible Automation Platform | The playbooks take every confirmation as a variable. Not yet run in AAP, and the SSH check of Step 4 needs extra setup there: [TLS.md](TLS.md#ansible-automation-platform), [ETCD-BACKUP.md](ETCD-BACKUP.md#ansible-automation-platform) |

What has been tested live, and what has not:
[DEVELOPMENT.md](DEVELOPMENT.md).

## Questions and changes

- A bug: open an issue. Remove cluster details first:
  [SECURITY.md](../SECURITY.md).
- A change: open a pull request. `main` is protected and takes changes
  only through pull requests that pass CI: [DEVELOPMENT.md](DEVELOPMENT.md#rules).
