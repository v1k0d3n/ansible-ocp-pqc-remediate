# Break-glass recovery

Use this when the API cannot be reached after a control-plane TLS change
(Step 4) and `just tls-api-rollback` cannot run.

## Before a control-plane change

1. Take an etcd backup: `just etcd-backup`. See [ETCD-BACKUP.md](ETCD-BACKUP.md).
2. Keep the installer's `auth/kubeconfig` (certificate-based, no OAuth
   needed) where you can use it.
3. Run `just tls-preflight`. It logs in to every control-plane node over
   SSH and confirms the recovery kubeconfig is there. Step 4 is blocked
   until that works. To run only this check: `just ssh-verify`.
4. No SSH by design: log in on the console of every control-plane node and
   become root, then use `-e tls_break_glass_access=console`.
5. Save the break-glass command for your cluster. Keep it outside the
   cluster:

   ```sh
   just tls-api-break-glass
   ```

   `just tls-api-apply` also writes it to
   `tls-backups/<time>-step4/break-glass.txt`. After Step 4, with the API
   unreachable, print it from that backup (needs no API access):

   ```sh
   just tls-api-break-glass -e tls_backup=tls-backups/<time>-step4
   ```

## `oc` cannot reach the API after the change

1. **Wait 10 minutes.** The API restarts during the rollout. On a
   single-node cluster it is unavailable for several minutes at a time.
2. Try the installer kubeconfig:
   `oc --kubeconfig <install-dir>/auth/kubeconfig get co`. If it works, run
   `KUBECONFIG=<install-dir>/auth/kubeconfig just tls-api-rollback`.
3. If your client cannot do TLS 1.3 (very old `oc` or `kubectl`, a RHEL 7
   host), use a current `oc` from a current host. Then run
   `just tls-api-rollback`.
4. If nothing outside the cluster reaches the API, run the saved break-glass
   command on a control-plane node. This is what SSH to the nodes is for.
   While the API answers, use `oc debug node/<node>` instead:

   ```sh
   ssh core@<control-plane-node>
   sudo -i
   export KUBECONFIG=/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/node-kubeconfigs/localhost-recovery.kubeconfig
   ```

   Then the `oc patch` line from the break-glass command. If the profile
   was unset before:

   ```sh
   oc patch apiserver cluster --type=json -p '[{"op":"remove","path":"/spec/tlsSecurityProfile"}]'
   ```

   If it had a value before (the break-glass command has it in place of
   `<previous>`):

   ```sh
   oc patch apiserver cluster --type=json -p '[{"op":"add","path":"/spec/tlsSecurityProfile","value":<previous>}]'
   ```

   Then watch it roll out:

   ```sh
   oc get co kube-apiserver -w
   ```

5. If `localhost-recovery.kubeconfig` also fails, the kube-apiserver is not
   running on that node. Do not edit static pod manifests. Open a Red Hat
   support case (severity 1 for production) and say you have an etcd backup.

## A node does not return after a kubelet change

1. `oc get mcp` and `oc get nodes`. The Machine Config Operator updates one
   node at a time and stops when a node fails, so the other nodes keep
   running.
2. `just tls-kubelet-worker-rollback` (or `tls-kubelet-master-rollback`).
3. If the node stays `NotReady`, open a Red Hat support case.

## Routes fail after the ingress change

The API is not affected. `just tls-ingress-rollback`.
