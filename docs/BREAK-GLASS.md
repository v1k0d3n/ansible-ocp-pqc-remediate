# Break-glass recovery

Use this when the API cannot be reached after a control-plane TLS change
(Step 4) and the normal rollback cannot run.

## Before a control-plane change

1. Take an etcd backup: `just etcd-backup`. See [ETCD-BACKUP.md](ETCD-BACKUP.md).
2. Keep the installer's `auth/kubeconfig` (certificate-based, no OAuth
   needed) where you can use it.
3. Confirm SSH or console access to a control-plane node.
4. Run `just tls-preflight`. It confirms the recovery kubeconfig is on a
   control-plane node.
5. Write down the current profile. Empty output means unset:

   ```sh
   oc get apiserver cluster -o jsonpath='{.spec.tlsSecurityProfile}'
   ```

## `oc` cannot reach the API after the change

1. **Wait 10 minutes.** The API restarts during the rollout. On a
   single-node cluster it is unavailable for several minutes at a time.
2. Try the installer kubeconfig:
   `oc --kubeconfig <install-dir>/auth/kubeconfig get co`. If it works, roll
   back from there.
3. If your client cannot do TLS 1.3 (very old `oc` or `kubectl`, a RHEL 7
   host), use a current `oc` from a current host.
4. If nothing outside the cluster reaches the API, restore the profile on a
   control-plane node:

   ```sh
   ssh core@<control-plane-node>
   sudo -i
   export KUBECONFIG=/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/node-kubeconfigs/localhost-recovery.kubeconfig
   ```

   The profile was unset before:

   ```sh
   oc patch apiserver cluster --type=json -p '[{"op":"remove","path":"/spec/tlsSecurityProfile"}]'
   ```

   The profile had a value before (put the value you wrote down in place of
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
2. Roll the kubelet step back.
3. If the node stays `NotReady`, open a Red Hat support case.

## Routes fail after the ingress change

The API is not affected. Roll the ingress step back.
