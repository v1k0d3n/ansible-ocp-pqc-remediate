#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
# GPL because this module imports kubernetes.core module_utils, which are GPL-3.0-or-later.
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: pod_file_fetch
short_description: Copy one file out of a pod and prove it arrived whole
description:
  - Streams a file from a pod with C(cat) over the exec API, in binary, and
    reads everything the connection delivered, including data still buffered
    when it closes.
  - Hashes while writing. The file is written to C(dest).part, created
    readable by the owner only, and renamed to I(dest) only when its SHA-256
    equals I(sha256). Otherwise it retries, then fails and leaves no I(dest).
  - Use instead of kubernetes.core.k8s_cp from_pod, which can stop reading
    before the end of a large file and still report success.
version_added: 0.1.0
author: ansible-ocp-pqc-remediate contributors (@v1k0d3n)
extends_documentation_fragment:
  - kubernetes.core.k8s_auth_options
requirements:
  - kubernetes >= 24.2.0
options:
  namespace:
    description: The pod's namespace.
    type: str
    required: true
  pod:
    description: The pod name.
    type: str
    required: true
  container:
    description: The container. Default is the pod's first container.
    type: str
  remote_path:
    description: Absolute path of the file in the container.
    type: str
    required: true
  dest:
    description: Local file to write.
    type: path
    required: true
  sha256:
    description: The SHA-256 the copy must have (from sha256sum in the pod).
    type: str
    required: true
  retries:
    description: Attempts before failing.
    type: int
    default: 3
"""

EXAMPLES = r"""
- name: Copy a snapshot
  v1k0d3n.ocp_pqc_remediate.pod_file_fetch:
    namespace: ocp-pqc-etcd-backup-x
    pod: etcd-backup
    remote_path: /host/home/core/assets/backup/run/snapshot.db
    dest: backups/run/snapshot.db
    sha256: "{{ node_sums['snapshot.db'] }}"
"""

RETURN = r"""
sha256:
  description: SHA-256 of the copy (equal to the requested one).
  returned: success
  type: str
size:
  description: Bytes copied.
  returned: success
  type: int
attempts:
  description: Attempts used.
  returned: success
  type: int
"""

import copy
import hashlib
import os

from ansible_collections.kubernetes.core.plugins.module_utils.ansiblemodule import AnsibleModule
from ansible_collections.kubernetes.core.plugins.module_utils.args_common import AUTH_ARG_SPEC
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.client import get_api_client
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.core import AnsibleK8SModule
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.exceptions import CoreException

try:
    import yaml
    from kubernetes.client.apis import core_v1_api
    from kubernetes.stream import stream
except ImportError:
    pass  # reported by AnsibleK8SModule

STDOUT = 1
STDERR = 2
ERROR = 3  # the exec API reports the exit status on channel 3


def _fetch_once(api, params, part):
    """One copy into `part`. Returns (sha256, size, error text or None)."""
    kwargs = {"container": params["container"]} if params.get("container") else {}
    resp = stream(api.connect_get_namespaced_pod_exec, params["pod"], params["namespace"],
                  command=["cat", params["remote_path"]], stdout=True, stderr=True, stdin=False, tty=False,
                  _preload_content=False, binary=True, **kwargs)
    digest, size, errors = hashlib.sha256(), 0, []
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        def drain():
            nonlocal size
            data = resp.read_channel(STDOUT)
            if data:
                fh.write(data)
                digest.update(data)
                size += len(data)
            err = resp.read_channel(STDERR)
            if err:
                errors.append(err.decode("utf-8", "replace"))
        while resp.is_open():
            resp.update(timeout=1)
            drain()
        drain()  # frames buffered when the connection closed
    status = resp.read_channel(ERROR)
    resp.close()
    if status:
        doc = yaml.safe_load(status.decode("utf-8", "replace")) or {}
        if doc.get("status") != "Success":
            errors.append(doc.get("message") or "cat failed")
    return digest.hexdigest(), size, ("".join(errors).strip() or None)


def run(module, client):
    params = module.params
    want = params["sha256"].strip().lower()
    dest = params["dest"]
    if module.check_mode:
        module.exit_json(changed=True)
    api = core_v1_api.CoreV1Api(client.client)
    part = dest + ".part"
    last = None
    for attempt in range(1, max(1, params["retries"]) + 1):
        got, size, err = _fetch_once(api, params, part)
        if err is None and got == want:
            os.replace(part, dest)
            module.exit_json(changed=True, sha256=got, size=size, attempts=attempt)
        last = "attempt %d: %s" % (attempt, err or "SHA-256 %s != expected %s (%d bytes)" % (got, want, size))
    if os.path.exists(part):
        os.remove(part)
    module.fail_json(msg="%s: copy did not arrive whole after %d attempts; last %s" % (
        params["remote_path"], params["retries"], last))


def main():
    spec = copy.deepcopy(AUTH_ARG_SPEC)
    spec.update(namespace=dict(type="str", required=True), pod=dict(type="str", required=True),
                container=dict(type="str"), remote_path=dict(type="str", required=True),
                dest=dict(type="path", required=True), sha256=dict(type="str", required=True, no_log=False),
                retries=dict(type="int", default=3))
    module = AnsibleK8SModule(module_class=AnsibleModule, check_pyyaml=False, argument_spec=spec,
                              supports_check_mode=True)
    try:
        client = get_api_client(module)
        run(module, client.client)
    except CoreException as e:
        module.fail_from_exception(e)


if __name__ == "__main__":
    main()
