#!/usr/bin/python
# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
# GPL because this module imports kubernetes.core module_utils, which are GPL-3.0-or-later.
from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = r"""
module: tls_rollout
short_description: Say whether a TLS profile change has finished rolling out
description:
  - Reads the cluster once and reports whether one rollout has finished
    (I(settled)), cannot finish (I(stop)), or is still running (neither).
  - Read-only. Use it with C(until), C(retries) and C(delay) to wait.
  - A value that cannot be read never counts as settled. While the API is
    unreachable, which is expected during a control-plane rollout, the result
    is "still running", not a failure.
version_added: 0.3.0
author: ansible-ocp-pqc-remediate contributors (@v1k0d3n)
extends_documentation_fragment:
  - kubernetes.core.k8s_auth_options
requirements:
  - kubernetes >= 24.2.0
options:
  check:
    description:
      - C(ingress) the IngressController I(name) reports the minimum I(want) and
        its router pods are all new, Ready and none terminating.
      - C(rendered) the MachineConfigPool I(pool) has a rendered config other
        than I(previous). Stops when I(kubeletconfig) reports a Failure.
      - C(pools) every machine of every pool in I(pools) runs its rendered config.
      - C(kas_min) kube-apiserver observes the minimum I(want).
      - C(static_pods) every control-plane node runs the latest revision of each
        static-pod operator, and kube-apiserver's is newer than I(before).
      - C(stable) every ClusterOperator is Available, not Degraded and not
        Progressing, and every MachineConfigPool is Updated, for
        I(hold_seconds) in a row.
    type: str
    required: true
    choices: [ingress, rendered, pools, kas_min, static_pods, stable]
  name:
    description: IngressController name, for C(ingress).
    type: str
  want:
    description: The minTLSVersion to wait for, for C(ingress) and C(kas_min).
    type: str
  pool:
    description: MachineConfigPool name, for C(rendered).
    type: str
  previous:
    description: The rendered config name before the change, for C(rendered).
    type: str
  kubeletconfig:
    description: KubeletConfig to watch for a Failure, for C(rendered).
    type: str
  pools:
    description: MachineConfigPool names, for C(pools).
    type: list
    elements: str
  before:
    description: kube-apiserver's latestAvailableRevision before the change, for C(static_pods).
    type: int
    default: -1
  ignore_operators:
    description: ClusterOperators whose state is not held against the cluster, for C(stable).
    type: list
    elements: str
    default: []
  hold_seconds:
    description: How long the cluster must stay stable, for C(stable). The module samples for this long.
    type: int
    default: 0
  interval:
    description: Seconds between samples while holding.
    type: int
    default: 15
"""

EXAMPLES = r"""
- name: Wait for the worker pool
  v1k0d3n.ocp_pqc_remediate.tls_rollout:
    check: pools
    pools: [worker]
  register: rollout
  until: rollout.settled or rollout.stop
  retries: 120
  delay: 30
"""

RETURN = r"""
settled:
  description: The rollout has finished.
  type: bool
  returned: always
stop:
  description: The rollout cannot finish (for example a Degraded pool). Waiting longer will not help.
  type: bool
  returned: always
readable:
  description: Whether the API answered.
  type: bool
  returned: always
detail:
  description: What was seen.
  type: str
  returned: always
"""

import copy
import time

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.kubernetes.core.plugins.module_utils.args_common import AUTH_ARG_SPEC
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.client import get_api_client
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.core import AnsibleK8SModule
from ansible_collections.kubernetes.core.plugins.module_utils.k8s.exceptions import CoreException
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.module_utils import tls_state

try:
    from kubernetes.dynamic.exceptions import NotFoundError
except ImportError:  # reported by AnsibleK8SModule
    NotFoundError = Exception

MCO = "machineconfiguration.openshift.io/v1"
OPERATOR = "operator.openshift.io/v1"
REQUIRED = {"ingress": ("name", "want"), "rendered": ("pool", "previous"), "pools": ("pools",),
            "kas_min": ("want",), "static_pods": (), "stable": ()}


def get_one(client, kind, api_version, name, namespace=None):
    """The object, or None when it does not exist."""
    try:
        return client.resource(kind, api_version).get(name=name, namespace=namespace).to_dict()
    except NotFoundError:
        return None


def get_all(client, kind, api_version, namespace=None, label_selector=None):
    kwargs = {}
    if namespace:
        kwargs["namespace"] = namespace
    if label_selector:
        kwargs["label_selector"] = label_selector
    return client.resource(kind, api_version).get(**kwargs).to_dict().get("items") or []


def evaluate(client, params):
    check = params["check"]
    if check == "ingress":
        name = params["name"]
        return tls_state.ingress_rollout(
            get_one(client, "IngressController", OPERATOR, name, "openshift-ingress-operator"),
            get_one(client, "Deployment", "apps/v1", "router-%s" % name, "openshift-ingress"),
            get_all(client, "Pod", "v1", "openshift-ingress", "%s=%s" % (tls_state.ROUTER_LABEL, name)),
            params["want"])
    if check == "rendered":
        kubeletconfig = None
        if params.get("kubeletconfig"):
            kubeletconfig = get_one(client, "KubeletConfig", MCO, params["kubeletconfig"])
        return tls_state.rendered_rollout(get_one(client, "MachineConfigPool", MCO, params["pool"]),
                                          params["previous"], kubeletconfig)
    if check == "pools":
        return tls_state.pools_rollout(get_all(client, "MachineConfigPool", MCO), params["pools"])
    if check == "kas_min":
        return tls_state.kas_min_rollout(get_one(client, "KubeAPIServer", OPERATOR, "cluster"), params["want"])
    if check == "static_pods":
        operators = dict((key, get_one(client, kind, OPERATOR, "cluster"))
                         for key, kind in tls_state.STATIC_POD_OPERATORS)
        return tls_state.static_pods_rollout(operators, params["before"])
    return tls_state.stable_now(get_all(client, "ClusterOperator", "config.openshift.io/v1"),
                                get_all(client, "MachineConfigPool", MCO), params["ignore_operators"])


def sample(module):
    """One verdict. An API that does not answer is "still running"."""
    try:
        result = evaluate(get_api_client(module), module.params)
        result["readable"] = True
        return result
    except CoreException:
        raise
    except Exception as exc:
        result = tls_state.verdict(detail="API not readable (expected during control-plane rollouts): %s" % (
            " ".join(str(exc).split())[:200]))
        result["readable"] = False
        return result


def main():
    spec = copy.deepcopy(AUTH_ARG_SPEC)
    spec.update(
        check=dict(type="str", required=True, choices=sorted(REQUIRED)),
        name=dict(type="str"), want=dict(type="str"), pool=dict(type="str"), previous=dict(type="str"),
        kubeletconfig=dict(type="str"), pools=dict(type="list", elements="str"),
        before=dict(type="int", default=-1), ignore_operators=dict(type="list", elements="str", default=[]),
        hold_seconds=dict(type="int", default=0), interval=dict(type="int", default=15))
    module = AnsibleK8SModule(module_class=AnsibleModule, check_pyyaml=False, argument_spec=spec,
                              supports_check_mode=True)
    missing = [p for p in REQUIRED[module.params["check"]] if module.params.get(p) in (None, "", [])]
    if missing:
        module.fail_json(msg="check=%s needs: %s" % (module.params["check"], ", ".join(missing)))
    try:
        result = sample(module)
        # Stable means stable for a while: one bad sample ends the hold.
        deadline = time.time() + max(0, module.params["hold_seconds"])
        while module.params["check"] == "stable" and result["settled"] and time.time() < deadline:
            time.sleep(max(1, module.params["interval"]))
            result = sample(module)
        module.exit_json(changed=False, **result)
    except CoreException as e:
        module.fail_from_exception(e)


if __name__ == "__main__":
    main()
