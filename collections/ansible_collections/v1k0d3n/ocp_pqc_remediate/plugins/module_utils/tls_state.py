# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""How the tls role reads rollout state. Shared by the preflight (filters)
and by the tls_rollout module that waits for a change to finish, so both
judge "settled" the same way. Ported from ocp-pqc-upgrades scripts/lib.sh.

Rule: a value that cannot be read never counts as settled.
"""
from __future__ import absolute_import, division, print_function

__metaclass__ = type

# Operators with static pods on every control-plane node: (read key, kind).
STATIC_POD_OPERATORS = (("kubeapiserver", "KubeAPIServer"), ("etcd", "Etcd"),
                        ("kubecontrollermanager", "KubeControllerManager"), ("kubescheduler", "KubeScheduler"))
# Operators these steps roll out or depend on. tls_ignore_operators cannot
# excuse them.
PROTECTED_OPERATORS = ("authentication", "dns", "etcd", "ingress", "kube-apiserver", "kube-controller-manager",
                       "kube-scheduler", "machine-config", "network", "openshift-apiserver")
ROUTER_LABEL = "ingresscontroller.operator.openshift.io/deployment-ingresscontroller"


class ReadError(Exception):
    """A value a decision depends on could not be read."""


def _get(obj, *path):
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _name(obj):
    return _get(obj, "metadata", "name")


def _cond(obj, kind):
    for c in _get(obj, "status", "conditions") or []:
        if c.get("type") == kind:
            return c
    return {}


def _is(obj, kind):
    return _cond(obj, kind).get("status") == "True"


def is_num(value):
    """A non-negative whole number, as the API returns it or as text."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value >= 0
    return isinstance(value, str) and value.isdigit()


def unstable_operators(cos, ignore=()):
    """(unstable, ignored): ClusterOperators not Available, Degraded or
    Progressing, as "name (why)". Raises ReadError on an empty list."""
    if not cos:
        raise ReadError("no ClusterOperators returned")
    bad, ignored = [], []
    for co in sorted(cos, key=lambda c: _name(c) or ""):
        why = []
        if not _is(co, "Available"):
            why.append("not Available")
        if _is(co, "Degraded"):
            why.append("Degraded")
        if _is(co, "Progressing"):
            why.append("Progressing")
        if why:
            entry = "%s (%s)" % (_name(co), ", ".join(why))
            (ignored if _name(co) in ignore else bad).append(entry)
    return bad, ignored


def static_pods_settled(operators, before=-1):
    """True when every control-plane node runs the latest revision of each
    static-pod operator, and kube-apiserver's latest revision is newer than
    `before`. operators: {read key: object}."""
    latest = _get(operators.get("kubeapiserver"), "status", "latestAvailableRevision")
    if not is_num(latest) or int(latest) <= before:
        return False
    for key, _kind in STATIC_POD_OPERATORS:
        obj = operators.get(key)
        latest = _get(obj, "status", "latestAvailableRevision")
        statuses = _get(obj, "status", "nodeStatuses") or []
        if not is_num(latest) or not statuses:
            return False
        for st in statuses:
            if st.get("currentRevision") != latest:
                return False
            if st.get("targetRevision") not in (None, 0, latest):
                return False
    return True


def pool_machines(pool):
    count = _get(pool, "status", "machineCount")
    if not is_num(count):
        raise ReadError("pool %s machineCount is '%s'" % (_name(pool), count))
    return int(count)


def pool_sources(pool):
    return [s.get("name") for s in _get(pool, "spec", "configuration", "source") or [] if s.get("name")]


def pool_rendered(pool):
    return _get(pool, "spec", "configuration", "name") or ""


def pool_state(pool):
    """settled: every machine runs the pool's rendered config. degraded: the
    pool reports Degraded. updating: anything else."""
    if _is(pool, "Degraded"):
        return "degraded"
    spec, status = pool_rendered(pool), _get(pool, "status", "configuration", "name")
    machines, updated = _get(pool, "status", "machineCount"), _get(pool, "status", "updatedMachineCount")
    if spec and spec == status and _is(pool, "Updated") and is_num(machines) and updated == machines:
        return "settled"
    return "updating"


def kubeletconfig_failure(kubeletconfig):
    """The newest condition when it is a Failure, else None."""
    conditions = _get(kubeletconfig, "status", "conditions") or []
    if conditions and str(conditions[-1].get("type", "")).startswith("Failure"):
        return "%s %s" % (conditions[-1].get("type"), conditions[-1].get("message") or "")
    return None


# ------------------------------------------------------------------ rollouts
def verdict(settled=False, stop=False, detail=""):
    """settled: the rollout finished. stop: it cannot finish; waiting longer
    will not help. Neither: keep waiting."""
    return {"settled": bool(settled) and not stop, "stop": bool(stop), "detail": detail}


def ingress_rollout(ingresscontroller, deployment, pods, want):
    """The operator reports the wanted minimum and the router rollout is
    complete: exactly <replicas> pods exist, all new, all Ready, none
    terminating."""
    name = _name(ingresscontroller)
    if ingresscontroller is None or deployment is None or pods is None:
        return verdict(detail="ingress state not readable")
    if _is(ingresscontroller, "Degraded"):
        return verdict(stop=True, detail="IngressController %s is Degraded" % name)
    minimum = _get(ingresscontroller, "status", "tlsProfile", "minTLSVersion")
    if minimum != want:
        return verdict(detail="IngressController %s reports %s, waiting for %s" % (name, minimum, want))
    replicas = _get(deployment, "spec", "replicas")
    generation = _get(deployment, "metadata", "generation")
    status = deployment.get("status") or {}
    if not is_num(replicas) or not is_num(generation):
        return verdict(detail="router deployment not readable")
    counts = [status.get(k) or 0 for k in ("replicas", "updatedReplicas", "availableReplicas")]
    if generation != status.get("observedGeneration") or counts != [replicas] * 3 or status.get("unavailableReplicas"):
        return verdict(detail="router rollout: %s of %s pods updated, %s available" % (counts[1], replicas, counts[2]))
    ready = [p for p in pods if not _get(p, "metadata", "deletionTimestamp") and _is(p, "Ready")]
    if len(pods) != replicas or len(ready) != replicas:
        return verdict(detail="router pods: %d exist, %d Ready, %s wanted" % (len(pods), len(ready), replicas))
    return verdict(settled=True, detail="router for %s serves %s on %s pods" % (name, want, replicas))


def rendered_rollout(pool, previous, kubeletconfig=None):
    """A new rendered config replaced `previous`. Stops on a KubeletConfig
    whose newest condition is a Failure."""
    failure = kubeletconfig_failure(kubeletconfig) if kubeletconfig else None
    if failure:
        return verdict(stop=True, detail="KubeletConfig %s: %s" % (_name(kubeletconfig), failure))
    rendered = pool_rendered(pool) if pool else ""
    if rendered and rendered != previous:
        return verdict(settled=True, detail="pool %s renders %s" % (_name(pool), rendered))
    return verdict(detail="pool %s still renders %s" % (_name(pool), rendered or "nothing readable"))


def pools_rollout(pools, names):
    """Every machine of every named pool runs its pool's rendered config.
    At least one pool is required."""
    if not names:
        return verdict(stop=True, detail="no pools given")
    by_name = dict((_name(p), p) for p in pools or [])
    details, settled = [], True
    for name in names:
        pool = by_name.get(name)
        if pool is None:
            return verdict(detail="pool %s not readable" % name)
        state = pool_state(pool)
        if state == "degraded":
            return verdict(stop=True, detail="MachineConfigPool %s is Degraded" % name)
        details.append("pool %s: %s/%s machines updated" % (
            name, _get(pool, "status", "updatedMachineCount"), _get(pool, "status", "machineCount")))
        settled = settled and state == "settled"
    return verdict(settled=settled, detail="; ".join(details))


def kas_min_rollout(kubeapiserver, want):
    """kube-apiserver observes the wanted minimum."""
    minimum = _get(kubeapiserver, "spec", "observedConfig", "servingInfo", "minTLSVersion")
    if minimum and minimum == want:
        return verdict(settled=True, detail="kube-apiserver observes %s" % minimum)
    return verdict(detail="kube-apiserver observes %s, waiting for %s" % (minimum, want))


def static_pods_rollout(operators, before):
    settled = static_pods_settled(operators, before)
    latest = _get(operators.get("kubeapiserver"), "status", "latestAvailableRevision")
    return verdict(settled=settled, detail="kube-apiserver revision %s (before the change: %s)%s" % (
        latest, before, "" if settled else ", nodes still moving to the latest revisions"))


def stable_now(clusteroperators, pools, ignore=()):
    """Every ClusterOperator Available, not Degraded, not Progressing (except
    the ignored ones) and every MachineConfigPool Updated."""
    try:
        bad, _ignored = unstable_operators(clusteroperators, ignore)
    except ReadError as exc:
        return verdict(detail=str(exc))
    if not pools:
        return verdict(detail="no MachineConfigPools returned")
    updating = sorted(_name(p) for p in pools if not _is(p, "Updated"))
    if bad or updating:
        return verdict(detail="not stable yet: %s%s" % (
            ("operators: %s " % ", ".join(bad)) if bad else "",
            ("pools updating: %s" % ", ".join(updating)) if updating else ""))
    return verdict(settled=True, detail="cluster stable")
