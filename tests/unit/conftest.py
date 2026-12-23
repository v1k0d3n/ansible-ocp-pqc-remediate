"""Fixtures: synthetic objects shaped like what k8s_info returns from
OpenShift 4.22. Names are invented."""
import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "collections"))


def cond(kind, status, reason=None, message=None):
    c = {"type": kind, "status": status}
    if reason:
        c["reason"] = reason
    if message:
        c["message"] = message
    return c


def node(name, roles=("worker",), ready=True, unschedulable=False):
    labels = {"node-role.kubernetes.io/%s" % r: "" for r in roles}
    return {"metadata": {"name": name, "labels": labels}, "spec": {"unschedulable": unschedulable} if unschedulable else {},
            "status": {"conditions": [cond("Ready", "True" if ready else "False")]}}


def co(name, available=True, degraded=False, progressing=False):
    return {"metadata": {"name": name}, "status": {"conditions": [
        cond("Available", str(available)), cond("Degraded", str(degraded), message="disk pressure" if degraded else None),
        cond("Progressing", str(progressing))]}}


BASE = {
    "nodes": [node("cp-2", ("master", "control-plane")), node("cp-1", ("master", "control-plane")),
              node("cp-3", ("master", "control-plane")), node("w-1"), node("w-2")],
    "clusteroperators": [co("etcd"), co("kube-apiserver"), co("insights", available=False, degraded=True)],
    "clusterversion": {"spec": {"clusterID": "00000000-0000-0000-0000-000000000000"},
                       "status": {"desired": {"version": "4.22.22",
                                              "image": "quay.example.com/release@sha256:" + "1" * 64},
                                  "conditions": [cond("Progressing", "False")]}},
    "proxy": {"status": {}},
    "tools": {"status": {"tags": [{"tag": "latest", "items": [
        {"dockerImageReference": "quay.example.com/release@sha256:" + "0" * 64}]}]}},
    "operators": [{"kind": "KubeAPIServer", "metadata": {"name": "cluster"}, "status": {"conditions": []}}],
}


def raw(**changes):
    r = copy.deepcopy(BASE)
    r.update(changes)
    return r


# ------------------------------------------------------------------ tls role
import base64  # noqa: E402

CLUSTER_ID = "00000000-0000-0000-0000-000000000000"
PARAMS = {"ingress_controller": "default", "worker_pool": "worker", "control_plane_pool": "master"}
POOL_LABEL = "pools.operator.machineconfiguration.openshift.io/%s"


def managed(*managers):
    return [{"manager": m} for m in managers]


def pool(name, machines=3, sources=None, paused=False, label=True, updated=True, degraded=False, rendered=None):
    rendered = rendered or "rendered-%s-0a1b2c" % name
    sources = sources if sources is not None else ["00-%s" % name, "01-%s-kubelet" % name]
    return {"metadata": {"name": name, "labels": {POOL_LABEL % name: ""} if label else {}},
            "spec": {"paused": paused, "configuration": {"name": rendered, "source": [{"name": s} for s in sources]}},
            "status": {"machineCount": machines, "updatedMachineCount": machines if updated else 0,
                       "configuration": {"name": rendered if updated else "rendered-%s-old" % name},
                       "conditions": [cond("Updated", str(updated)), cond("Degraded", str(degraded))]}}


def mc_fact(owner=None, files=None):
    return {"owner": owner, "files": files, "error": None}


def mc_file(path, text, encoding="url", gz=False):
    import gzip as _gzip
    from urllib.parse import quote
    data = text.encode()
    if gz:
        data = _gzip.compress(data)
    if encoding == "base64":
        source = "data:text/plain;charset=utf-8;base64," + base64.b64encode(data).decode()
    else:
        source = "data:," + quote(data)
    return {"path": path, "contents": dict({"source": source}, **({"compression": "gzip"} if gz else {}))}


def rendered_mc(name, files):
    return {"metadata": {"name": name}, "spec": {"config": {"storage": {"files": files}}}}


def kubeletconfig(name, profile=None, failure=None, managers=()):
    spec = {"tlsSecurityProfile": {"type": profile, profile.lower(): {}}} if profile else {}
    conditions = [cond("Success", "True")] + ([cond("Failure", "False", message=failure)] if failure else [])
    return {"metadata": {"name": name, "managedFields": managed(*managers)}, "spec": spec,
            "status": {"conditions": conditions}}


def static_operator(latest=10, statuses=None):
    statuses = statuses if statuses is not None else [{"nodeName": "cp-%d" % i, "currentRevision": latest}
                                                      for i in (1, 2, 3)]
    return {"metadata": {"name": "cluster"}, "spec": {"observedConfig": {"servingInfo": {
        "minTLSVersion": "VersionTLS12"}}}, "status": {"latestAvailableRevision": latest, "nodeStatuses": statuses}}


def ingresscontroller(name="default", profile=None, minimum="VersionTLS12", managers=()):
    spec = {"tlsSecurityProfile": {"type": profile, profile.lower(): {}}} if profile else {}
    return {"metadata": {"name": name, "namespace": "openshift-ingress-operator", "managedFields": managed(*managers)},
            "spec": spec, "status": {"tlsProfile": {"minTLSVersion": minimum}}}


def route(namespace, name, termination, hosts):
    """hosts: [(router, host, admitted)]"""
    return {"metadata": {"namespace": namespace, "name": name},
            "spec": {"tls": {"termination": termination}} if termination else {},
            "status": {"ingress": [{"routerName": r, "host": h, "conditions": [cond("Admitted", str(a))]}
                                   for r, h, a in hosts]}}


def pdb(namespace, name, allowed, expected):
    return {"metadata": {"namespace": namespace, "name": name},
            "status": {"disruptionsAllowed": allowed, "expectedPods": expected}}


def pod(namespace, name, waiting=None, init_waiting=None):
    """A Pending pod. waiting / init_waiting: why its container waits."""
    def statuses(reason):
        return [{"name": "c", "state": {"waiting": {"reason": reason}} if reason else {"running": {}}}]
    return {"metadata": {"namespace": namespace, "name": name},
            "status": {"phase": "Pending", "containerStatuses": statuses(waiting),
                       "initContainerStatuses": statuses(init_waiting)}}


def apiserver(profile=None, managers=()):
    spec = {"tlsSecurityProfile": {"type": profile, profile.lower(): {}}} if profile else {}
    return {"metadata": {"name": "cluster", "managedFields": managed(*managers)}, "spec": spec}


def infrastructure(platform="BareMetal", topology="HighlyAvailable", lb=None):
    status = {"type": platform}
    if lb:
        status[platform.lower()] = {"loadBalancer": {"type": lb}}
    return {"status": {"controlPlaneTopology": topology, "platformStatus": status}}


TLS_BASE = {
    "clusterversion": [BASE["clusterversion"]],
    "infrastructure": [infrastructure()],
    "nodes": BASE["nodes"],
    "managed_namespaces": [],
    "clusteroperators": [co(n) for n in ("etcd", "kube-apiserver", "ingress", "machine-config", "insights")],
    "pools": [pool("master"), pool("worker", machines=2)],
    "kubeletconfigs": [],
    "machineconfigs": {
        "00-master": mc_fact(), "01-master-kubelet": mc_fact(), "00-worker": mc_fact(), "01-worker-kubelet": mc_fact(),
        "rendered-master-0a1b2c": mc_fact(files=[]), "rendered-worker-0a1b2c": mc_fact(files=[])},
    "ingresscontrollers": [ingresscontroller()],
    "router": [{"metadata": {"name": "router-default"}, "spec": {"replicas": 2}}],
    "routes": [route("openshift-console", "console", "reencrypt", [("default", "console.apps.example.com", True)]),
               route("openshift-ingress-canary", "canary", "passthrough",
                     [("default", "canary.apps.example.com", True)])],
    "pdbs": [],
    "pods_pending": [],
    "apiserver": [apiserver()],
    "kubeapiserver": [static_operator()],
    "etcd": [static_operator()],
    "kubecontrollermanager": [static_operator()],
    "kubescheduler": [static_operator()],
    "oauth": [{"spec": {"identityProviders": [{"type": "LDAP"}]}}],
    "tools": [BASE["tools"]],
    "missing_apis": [],
}


def tls_raw(**changes):
    r = copy.deepcopy(TLS_BASE)
    r.update(changes)
    return r
