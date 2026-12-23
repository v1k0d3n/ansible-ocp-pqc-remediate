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
                       "status": {"desired": {"version": "4.22.22"}, "conditions": [cond("Progressing", "False")]}},
    "proxy": {"status": {}},
    "tools": {"status": {"tags": [{"tag": "latest", "items": [
        {"dockerImageReference": "quay.example.com/release@sha256:" + "0" * 64}]}]}},
    "operators": [{"kind": "KubeAPIServer", "metadata": {"name": "cluster"}, "status": {"conditions": []}}],
}


def raw(**changes):
    r = copy.deepcopy(BASE)
    r.update(changes)
    return r
