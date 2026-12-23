# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Decisions for the etcd_backup role, kept apart from Ansible so they can be
unit tested without a cluster.

plan()        which node, which image, which proxy settings, and every
              reason not to take a backup now (blockers) or to look first
              (warnings), from objects read with kubernetes.core.k8s_info.
space()       whether the node has room for the snapshot.
parse_sums()  the checksums cluster-backup.sh's output files must match.
"""
from __future__ import annotations

import fnmatch
import shlex

CONTROL_PLANE_LABELS = ("node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master")
BACKUP_SCRIPT = "/usr/local/bin/cluster-backup.sh"
# The two files cluster-backup.sh writes. A restore needs both: the static pod
# resources hold the encryption keys when etcd encryption is on.
FILE_PATTERNS = ("snapshot_*.db", "static_kuberesources_*.tar.gz")
# Free space the node must keep beyond the new files.
SPACE_MARGIN = 1 << 30  # 1 GiB


def _cond(obj, kind):
    for c in ((obj or {}).get("status") or {}).get("conditions") or []:
        if c.get("type") == kind:
            return c
    return {}


def _is(obj, kind):
    return _cond(obj, kind).get("status") == "True"


def _name(obj):
    return ((obj or {}).get("metadata") or {}).get("name")


def control_plane_nodes(nodes):
    """Control-plane nodes, sorted by name: [{name, ready, schedulable}]."""
    out = []
    for n in nodes or []:
        labels = (n.get("metadata") or {}).get("labels") or {}
        if not any(lbl in labels for lbl in CONTROL_PLANE_LABELS):
            continue
        out.append({"name": _name(n), "ready": _is(n, "Ready"),
                    "schedulable": not (n.get("spec") or {}).get("unschedulable", False)})
    return sorted(out, key=lambda x: x["name"])


def tools_image(imagestream):
    """The pull spec of openshift/tools:latest, the image `oc debug node` uses."""
    for tag in ((imagestream or {}).get("status") or {}).get("tags") or []:
        if tag.get("tag") == "latest" and tag.get("items"):
            return tag["items"][0].get("dockerImageReference")
    return None


def proxy_env(proxy):
    """Cluster-wide proxy settings cluster-backup.sh needs to pull its image."""
    status = (proxy or {}).get("status") or {}
    env = {}
    for key, var in (("httpProxy", "HTTP_PROXY"), ("httpsProxy", "HTTPS_PROXY"), ("noProxy", "NO_PROXY")):
        if status.get(key):
            env[var] = status[key]
    return env


def encryption_in_progress(operators):
    """Names of operators whose etcd encryption or decryption is still running.
    Red Hat: do not take a backup until it finishes (the keys change)."""
    busy = []
    for op in operators or []:
        reason = _cond(op, "Encrypted").get("reason") or ""
        if reason.endswith("InProgress"):
            busy.append("%s/%s (%s)" % (op.get("kind", "operator"), _name(op), reason))
    return busy


def plan(raw, node=None, allow_progressing=False):
    """Decide where and whether to back up. raw: k8s_info results by key
    (nodes, clusterversion, clusteroperators, proxy, tools, operators)."""
    blockers, warnings = [], []
    cps = control_plane_nodes(raw.get("nodes"))
    ready = [n for n in cps if n["ready"]]
    chosen = None
    if node:
        match = [n for n in cps if n["name"] == node]
        if not match:
            blockers.append("node %s is not a control-plane node in this cluster" % node)
        elif not match[0]["ready"]:
            blockers.append("node %s is not Ready" % node)
        else:
            chosen = node
    elif not ready:
        blockers.append("no control-plane node is Ready")
    else:
        # Prefer a node that is not cordoned: it is not being drained or updated.
        chosen = ([n for n in ready if n["schedulable"]] or ready)[0]["name"]
    if cps and len(ready) < len(cps):
        warnings.append("%d of %d control-plane nodes are not Ready: %s" % (
            len(cps) - len(ready), len(cps), ", ".join(n["name"] for n in cps if not n["ready"])))

    cos = {_name(c): c for c in raw.get("clusteroperators") or []}
    for name in ("etcd", "kube-apiserver"):
        co = cos.get(name)
        if co is None:
            blockers.append("ClusterOperator %s not found" % name)
            continue
        if not _is(co, "Available"):
            blockers.append("ClusterOperator %s is not Available" % name)
        if _is(co, "Degraded"):
            blockers.append("ClusterOperator %s is Degraded: %s" % (name, (_cond(co, "Degraded").get("message") or "")[:200]))
        if _is(co, "Progressing"):
            warnings.append("ClusterOperator %s is Progressing (a rollout is running)" % name)

    cv = raw.get("clusterversion") or {}
    if _is(cv, "Progressing"):
        msg = "the cluster is updating (ClusterVersion Progressing)"
        (warnings if allow_progressing else blockers).append(
            msg + ("" if allow_progressing else ". Back up before or after the update, or set etcd_backup_allow_progressing"))

    for busy in encryption_in_progress(raw.get("operators")):
        blockers.append("etcd encryption is changing: %s. Wait for EncryptionCompleted (or DecryptionCompleted)" % busy)

    image = tools_image(raw.get("tools"))
    if not image:
        blockers.append("imagestream openshift/tools has no latest image (the image oc debug node uses)")

    spec = cv.get("spec") or {}
    desired = (cv.get("status") or {}).get("desired") or {}
    return {"node": chosen, "image": image, "env": proxy_env(raw.get("proxy")),
            "cluster": {"id": spec.get("clusterID"), "version": desired.get("version")},
            "blockers": blockers, "warnings": warnings}


def space(db_bytes, avail_bytes):
    """None if the node has room for a snapshot of db_bytes, else the reason.
    The snapshot is about the database size; the static resources are small."""
    try:
        db, avail = int(db_bytes), int(avail_bytes)
    except (TypeError, ValueError):
        return "could not read the etcd database size or the free space on the node"
    need = db + SPACE_MARGIN
    if avail < need:
        return "not enough free space under /home/core: %d MiB free, %d MiB needed (etcd database %d MiB + 1 GiB)" % (
            avail >> 20, need >> 20, db >> 20)
    return None


def parse_sums(text):
    """{file name: sha256} from `sha256sum` output. Raises unless exactly one
    file matches each pattern cluster-backup.sh writes."""
    sums = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and len(parts[0]) == 64:
            sums[parts[1].lstrip("*")] = parts[0].lower()
    for pattern in FILE_PATTERNS:
        hits = [f for f in sums if fnmatch.fnmatchcase(f, pattern)]
        if len(hits) != 1:
            raise ValueError("expected one %s in the backup, found %d" % (pattern, len(hits)))
    return sums


def backup_command(directory, env):
    """The exec command (one string; kubernetes.core.k8s_exec splits it like a shell)."""
    argv = ["chroot", "/host", "env"] + ["%s=%s" % kv for kv in sorted(env.items())] + [BACKUP_SCRIPT, directory]
    return " ".join(shlex.quote(a) for a in argv)
