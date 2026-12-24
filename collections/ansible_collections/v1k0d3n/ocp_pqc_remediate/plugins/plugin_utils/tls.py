# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Decisions for the tls role, kept apart from Ansible so they can be unit
tested without a cluster. Ported from ocp-pqc-upgrades (scripts/lib.sh and
scripts/preflight.sh).

Rule: a read that a safety decision depends on never looks like "nothing
found". A missing object, an empty list where one cannot be empty, or a value
of the wrong shape is a FAIL, and a FAIL blocks every step.

preflight()           status of each step (READY, DONE, SKIP, RISK, BLOCK),
                      every reason, and what a server-side dry run must try.
preflight_requests()  the node check and dry runs preflight() needs answered.
"""
from __future__ import annotations

import base64
import datetime
import gzip
import json
import re
from urllib.parse import unquote_to_bytes

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.module_utils.tls_state import (  # noqa: F401
    PROTECTED_OPERATORS, STATIC_POD_OPERATORS, ReadError, _get, _is, _name, is_num, kubeletconfig_failure,
    pool_machines, pool_rendered, pool_sources, pool_state, static_pods_settled, unstable_operators)
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup

FIELD_MANAGER = "tls13-prep"
MODERN = {"type": "Modern", "modern": {}}
STEPS = ("1", "2", "3", "4")
# The name of each step in the just commands: just tls-<name>-<action>.
STEP_NAMES = {"1": "ingress", "2": "kubelet-worker", "3": "kubelet-master", "4": "api"}
# How you reach a control-plane node when the API does not answer: ssh is
# checked from here, console is your statement and is not checked.
BREAK_GLASS_ACCESS = ("ssh", "console")
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
# An image reference that is safe to pass to a shell on the node.
IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,499}$")
# Why a container is waiting when its image cannot be pulled.
PULL_FAILURES = ("ImagePullBackOff", "ErrImagePull")
POOL_LABEL = "pools.operator.machineconfiguration.openshift.io/%s"
INGRESS_NAMESPACE = "openshift-ingress-operator"
ROUTER_NAMESPACE = "openshift-ingress"
RECOVERY_KUBECONFIG = ("/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/"
                       "node-kubeconfigs/localhost-recovery.kubeconfig")
GITOPS_RE = re.compile(r"argocd|gitops|flux|kustomize-controller|helm-controller|config-policy|governance", re.I)
# A TLS minimum below 1.3 in a node file, as a flag, YAML or JSON.
BELOW_TLS13_RE = re.compile(
    r"(?:tls-min-version[= ]\"?|tlsMinVersion\"?\s*[:=]\s*\"?|minTLSVersion\"?\s*[:=]\s*\"?)VersionTLS1([0-2])")
# Reads that exist only where the cluster runs its own control plane.
SELF_MANAGED_READS = ("pools", "kubeletconfigs", "machineconfigs", "kubeapiserver", "etcd",
                      "kubecontrollermanager", "kubescheduler")
DAY = 86400


# ------------------------------------------------------------------ helpers
def profile_of(obj):
    """spec.tlsSecurityProfile, or None when unset."""
    return _get(obj, "spec", "tlsSecurityProfile") or None


def profile_type_of(obj):
    return _get(obj, "spec", "tlsSecurityProfile", "type") or ""


def validate_params(params):
    """Reasons the pool and IngressController names cannot be used."""
    problems = []
    for key in ("ingress_controller", "worker_pool", "control_plane_pool"):
        value = params.get(key)
        if not isinstance(value, str) or not NAME_RE.match(value):
            problems.append("tls_%s: '%s' is not a valid Kubernetes name" % (key, value))
    if not problems and params["worker_pool"] == params["control_plane_pool"]:
        problems.append("tls_worker_pool and tls_control_plane_pool must differ")
    if params.get("break_glass_access", "ssh") not in BREAK_GLASS_ACCESS:
        problems.append("tls_break_glass_access must be ssh or console (got '%s')" % params.get("break_glass_access"))
    return problems


def step_pool(step, params):
    return {"2": params["worker_pool"], "3": params["control_plane_pool"]}.get(str(step))


def kubeletconfig_name(pool):
    return "%s-%s" % (FIELD_MANAGER, pool)


def step_definition(step, params):
    """The partial object a step applies server-side: only the TLS profile
    (and, for a new KubeletConfig, the pool it selects)."""
    step = str(step)
    if step == "1":
        return {"apiVersion": "operator.openshift.io/v1", "kind": "IngressController",
                "metadata": {"name": params["ingress_controller"], "namespace": INGRESS_NAMESPACE},
                "spec": {"tlsSecurityProfile": dict(MODERN)}}
    if step in ("2", "3"):
        pool = step_pool(step, params)
        return {"apiVersion": "machineconfiguration.openshift.io/v1", "kind": "KubeletConfig",
                "metadata": {"name": kubeletconfig_name(pool)},
                "spec": {"machineConfigPoolSelector": {"matchExpressions": [
                    {"key": POOL_LABEL % pool, "operator": "Exists"}]},
                    "tlsSecurityProfile": dict(MODERN)}}
    if step == "4":
        return {"apiVersion": "config.openshift.io/v1", "kind": "APIServer", "metadata": {"name": "cluster"},
                "spec": {"tlsSecurityProfile": dict(MODERN)}}
    raise ValueError("step must be 1, 2, 3 or 4 (got %s)" % step)


def profile_patch(profile):
    """JSON patch that sets the profile, or removes the field when profile is None."""
    if profile:
        return [{"op": "add", "path": "/spec/tlsSecurityProfile", "value": profile}]
    return [{"op": "remove", "path": "/spec/tlsSecurityProfile"}]


# ------------------------------------------------------------------ operators
# ------------------------------------------------------------------ pools
def pool_has_selector_label(pool):
    """The KubeletConfig of a step selects its pool by this label. The MCO
    sets it on the built-in master and worker pools only."""
    return (POOL_LABEL % _name(pool)) in (_get(pool, "metadata", "labels") or {})


def affected_pools(pools, target):
    """Pools that receive MachineConfigs generated for `target`: the pool
    itself plus custom pools that inherit it (they include 00-<target>)."""
    out = [target]
    for pool in pools:
        if _name(pool) != target and ("00-%s" % target) in pool_sources(pool):
            out.append(_name(pool))
    return out


def machineconfig_names(pools):
    """Every MachineConfig the preflight must read: each pool's sources and
    its rendered config."""
    names = set()
    for pool in pools or []:
        names.update(pool_sources(pool))
        if pool_rendered(pool):
            names.add(pool_rendered(pool))
    return sorted(names)


def files_below_tls13(machineconfig):
    """[(path, "TLS1x")] for files of a rendered MachineConfig that carry a
    TLS minimum below 1.3. The MCO renders some node files from the APIServer
    profile (on 4.22 the CRI-O metrics proxy static pod, and kubelet.conf
    unless a KubeletConfig pins it). When Step 4 changes that profile these
    files change, and the node is drained and rebooted."""
    files = _get(machineconfig, "spec", "config", "storage", "files")
    if not files:
        raise ReadError("MachineConfig %s lists no files" % _name(machineconfig))
    found = []
    for f in files:
        source = _get(f, "contents", "source") or ""
        if not source.startswith("data:"):
            continue
        header, sep, data = source[5:].partition(",")
        if not sep:
            raise ReadError("%s: malformed data URL" % f.get("path"))
        try:
            body = base64.b64decode(data, validate=True) if header.endswith(";base64") else unquote_to_bytes(data)
            if _get(f, "contents", "compression") == "gzip":
                body = gzip.decompress(body)
        except Exception as exc:
            raise ReadError("%s: cannot decode (%s)" % (f.get("path"), exc))
        match = BELOW_TLS13_RE.search(body.decode("utf-8", "replace"))
        if match:
            found.append((f.get("path"), "TLS1%s" % match.group(1)))
    return found


def machineconfig_facts(machineconfigs):
    """What the preflight needs from each MachineConfig, small enough to keep
    as a fact: {name: {"owner": KubeletConfig name or None, "files": [[path,
    version]] for rendered configs, "error": text or None}}."""
    facts = {}
    for mc in machineconfigs or []:
        name = _name(mc)
        owner = None
        for ref in _get(mc, "metadata", "ownerReferences") or []:
            if ref.get("kind") == "KubeletConfig":
                owner = ref.get("name")
        entry = {"owner": owner, "files": None, "error": None}
        if name and name.startswith("rendered-"):
            try:
                entry["files"] = [list(f) for f in files_below_tls13(mc)]
            except ReadError as exc:
                entry["error"] = str(exc)
        facts[name] = entry
    return facts


def kubeletconfigs_in_pools(pools_by_name, names, mcs):
    """Every KubeletConfig whose generated MachineConfig is in any of the
    named pools, read from live MachineConfig owner references."""
    owners = set()
    for name in names:
        for source in pool_sources(pools_by_name[name]):
            if (mcs.get(source) or {}).get("owner"):
                owners.add(mcs[source]["owner"])
    return sorted(owners)


def pools_of_kubeletconfig(pools, kubeletconfig, mcs):
    """Pools whose rendered config contains a MachineConfig of this KubeletConfig."""
    return [_name(p) for p in pools
            if any((mcs.get(s) or {}).get("owner") == kubeletconfig for s in pool_sources(p))]


# ------------------------------------------------------------------ objects
def gitops_managers(obj, field_manager=FIELD_MANAGER):
    """Field managers that indicate the object is reconciled from elsewhere."""
    managers = {m.get("manager") for m in _get(obj, "metadata", "managedFields") or []}
    return sorted(m for m in managers if m and m != field_manager and GITOPS_RE.search(m))


def ingress_probe_host(routes, ingress_controller):
    """A host whose TLS this IngressController terminates: an admitted edge
    or re-encrypt route (the console route first). Passthrough routes are
    skipped: their TLS belongs to the workload. None if there is none."""
    first = None
    for route in routes or []:
        if _get(route, "spec", "tls", "termination") not in ("edge", "reencrypt"):
            continue
        for ing in _get(route, "status", "ingress") or []:
            admitted = any(c.get("type") == "Admitted" and c.get("status") == "True"
                           for c in ing.get("conditions") or [])
            if ing.get("routerName") != ingress_controller or not ing.get("host") or not admitted:
                continue
            if (_get(route, "metadata", "namespace"), _name(route)) == ("openshift-console", "console"):
                return ing["host"]
            first = first or ing["host"]
    return first


def pdbs_blocking_drain(pdbs):
    """PodDisruptionBudgets that allow no disruption now. A drain waits for
    each pod they cover. KubeVirt's own per-VM budgets are excluded: it
    migrates those VMs instead."""
    out = []
    for pdb in pdbs or []:
        status = pdb.get("status") or {}
        if status.get("disruptionsAllowed") == 0 and (status.get("expectedPods") or 0) > 0 \
                and not (_name(pdb) or "").startswith("kubevirt-disruption-budget-"):
            out.append("%s/%s" % (_get(pdb, "metadata", "namespace"), _name(pdb)))
    return sorted(out)


def pods_failing_pulls(pods):
    """Pods with a container that cannot pull its image now, as
    namespace/name."""
    out = []
    for pod in pods or []:
        status = pod.get("status") or {}
        waiting = [_get(c, "state", "waiting", "reason")
                   for c in (status.get("initContainerStatuses") or []) + (status.get("containerStatuses") or [])]
        if any(w in PULL_FAILURES for w in waiting):
            out.append("%s/%s" % (_get(pod, "metadata", "namespace"), _name(pod)))
    return sorted(out)


def release_image(clusterversion):
    """The release image of the running version, or "" when it is missing
    or not safe to hand to a shell."""
    image = _get(clusterversion, "status", "desired", "image")
    return image if isinstance(image, str) and IMAGE_RE.match(image) else ""


def pull_error(text):
    """The reason in a skopeo error line, without its log prefix."""
    text = " ".join(str(text or "").replace('\\"', '"').split())
    found = re.search(r'msg="(.*)', text)
    if found:
        text = found.group(1).rstrip('"')
    text = re.sub(r'^Error parsing image name "[^"]*": ', "", text)
    return text[:300] or "no error text"


def parse_node_facts(stdout):
    """{recovery, backup, openssl, pull, pull_error} from the node check's
    KEY=value lines. pull: True (the node reached the registry of the
    release image), False, or None (not tested). Raises ReadError unless
    both yes/no answers are present."""
    values = dict(line.split("=", 1) for line in (stdout or "").splitlines() if "=" in line)
    if values.get("RECOVERY") not in ("yes", "no") or values.get("BACKUP") not in ("yes", "no"):
        raise ReadError("the node check returned no answer")
    return {"recovery": values["RECOVERY"] == "yes", "backup": values["BACKUP"] == "yes",
            "openssl": values.get("OPENSSL", "").strip(),
            "pull": {"yes": True, "no": False}.get(values.get("PULL", "").strip()),
            "pull_error": pull_error(values.get("PULLERR")) if values.get("PULL", "").strip() == "no" else ""}


def recent_local_backup(backups, cluster_id, now, max_age=DAY):
    """Folder of the newest verified local etcd backup (etcd_backup role) of
    this cluster taken within max_age seconds, else None.
    backups: [{"path": folder, "meta": backup.json content, "files": [names in the folder]}]
    now: seconds since the epoch (UTC)."""
    best = None
    for b in backups or []:
        meta = b.get("meta") or {}
        sums = meta.get("sha256") or {}
        if not cluster_id or _get(meta, "cluster", "id") != cluster_id or not sums:
            continue
        if any(f not in (b.get("files") or []) for f in sums):
            continue
        try:
            taken = datetime.datetime.strptime(str(meta.get("run")), "%Y%m%dT%H%M%SZ").replace(
                tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
        # A clock five minutes ahead is tolerated; a future date is not.
        if -300 <= now - taken < max_age and (best is None or taken > best[0]):
            best = (taken, b.get("path"))
    return best[1] if best else None


# ------------------------------------------------------------------ report
class _Report(object):
    def __init__(self):
        self.sections = []
        self.failed = False
        self.block = dict.fromkeys(STEPS, False)
        self.risk = dict.fromkeys(STEPS, False)
        self.done = dict.fromkeys(STEPS, None)
        self.reasons = {s: [] for s in STEPS}

    def section(self, title):
        self.sections.append({"title": title, "lines": []})

    def line(self, level, text):
        self.sections[-1]["lines"].append({"level": level, "text": text})

    def passed(self, text):
        self.line("PASS", text)

    def info(self, text):
        self.line("----", text)

    def warn(self, text):
        self.line("WARN", text)

    def fail(self, text):
        self.failed = True
        self.line("FAIL", text)

    def rerr(self, what):
        self.fail("could not read %s: no step may run on incomplete information" % what)

    def set_status(self, step, level, reason, code=None, show=True):
        step = str(step)
        if level == "BLOCK":
            self.block[step] = True
        elif level == "RISK":
            self.risk[step] = True
        else:
            self.done[step] = level
        self.reasons[step].append({"level": level, "text": reason, "code": code})
        if show:
            self.line(level, "Step %s: %s" % (step, reason))

    def status(self, step):
        step = str(step)
        if self.block[step]:
            return "BLOCK"
        if self.done[step]:
            return self.done[step]
        return "RISK" if self.risk[step] else "READY"


def _one(raw, key):
    items = raw.get(key) or []
    return items[0] if items else None


# ------------------------------------------------------------------ preflight
def preflight(raw, params, node_facts=None, dry_runs=None, local_backup=None, node_checks=True, ssh=None):
    """Read-only checks before any change.

    raw          {key: [objects read with k8s_info]}, plus "machineconfigs"
                 from machineconfig_facts() and "missing_apis": [keys].
    params       ingress_controller, worker_pool, control_plane_pool,
                 ignore_operators (optional).
    node_facts   parse_node_facts() result, {"error": text}, or None (not checked).
    dry_runs     [{"step", "ok", "msg"}] answers to the returned dry_runs
                 requests, or None on the first pass.
    local_backup recent_local_backup() result.
    ssh          ssh_check.report() result: SSH from here to every
                 control-plane node. None: not checked in this run.

    Status of each step:
      READY  safe to apply
      DONE   already applied
      SKIP   nothing to do (for example, a pool with no machines)
      RISK   applies only after every RISK line was checked and accepted
      BLOCK  will not apply; the reason says what to do
    Any FAIL blocks every step.
    """
    rep = _Report()
    patch_kc = {"2": "", "3": ""}
    step_pools = {"2": [], "3": []}
    missing = set(raw.get("missing_apis") or [])
    ignore = list(params.get("ignore_operators") or [])

    problems = validate_params(params)
    if problems:
        rep.section("Settings")
        for p in problems:
            rep.fail(p)
        return _result(rep, params, patch_kc, step_pools, {}, None, [], [], dry_runs)

    ic_name = params["ingress_controller"]
    break_glass = "unchecked"

    # ---------------------------------------------------------------- cluster
    rep.section("Cluster")
    cv = _one(raw, "clusterversion")
    infra = _one(raw, "infrastructure")
    version = _get(cv, "status", "desired", "version")
    cluster_id = _get(cv, "spec", "clusterID")
    platform = _get(infra, "status", "platformStatus", "type")
    topo = _get(infra, "status", "controlPlaneTopology")
    if not version or not cluster_id:
        rep.rerr("cluster version")
    if not platform or not topo:
        rep.rerr("infrastructure")
    hosted = topo == "External"
    for key in sorted(missing):
        if not (hosted and key in SELF_MANAGED_READS):
            rep.rerr("%s (the API does not serve this kind)" % key)
    nodes = raw.get("nodes") or []
    cps = etcd_backup.control_plane_nodes(nodes)
    rep.info("version %s, platform %s, control plane %s (%d control-plane nodes)" % (
        version or "unknown", platform or "unknown", topo or "unknown", len(cps)))
    cluster = {"id": cluster_id, "version": version, "platform": platform, "topology": topo,
               "control_plane_nodes": len(cps)}
    if raw.get("managed_namespaces"):
        rep.warn("managed OpenShift detected (OSD/ROSA/ARO): the provider controls these settings")
        for s in ("2", "3", "4"):
            rep.set_status(s, "RISK", "managed OpenShift: confirm with the provider first")
    if hosted:
        for s in STEPS:
            rep.set_status(s, "BLOCK", "hosted control plane: not supported. Kubelet and control-plane TLS are set "
                           "on the HostedCluster and NodePool, on the management cluster")

    # ---------------------------------------------------------------- health
    rep.section("Cluster health (every check must pass)")
    for name in ignore:
        if name in PROTECTED_OPERATORS:
            rep.fail("tls_ignore_operators: %s cannot be ignored (these steps depend on it)" % name)
    try:
        bad, ignored = unstable_operators(raw.get("clusteroperators"), ignore)
        if ignored:
            rep.warn("ignored by tls_ignore_operators: %s" % ", ".join(ignored))
        if bad:
            rep.fail("ClusterOperators not stable: %s" % ", ".join(bad))
        else:
            rep.passed("all%s ClusterOperators Available, not Degraded, not Progressing" % (" other" if ignored else ""))
    except ReadError:
        rep.rerr("ClusterOperators")
    if nodes:
        not_ready = sorted(_name(n) for n in nodes if not _is(n, "Ready"))
        if not_ready:
            rep.fail("nodes not Ready: %s" % ", ".join(not_ready))
        else:
            rep.passed("all %d nodes Ready" % len(nodes))
    else:
        rep.rerr("nodes")
    pools = sorted(raw.get("pools") or [], key=lambda p: _name(p) or "")
    pools_by_name = {_name(p): p for p in pools}
    mcs = raw.get("machineconfigs") or {}
    operators = {key: _one(raw, key) for key, _kind in STATIC_POD_OPERATORS}
    if not hosted:
        if not pools:
            rep.rerr("MachineConfigPools")
        for pool in pools:
            try:
                count = pool_machines(pool)
            except ReadError:
                rep.rerr("MachineConfigPool %s" % _name(pool))
                continue
            if pool_state(pool) == "settled":
                rep.passed("MachineConfigPool %s updated (%d machines)" % (_name(pool), count))
            else:
                rep.fail("MachineConfigPool %s is updating or degraded" % _name(pool))
        unread = [n for n in machineconfig_names(pools) if n not in mcs]
        if unread:
            rep.rerr("MachineConfigs %s" % ", ".join(unread))
        if static_pods_settled(operators):
            rep.passed("control-plane static pods at their latest revision")
        else:
            rep.fail("a control-plane rollout is in progress (or the state is unreadable)")

    # ---------------------------------------------------------------- settings
    rep.section("Settings")
    ics = {_name(i): i for i in raw.get("ingresscontrollers") or []}
    ic = ics.get(ic_name)
    if ic:
        rep.passed("IngressController %s exists" % ic_name)
    else:
        rep.fail("IngressController %s not found (tls_ingress_controller)" % ic_name)
        rep.set_status("1", "BLOCK", "IngressController not found")

    # ---------------------------------------------------------------- step 1
    rep.section("Step 1: IngressController %s" % ic_name)
    routes = raw.get("routes") or []
    probe_host = None
    if rep.status("1") != "BLOCK":
        ic_type = profile_type_of(ic)
        ic_min = _get(ic, "status", "tlsProfile", "minTLSVersion")
        if not ic_min:
            rep.rerr("IngressController status")
        rep.info("current profile: %s; effective minimum: %s" % (ic_type or "unset (follows APIServer)", ic_min))
        if ic_type == "Modern":
            rep.set_status("1", "DONE", "already Modern")
        router = _one(raw, "router")
        replicas = _get(router, "spec", "replicas")
        if router is None or not is_num(replicas):
            rep.rerr("router deployment")
        elif int(replicas) <= 1:
            rep.info("router has %s replica(s): expect a short ingress interruption during the rollout" % replicas)
        passthrough = sum(1 for r in routes if _get(r, "spec", "tls", "termination") == "passthrough")
        rep.info("%d passthrough routes: not changed (the workload terminates TLS)" % passthrough)
        rep.info("re-encrypt backends: not changed (the router minimum applies to client-facing TLS only)")
        probe_host = ingress_probe_host(routes, ic_name)
        if probe_host:
            rep.info("TLS check after the change uses route host %s (edge/re-encrypt)" % probe_host)
        else:
            rep.info("no admitted edge or re-encrypt route on %s: no route to check after the change" % ic_name)
        if len(ics) > 1:
            rep.info("%d IngressControllers exist; this step changes only %s" % (len(ics), ic_name))

    # ------------------------------------------------------------ steps 2 + 3
    kcs = {_name(k): k for k in raw.get("kubeletconfigs") or []}
    pdb_zero = []
    if not hosted:
        for name in sorted(kcs):
            failure = kubeletconfig_failure(kcs[name])
            if failure:
                for s in ("2", "3"):
                    rep.set_status(s, "BLOCK", "KubeletConfig %s is failing: %s" % (name, failure), show=False)
        # Drains: the MCO skips them on single-node clusters. Elsewhere a PDB
        # that allows no disruption stalls the drain (the MCO retries without
        # end and alerts after 1h).
        if topo != "SingleReplica":
            pdb_zero = pdbs_blocking_drain(raw.get("pdbs"))
    for s in ("2", "3"):
        if hosted:
            break
        pool_name = step_pool(s, params)
        ours = kubeletconfig_name(pool_name)
        rep.section("Step %s: kubelet, pool %s" % (s, pool_name))
        for r in rep.reasons[s]:
            if r["level"] == "BLOCK" and "is failing" in r["text"]:
                rep.line("BLOCK", "Step %s: %s" % (s, r["text"]))
        pool = pools_by_name.get(pool_name)
        if pool is None:
            rep.set_status(s, "BLOCK", "MachineConfigPool %s not found (check tls_worker_pool and "
                           "tls_control_plane_pool)" % pool_name)
            continue
        affected = affected_pools(pools, pool_name)
        try:
            machines = sum(pool_machines(pools_by_name[p]) for p in affected)
        except ReadError:
            rep.rerr("machine counts")
            continue
        rep.info("pools that receive this change: %s (%d machines)" % (", ".join(affected), machines))
        if affected != [pool_name]:
            rep.info("custom pools inherit %s configuration: they roll out too" % pool_name)
        if machines > 0:
            if topo == "SingleReplica":
                rep.info("single-node: the MCO does not drain; the node reboots and every workload on it stops "
                         "and restarts, the API and console included")
            elif pdb_zero:
                rep.set_status(s, "RISK", "PodDisruptionBudgets allow 0 disruptions now: %s. A drain waits for each "
                               "pod they cover (the MCO retries without end, alert after 1h). Scale them up or "
                               "schedule a window." % ", ".join(pdb_zero))
        if _get(pool, "spec", "paused") is True:
            rep.set_status(s, "BLOCK", "pool %s is paused: the change would not roll out" % pool_name)
        nolabel = ""
        if not pool_has_selector_label(pool):
            label = POOL_LABEL % pool_name
            nolabel = ("MachineConfigPool %s lacks the label %s, so a KubeletConfig from this project would select "
                       "no pool. Add it (no rollout), then run the preflight again: oc label mcp %s %s=" % (
                           pool_name, label, pool_name, label))

        owners = kubeletconfigs_in_pools(pools_by_name, affected, mcs)
        others = [k for k in owners if k != ours]
        affected_text = ", ".join(affected)
        if ours in kcs:
            ours_type = profile_type_of(kcs[ours])
            if others:
                rep.set_status(s, "BLOCK", "KubeletConfig %s and also %s affect %s: which one wins is unclear. "
                               "Resolve manually (docs/TLS.md: Existing KubeletConfig)." % (
                                   ours, ", ".join(others), affected_text))
            elif ours_type == "Modern" and ours in owners:
                rep.set_status(s, "DONE", "KubeletConfig %s is Modern and rendered into %s" % (ours, affected_text))
            elif nolabel:
                rep.set_status(s, "BLOCK", nolabel)
            elif ours_type == "Modern":
                rep.set_status(s, "BLOCK", "KubeletConfig %s exists but is not rendered into pool %s: check oc get "
                               "kubeletconfig %s -o yaml" % (ours, pool_name, ours))
            else:
                step_pools[s] = affected
                rep.info("KubeletConfig %s exists with profile '%s': will set Modern" % (ours, ours_type or "unset"))
        elif machines == 0:
            rep.set_status(s, "SKIP", "no machines in: %s" % affected_text)
        elif not others:
            if len(kcs) >= 10:
                rep.set_status(s, "BLOCK", "10 KubeletConfigs exist: the MCO creates no machine config for an 11th")
            if nolabel:
                rep.set_status(s, "BLOCK", nolabel)
            step_pools[s] = affected
            rep.info("will create KubeletConfig %s" % ours)
        elif len(others) == 1:
            k = others[0]
            if k not in kcs:
                rep.rerr("KubeletConfig %s" % k)
                continue
            kpools = pools_of_kubeletconfig(pools, k, mcs)
            if pool_name not in kpools:
                rep.set_status(s, "BLOCK", "pool(s) %s have their own KubeletConfig %s and also inherit pool %s. A "
                               "pool applies only one kubelet machine config (the last by name), so a KubeletConfig "
                               "for %s could replace the settings of %s there. Resolve manually (docs/TLS.md: "
                               "Existing KubeletConfig)." % (", ".join(kpools), k, pool_name, pool_name, k))
            elif profile_type_of(kcs[k]) == "Modern":
                rep.set_status(s, "DONE", "existing KubeletConfig %s is Modern and is the only one on %s" % (
                    k, affected_text))
            else:
                patch_kc[s] = k
                step_pools[s] = kpools
                rep.set_status(s, "BLOCK", "KubeletConfig %s already targets pool %s (pools: %s). The MCO does not "
                               "merge KubeletConfigs: a new one would override %s. Apply this step with "
                               "tls_patch_existing=%s" % (k, pool_name, ", ".join(kpools), k, k),
                               code="patch_existing")
                managers = gitops_managers(kcs[k])
                if managers:
                    rep.set_status(s, "RISK", "KubeletConfig %s is managed by: %s. It may revert the change: make "
                                   "it at its source." % (k, ", ".join(managers)))
        else:
            rep.set_status(s, "BLOCK", "several KubeletConfigs affect %s: %s. Resolve manually (docs/TLS.md: "
                           "Existing KubeletConfig)." % (affected_text, ", ".join(others)))

    # ---------------------------------------------------------------- step 4
    rep.section("Step 4: control plane (APIServer)")
    apiserver = _one(raw, "apiserver")
    reboot_pools = []
    node = None
    if apiserver is None:
        rep.rerr("APIServer")
    api_type = profile_type_of(apiserver)
    if not hosted:
        kas_min = _get(operators["kubeapiserver"], "spec", "observedConfig", "servingInfo", "minTLSVersion")
        if not kas_min:
            rep.rerr("kube-apiserver config")
        rep.info("current profile: %s; kube-apiserver minimum: %s" % (api_type or "unset (Intermediate)", kas_min))
    if api_type == "Modern":
        rep.set_status("4", "DONE", "already Modern")
    if not hosted:
        if platform == "AWS":
            rep.info("AWS: API load balancer is an NLB; AWS documents that NLB HTTPS health checks pass TLS "
                     "1.3-only targets")
        elif platform in ("Azure", "GCP", "IBMCloud", "PowerVS", "AlibabaCloud"):
            rep.set_status("4", "RISK", "%s API load balancer uses HTTPS health checks; the provider does not "
                           "document TLS 1.3 support for them. If they fail, the API is unreachable through the "
                           "load balancer. Test on a non-production %s cluster first." % (platform, platform))
        elif platform in ("BareMetal", "VSphere", "OpenStack", "Nutanix", "Ovirt"):
            lb_type = _get(infra, "status", "platformStatus", platform.lower(), "loadBalancer", "type")
            if lb_type == "UserManaged":
                rep.set_status("4", "RISK", "user-managed API load balancer: if it health-checks 6443 or 22623 over "
                               "HTTPS, confirm it supports TLS 1.3")
            else:
                rep.info("%s: built-in API load balancer" % platform)
        elif len(cps) > 1:
            rep.set_status("4", "RISK", "external API load balancer: if it health-checks 6443 or 22623 over HTTPS, "
                           "confirm it supports TLS 1.3")
        else:
            rep.info("single control-plane node: no API load balancer")
        for s in ("2", "3"):
            if rep.status(s) not in ("DONE", "SKIP"):
                rep.set_status("4", "RISK", "Step %s is not done: kubelets on pool %s follow the APIServer profile "
                               "when theirs is unset, so Step 4 also changes their TLS. Do Step %s first to keep "
                               "the changes separate, or accept." % (s, step_pool(s, params), s))
        # Each pool listed here is drained and rebooted by Step 4, one node
        # at a time. Detected from the rendered configs.
        for pool in pools:
            try:
                count = pool_machines(pool)
            except ReadError:
                rep.rerr("pool %s" % _name(pool))
                continue
            if count == 0:
                continue
            rendered = mcs.get(pool_rendered(pool)) or {}
            if rendered.get("files") is None:
                rep.rerr("rendered config of pool %s%s" % (_name(pool), (" (%s)" % rendered["error"])
                                                           if rendered.get("error") else ""))
                continue
            if not rendered["files"]:
                rep.passed("pool %s: no node file carries a TLS minimum below 1.3, no reboot expected" % _name(pool))
                continue
            reboot_pools.append(_name(pool))
            paths = ", ".join(f[0] for f in rendered["files"])
            if topo == "SingleReplica":
                rep.set_status("4", "RISK", "Step 4 reboots the node (pool %s): these node files follow the "
                               "APIServer TLS profile and change: %s. The whole cluster is down while it reboots."
                               % (_name(pool), paths))
            else:
                rep.set_status("4", "RISK", "Step 4 drains and reboots the %d machines of pool %s, one at a time: "
                               "these node files follow the APIServer TLS profile and change: %s.%s" % (
                                   count, _name(pool), paths,
                                   (" PodDisruptionBudgets that allow 0 disruptions now will stall the drain: %s"
                                    % ", ".join(pdb_zero)) if pdb_zero else ""))
        oauth = _one(raw, "oauth")
        if oauth is None:
            rep.rerr("OAuth")
        idps = [i.get("type") for i in _get(oauth, "spec", "identityProviders") or [] if i.get("type")]
        rep.info("identity providers (%s): not affected; the OAuth server's connections to them do not use the "
                 "cluster TLS profile" % (", ".join(idps) or "none"))

        ready = [n for n in cps if n["ready"]]
        if ready:
            node = ([n for n in ready if n["schedulable"]] or ready)[0]["name"]
        if node is None:
            rep.set_status("4", "RISK", "no Ready control-plane node found to check break-glass access")
        elif not node_checks:
            rep.set_status("4", "RISK", "break-glass kubeconfig not checked (tls_node_checks=false)")
        elif node_facts is None:
            rep.set_status("4", "RISK", "break-glass kubeconfig not checked (the node check did not run)")
        elif node_facts.get("error"):
            rep.set_status("4", "RISK", "break-glass kubeconfig could not be checked on %s: %s" % (
                node, str(node_facts["error"])[:300]))
        elif node_facts.get("recovery"):
            rep.passed("break-glass kubeconfig present on %s (docs/BREAK-GLASS.md)" % node)
        else:
            rep.set_status("4", "RISK", "break-glass kubeconfig not found on %s" % node)
        # The way back when the API stops answering: a shell on a
        # control-plane node. Without it Step 4 cannot be undone.
        if api_type == "Modern":
            break_glass = "not needed"
        elif params.get("break_glass_access", "ssh") == "console":
            break_glass = "console"
            rep.set_status("4", "RISK", "break-glass access not checked: you stated console access to every "
                           "control-plane node (tls_break_glass_access=console). Confirm you can log in there and "
                           "become root (docs/BREAK-GLASS.md).")
        elif ssh is None:
            rep.info("break-glass access (SSH from here to every control-plane node): not checked in this run. "
                     "just tls-preflight and Step 4 check it.")
        elif ssh.get("ok"):
            break_glass = "ssh"
            rep.passed("break-glass access: SSH from here works on all %s control-plane nodes, recovery kubeconfig "
                       "present on each" % ssh.get("total"))
        else:
            break_glass = "failed"
            first = (ssh.get("failed") or [{}])[0]
            no_key = ("The control-plane nodes accept no SSH key at all (rendered MachineConfig): add one first. "
                      if ssh.get("accepted_keys") == 0 else "")
            rep.set_status("4", "BLOCK", "no break-glass access: SSH from here passed on %s of %s control-plane "
                           "nodes (%s: %s). %sIf the API stops answering, Step 4 can only be undone on a node. Fix "
                           "it and check with just ssh-verify (it shows the keys the nodes accept and which of "
                           "yours match), or with console access to every control-plane node set "
                           "tls_break_glass_access=console." % (
                               ssh.get("passed", 0), ssh.get("total", len(cps)), first.get("name") or "no node",
                               str(first.get("text") or "no answer")[:300], no_key), code="break_glass")
        if local_backup:
            rep.passed("verified etcd backup from the last 24h: %s" % local_backup)
        elif node_facts and node_facts.get("backup"):
            rep.passed("etcd backup from the last 24h on %s" % node)
        else:
            rep.set_status("4", "RISK", "no etcd backup from the last 24h found locally%s. Take one: just "
                           "etcd-backup (or accept if you back up elsewhere)." % (
                               " or on %s" % node if node_facts and "backup" in node_facts else ""))
        if node_facts and not node_facts.get("error"):
            rep.info("node OpenSSL %s (3.5+ can test ML-KEM)" % (node_facts.get("openssl") or "unknown"))

    # ------------------------------------------------------------ image pulls
    # A drain moves pods to other nodes. A pod whose image is not on its new
    # node must pull it. When it cannot, it never starts, and its
    # PodDisruptionBudget then stalls the drain of the next node.
    if not hosted and topo != "SingleReplica":
        draining = [s for s in ("2", "3", "4") if rep.status(s) not in ("DONE", "SKIP") and (s != "4" or reboot_pools)]
        rep.section("Image pulls (steps that drain nodes)")
        steps_text = "Step%s %s" % ("s" if len(draining) > 1 else "", ", ".join(draining))
        if not draining:
            rep.info("no open step drains a node")
        else:
            stuck = pods_failing_pulls(raw.get("pods_pending"))
            if stuck:
                reason = ("%d pod%s cannot pull an image now: %s%s. A drain moves pods to other nodes, where they "
                          "may have to pull their image. A pod that cannot start can stall the drain. Fix the "
                          "pulls first, or accept." % (
                              len(stuck), "" if len(stuck) == 1 else "s", ", ".join(stuck[:5]),
                              " (and %d more)" % (len(stuck) - 5) if len(stuck) > 5 else ""))
                for s in draining:
                    rep.set_status(s, "RISK", reason, show=False)
                rep.line("RISK", "%s: %s" % (steps_text, reason))
            else:
                rep.passed("no pending pod is failing to pull its image")
            if not params.get("image_pull_check", True):
                rep.warn("pull test from a node: skipped (tls_image_pull_check=false)")
            elif not node_checks or node is None or not node_facts or node_facts.get("error") \
                    or node_facts.get("pull") is None:
                rep.warn("pull test from a node: did not run. Whether a node can reach the image registry is not "
                         "known.")
            elif node_facts["pull"]:
                rep.passed("%s reached the registry of the release image" % node)
            else:
                reason = ("%s could not reach the registry of the release image (%s). A drain moves pods to other "
                          "nodes; a pod that cannot pull its image there does not start, and can stall the drain. "
                          "Fix image pulls on the nodes first. If the nodes are not meant to reach that registry, "
                          "set tls_image_pull_check=false." % (node, node_facts.get("pull_error") or "no error text"))
                for s in draining:
                    rep.set_status(s, "BLOCK", reason, code="image_pull", show=False)
                rep.line("BLOCK", "%s: %s" % (steps_text, reason))

    # ------------------------------------------------- ownership and dry run
    rep.section("Field ownership and server-side dry run")
    for s, obj, label in (("1", ic, "IngressController %s" % ic_name), ("4", apiserver, "APIServer cluster")):
        if rep.status(s) in ("DONE", "SKIP", "BLOCK") or obj is None:
            continue
        managers = gitops_managers(obj)
        if managers:
            rep.set_status(s, "RISK", "%s is managed by: %s. It may revert the change: make it at the source." % (
                label, ", ".join(managers)))
    requests = []
    for s in STEPS:
        if hosted or rep.status(s) in ("DONE", "SKIP"):
            continue
        if patch_kc.get(s):
            requests.append({"step": s, "mode": "patch", "name": patch_kc[s], "patch": profile_patch(dict(MODERN))})
        else:
            requests.append({"step": s, "mode": "apply", "definition": step_definition(s, params)})
    if dry_runs is not None:
        answers = {str(d.get("step")): d for d in dry_runs}
        for req in requests:
            s, answer = req["step"], answers.get(req["step"])
            msg = " ".join(str((answer or {}).get("msg") or "").split())[:600]
            if answer is None:
                rep.set_status(s, "BLOCK", "the server-side dry run did not run")
            elif answer.get("ok"):
                rep.passed("Step %s%s: dry run accepted" % (
                    s, " (tls_patch_existing=%s)" % req["name"] if req["mode"] == "patch" else ""))
            elif req["mode"] == "patch":
                rep.set_status(s, "BLOCK", "dry run of patching %s failed: %s" % (req["name"], msg))
            elif "conflict" in msg.lower():
                rep.set_status(s, "BLOCK", "the TLS profile is already set by another field manager. After checking "
                               "nothing will set it back, apply this step with tls_take_ownership=true (%s)" % msg,
                               code="ownership")
            else:
                rep.set_status(s, "BLOCK", "dry run failed: %s" % msg)
    else:
        rep.info("not run yet")

    return _result(rep, params, patch_kc, step_pools, cluster, node, reboot_pools, requests, dry_runs,
                   probe_host=probe_host, break_glass=break_glass)


def _result(rep, params, patch_kc, step_pools, cluster, node, reboot_pools, requests, dry_runs, probe_host=None,
            break_glass="unchecked"):
    if rep.failed:
        for s in STEPS:
            rep.set_status(s, "BLOCK", "the preflight has FAIL items", show=False)
    rep.section("Summary")
    for s in STEPS:
        rep.line("STEP %s" % s, rep.status(s))
    rep.line("", "PREFLIGHT FAILED: fix every FAIL above. No step may run." if rep.failed else "PREFLIGHT OK")
    lines = []
    for sec in rep.sections:
        lines.append("== %s ==" % sec["title"])
        lines.extend(("%-6s %s" % (ln["level"], ln["text"])).strip() for ln in sec["lines"])
    return {
        "fail": rep.failed,
        "complete": dry_runs is not None,
        "steps": {s: {"status": rep.status(s), "reasons": rep.reasons[s]} for s in STEPS},
        "patch_kc": patch_kc,
        "pools": step_pools,
        "reboot_pools": reboot_pools,
        "cluster": cluster,
        "node": node,
        "probe_host": probe_host,
        "break_glass": break_glass,
        "dry_runs": requests,
        "lines": lines,
    }


def preflight_requests(raw, params):
    """What the role must ask the cluster before the final preflight():
    the control-plane node and image for the node check, the dry runs,
    whether Step 4 is still open (ssh: its break-glass access needs a check),
    and the release image for the pull test ("" when it is not run)."""
    first = preflight(raw, params)
    cluster = first["cluster"]
    ssh = bool(cluster.get("control_plane_nodes")) and cluster.get("topology") != "External" and \
        first["steps"]["4"]["status"] not in ("DONE", "SKIP")
    pull = cluster.get("topology") not in ("External", "SingleReplica") and params.get("image_pull_check", True)
    return {"node": first["node"], "image": etcd_backup.tools_image(_one(raw, "tools")),
            "dry_runs": first["dry_runs"], "cluster": cluster, "ssh": ssh,
            "release_image": release_image(_one(raw, "clusterversion")) if pull else ""}


def dry_run_answers(apply_results, patch_results):
    """[{step, ok, msg}] from the registered results of the two dry-run loops."""
    answers = []
    for r in list(apply_results or []) + list(patch_results or []):
        failed = bool(r.get("failed")) or "result" not in r
        answers.append({"step": str(_get(r, "item", "step")), "ok": not failed,
                        "msg": "" if not failed else str(r.get("msg") or "no result returned")})
    return answers


# ------------------------------------------------------------------ apply
ADDR_RE = re.compile(r"^(?:[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$")
HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
UNREACHABLE_RE = re.compile(r"refused|Name or service not known|resolve|No route|unreachable|timed out|connect:errno", re.I)
IMPACT = {
    "1": ["Router pods for {ic} redeploy. Clients of edge and re-encrypt routes need TLS 1.3."],
    "2": ["Pools {pools}: every node is drained and rebooted, one at a time (single-node: rebooted without a "
          "drain; the whole cluster is down meanwhile)."],
    "4": ["kube-apiserver, kube-controller-manager, kube-scheduler, openshift-apiserver, OAuth and etcd roll out.",
          "Then every pool the preflight lists under Step 4 is drained and rebooted, one node at a time "
          "(single-node: one reboot).",
          "Every client of the API and OAuth needs TLS 1.3. On a single-node cluster the API is unavailable "
          "for periods."],
}
IMPACT["3"] = IMPACT["2"]


def step_object(step, params, patch_existing=""):
    """Which object a step changes: {api_version, kind, name, namespace}."""
    definition = step_definition(step, params)
    return {"api_version": definition["apiVersion"], "kind": definition["kind"],
            "name": patch_existing or definition["metadata"]["name"],
            "namespace": definition["metadata"].get("namespace")}


def _label(obj):
    return "%s %s" % (obj["kind"], obj["name"])


def gate(step, pf, accept_risks=False, take_ownership=False, patch_existing=""):
    """Whether a step may be applied, from the preflight result.
    action: nothing (already done), refuse, or apply. mode: ssa or patch."""
    step = str(step)
    if step not in STEPS:
        raise ValueError("tls_step must be 1, 2, 3 or 4 (got %s)" % step)
    st = pf["steps"][step]
    status = st["status"]
    blocks = [r for r in st["reasons"] if r["level"] == "BLOCK"]
    risks = [r["text"] for r in st["reasons"] if r["level"] == "RISK"]
    expected = (pf.get("patch_kc") or {}).get(step) or ""
    out = {"step": step, "status": status, "action": "refuse", "mode": "ssa",
           "lines": ["== Step %s: %s ==" % (step, status)]}
    lines = out["lines"]

    def reasons():
        return ["  %s: %s" % (r["level"], r["text"]) for r in st["reasons"]]

    if pf.get("fail") or not pf.get("complete"):
        lines.append("The preflight did not pass. No step may run.")
        return out
    if status in ("DONE", "SKIP"):
        out["action"] = "nothing"
        lines.append("Step %s is %s. Nothing to do." % (step, status))
        return out
    if step == "4" and pf.get("break_glass") not in ("ssh", "console"):
        lines.append("Step 4 will not run without break-glass access: a way to a control-plane node when the API "
                     "does not answer.")
        lines.extend(["  BLOCK: %s" % r["text"] for r in blocks if r["code"] == "break_glass"] or
                     ["  BLOCK: SSH from here to the control-plane nodes was not checked."])
        return out
    if status in ("READY", "RISK"):
        if patch_existing:
            lines.append("tls_patch_existing is only for a step the preflight blocks because of an existing "
                         "KubeletConfig.")
            return out
        if take_ownership:
            lines.append("tls_take_ownership is only for a step the preflight blocks because of a field-manager "
                         "conflict.")
            return out
    elif status == "BLOCK":
        only = blocks[0]["code"] if len(blocks) == 1 else None
        if only == "patch_existing" and patch_existing and patch_existing == expected and not take_ownership:
            out["mode"] = "patch"
            lines.append("Blocked only by existing KubeletConfig %s: adding the profile to it." % patch_existing)
        elif only == "ownership" and take_ownership and not patch_existing:
            lines.append("Blocked only by field ownership: taking the field over (tls_take_ownership).")
        else:
            lines.append("Step %s is blocked:" % step)
            lines.extend(reasons())
            if patch_existing and patch_existing != expected:
                lines.append("(tls_patch_existing=%s does not match the KubeletConfig the preflight found: %s)" % (
                    patch_existing, expected or "none"))
            return out
    else:
        raise ValueError("unexpected preflight status '%s'" % status)
    if risks:
        if not accept_risks:
            lines.append("Step %s has RISK items. Check each one, then run again with tls_accept_risks=true:" % step)
            lines.extend("  RISK: %s" % r for r in risks)
            return out
        lines.append("Accepted risks:")
        lines.extend("  RISK: %s" % r for r in risks)
    out["action"] = "apply"
    lines.append("Step %s may run." % step)
    return out


def change_plan(step, pf, gate_result, params, current, pools, kubeapiserver=None, ingresscontroller=None,
                patch_existing=""):
    """What applying a step does, and everything needed to undo it and to
    wait for it. current: the object as it is now ([] or [object])."""
    step = str(step)
    mode = gate_result["mode"]
    obj = step_object(step, params, patch_existing if mode == "patch" else "")
    existing = current[0] if current else None
    previous = profile_of(existing) if existing else None
    problems = []
    if existing is None and (step in ("1", "4") or mode == "patch"):
        problems.append("%s does not exist" % _label(obj))
    by_name = {_name(p): p for p in pools or []}
    step_pools = list((pf.get("pools") or {}).get(step) or [])
    with_machines, machines, rendered = [], 0, {}
    try:
        for name in step_pools:
            count = pool_machines(by_name.get(name))
            if count > 0:
                with_machines.append(name)
        if step in ("2", "3") and not with_machines:
            problems.append("no pool with machines to update (preflight pools: %s). Refusing to run."
                            % (", ".join(step_pools) or "none"))
        reboot = [p for p in (pf.get("reboot_pools") or []) if step == "4"]
        for name in with_machines + reboot:
            if not pool_rendered(by_name.get(name)):
                raise ReadError("pool %s has no rendered config" % name)
            rendered[name] = pool_rendered(by_name[name])
        machines = sum(pool_machines(p) for p in (by_name.values() if step == "4" else
                                                  [by_name[n] for n in with_machines]))
    except ReadError as exc:
        problems.append("could not read the pools: %s" % exc)
        reboot = []
    kas_revision = _get(kubeapiserver, "status", "latestAvailableRevision")
    if step == "4" and not is_num(kas_revision):
        problems.append("could not read the kube-apiserver revision")

    lines = ["== Change =="]
    if mode == "patch":
        lines.append("Add tlsSecurityProfile Modern to existing %s (pools: %s)." % (_label(obj), ", ".join(step_pools)))
    elif existing is None:
        lines.append("Create %s with tlsSecurityProfile Modern for pool %s." % (_label(obj), step_pool(step, params)))
    else:
        lines.append("Set tlsSecurityProfile Modern on %s. No other field changes." % _label(obj))
    lines.append("Current value: %s" % (previous if previous else "unset"))
    lines.append("== Impact ==")
    lines.extend(t.format(ic=params["ingress_controller"], pools=", ".join(with_machines)) for t in IMPACT[step])
    if step == "4" and reboot:
        lines.append("Pools that will reboot: %s" % ", ".join(reboot))
    lines.append("Undo: just tls-%s-rollback   (API unreachable: docs/BREAK-GLASS.md)" % STEP_NAMES[step])
    return {
        "step": step, "mode": mode, "object": obj, "existed": existing is not None, "prev_profile": previous,
        "definition": step_definition(step, params), "patch": profile_patch(dict(MODERN)),
        "pools": with_machines, "reboot_pools": reboot, "rendered_before": rendered, "machines": machines,
        "kas_revision_before": int(kas_revision) if is_num(kas_revision) else 0,
        "prev_ingress_min": _get(ingresscontroller, "status", "tlsProfile", "minTLSVersion") if step == "1" else None,
        "prev_kas_min": (_get(kubeapiserver, "spec", "observedConfig", "servingInfo", "minTLSVersion")
                         if step == "4" else None),
        "problems": problems, "lines": lines,
    }


def backup_state(change, cluster_id, time):
    """What rollback needs, saved before the change."""
    return {"version": 1, "step": change["step"], "mode": change["mode"], "cluster_id": cluster_id, "time": time,
            "object": change["object"], "existed": change["existed"], "prev_profile": change["prev_profile"],
            "pools": change["pools"], "reboot_pools": change["reboot_pools"],
            "prev_ingress_min": change["prev_ingress_min"], "prev_kas_min": change["prev_kas_min"]}


def object_unchanged(change, current):
    """After a failed request: True when the object is exactly as it was."""
    existing = current[0] if current else None
    if (existing is not None) != change["existed"]:
        return False
    return existing is None or profile_of(existing) == change["prev_profile"]


def wait_seconds(kind, machines, override_minutes=0):
    """Time limit of a wait. kind: pool (60 min + 20 per machine) or
    control_plane (90 min + 20 per machine). override_minutes > 0 replaces it."""
    if int(override_minutes or 0) > 0:
        return int(override_minutes) * 60
    return ({"pool": 60, "control_plane": 90}[kind] + 20 * int(machines)) * 60


# ------------------------------------------------------------------ rollback
def latest_backup(backups, step, cluster_id):
    """Folder of the newest applied backup of a step for this cluster, else None.
    backups: [{"path", "state", "applied"}]."""
    hits = [b for b in backups or []
            if b.get("applied") and str(_get(b, "state", "step")) == str(step)
            and cluster_id and _get(b, "state", "cluster_id") == cluster_id]
    return sorted(hits, key=lambda b: b["path"])[-1]["path"] if hits else None


def rollback_plan(step, state, cluster_id, current, applied=True, pods_pending=()):
    """What restoring a backup does. action: nothing, patch or delete.

    pods_pending: the cluster's Pending pods, or None when they could not be
    read. A rollback of steps 2 to 4 drains nodes, so pods that cannot pull
    an image are named as a WARNING. A rollback is never refused for it."""
    step = str(step)
    problems, lines = [], []
    obj = state.get("object") or {}
    if state.get("version") != 1 or not obj.get("kind") or not obj.get("name"):
        problems.append("the backup is not one this version wrote")
        return {"action": "nothing", "problems": problems, "lines": lines, "object": obj, "pools": []}
    if str(state.get("step")) != step:
        problems.append("the backup is for step %s, not %s" % (state.get("step"), step))
    if not cluster_id or state.get("cluster_id") != cluster_id:
        problems.append("the backup is from cluster %s; you are logged in to %s" % (state.get("cluster_id"), cluster_id))
    if not applied:
        lines.append("WARNING: this backup is not marked applied: the apply never changed the cluster with it.")
    existing = current[0] if current else None
    previous = state.get("prev_profile") or None
    action, patch = "nothing", None
    if step in ("2", "3") and state.get("mode") == "ssa" and not state.get("existed"):
        if existing is not None:
            action = "delete"
            lines.append("Delete %s (created by the apply)." % _label(obj))
    elif existing is None:
        problems.append("%s not found" % _label(obj))
    elif profile_of(existing) != previous:
        action, patch = "patch", profile_patch(previous)
        lines.append("%s: tlsSecurityProfile %s -> %s" % (_label(obj), profile_of(existing) or "unset",
                                                          previous or "unset (removed)"))
    pools = list(state.get("pools") or [])
    if action != "nothing" and step in ("2", "3") and not pools:
        problems.append("the backup lists no pools to wait for: refusing to roll back blind. Use the manual "
                        "rollback in docs/TLS.md.")
    if action == "nothing" and not problems:
        lines.append("Already at the backed-up state. Nothing to do.")
    elif action != "nothing":
        lines.append({"1": "Router pods redeploy.",
                      "4": "The control plane rolls out again, then every node is drained and rebooted, one at a "
                           "time (single-node: one reboot)."}.get(
            step, "Pools %s roll out again: every node is drained and rebooted, one at a time (single-node: "
                  "rebooted without a drain; the whole cluster is down meanwhile)." % ", ".join(pools)))
        if step in ("2", "3", "4"):
            if pods_pending is None:
                lines.append("WARNING: could not check whether pods can pull images. This rollback drains nodes: a "
                             "pod that moves and cannot pull its image does not start, and can stall the drain.")
            else:
                stuck = pods_failing_pulls(pods_pending)
                if stuck:
                    lines.append("WARNING: %d pod%s cannot pull an image now: %s%s. This rollback drains nodes: a "
                                 "pod that moves and cannot pull its image does not start, and can stall the "
                                 "drain. The rollback is not refused." % (
                                     len(stuck), "" if len(stuck) == 1 else "s", ", ".join(stuck[:5]),
                                     " (and %d more)" % (len(stuck) - 5) if len(stuck) > 5 else ""))
    return {"action": action, "patch": patch, "object": obj, "pools": pools, "previous": previous,
            "prev_ingress_min": state.get("prev_ingress_min"), "prev_kas_min": state.get("prev_kas_min"),
            "problems": problems, "lines": lines}


def rollback_check(plan, current):
    """None when the object is back at the backed-up state, else the reason."""
    existing = current[0] if current else None
    if plan["action"] == "delete":
        return None if existing is None else "%s still exists" % _label(plan["object"])
    if existing is None:
        return "%s not found" % _label(plan["object"])
    if profile_of(existing) != plan["previous"]:
        return "profile is %s, expected %s" % (profile_of(existing) or "unset", plan["previous"] or "unset")
    return None


def break_glass_text(previous, source):
    """The node-level restore of the APIServer TLS profile, for when the API
    is unreachable through normal access."""
    patch = json.dumps(profile_patch(previous or None), separators=(",", ":"))
    return [
        "Break-glass restore of the APIServer TLS profile",
        "Source: %s" % source,
        "Restores: %s" % (json.dumps(previous, separators=(",", ":")) if previous
                          else "unset (field removed: platform default Intermediate)"),
        "",
        "Run on a control-plane node (SSH as core, or the platform console):",
        "",
        "  sudo -i",
        "  export KUBECONFIG=%s" % RECOVERY_KUBECONFIG,
        "  oc patch apiserver cluster --type=json -p '%s'" % patch,
        "  oc get co kube-apiserver -w",
        "",
        "See docs/BREAK-GLASS.md.",
    ]


# ------------------------------------------------------------------ handshakes
def handshake_command(addr):
    """The exec command that tries TLS 1.2 against addr from a node, then
    looks for a post-quantum hybrid group over TLS 1.3. One string;
    kubernetes.core.k8s_exec splits it like a shell."""
    if not isinstance(addr, str) or not ADDR_RE.match(addr):
        raise ValueError("not a host:port address: %s" % addr)
    script = ('o=$(timeout 10 openssl s_client -connect {a} -tls1_2 </dev/null 2>&1); rc=$?; echo "$o" | tail -c 6000; '
              'echo; echo "RC=$rc"; hy=untested; '
              'if openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem; then hy=-; for g in {groups}; do '
              'if timeout 10 openssl s_client -connect {a} -tls1_3 -groups $g </dev/null 2>&1 '
              '| grep -q "Negotiated TLS1.3 group: $g"; then hy=$g; break; fi; done; fi; echo "HYBRID=$hy"'
              ).format(a=addr, groups=" ".join(HYBRID_GROUPS))
    return "chroot /host sh -c '%s'" % script


def classify_tls12(output):
    """accepted: a TLS 1.2 session was negotiated. rejected: the server
    answered with a protocol_version alert. unreachable: no TCP or DNS path.
    unknown: anything else (counts as a failure)."""
    text = output or ""
    rcs = re.findall(r"^RC=(\d+)$", text, re.M)
    if rcs and rcs[-1] == "124":
        return "unreachable"
    if "Cipher is " in text and "Cipher is (NONE)" not in text:
        return "accepted"
    if re.search(r"alert protocol version", text, re.I):
        return "rejected"
    if UNREACHABLE_RE.search(text):
        return "unreachable"
    return "unknown"


def hybrid_group(output):
    found = re.findall(r"^HYBRID=(\S+)$", output or "", re.M)
    return found[-1] if found else "untested"


def pool_node(nodes, pool):
    """A node of the pool: its current rendered config is exactly
    rendered-<pool>-<hash>. (Role labels are not reliable: a single-node
    cluster's node has the worker label but belongs to the master pool.)"""
    pattern = re.compile(r"^rendered-%s-[0-9a-f]+$" % re.escape(pool))
    for n in sorted(nodes or [], key=lambda x: _name(x) or ""):
        current = (_get(n, "metadata", "annotations") or {}).get("machineconfiguration.openshift.io/currentConfig") or ""
        if pattern.match(current):
            return n
    return None


def node_addr(node, port):
    for a in _get(node, "status", "addresses") or []:
        if a.get("type") == "InternalIP" and a.get("address"):
            ip = a["address"]
            return "%s:%d" % ("[%s]" % ip if ":" in ip else ip, port)
    return None


def test_node(nodes):
    """Name of the control-plane node to test from: the first Ready one,
    uncordoned if possible. None if there is none."""
    ready = [n for n in etcd_backup.control_plane_nodes(nodes) if n["ready"]]
    return ([n for n in ready if n["schedulable"]] or ready)[0]["name"] if ready else None


def _target(name, addr, step):
    return {"name": name, "addr": addr, "step": str(step)}


def step_targets(step, nodes, pools, infrastructure, probe_host):
    """Where to test that a step took effect."""
    step = str(step)
    if step == "1":
        return [_target("ingress", "%s:443" % probe_host, 1)] if probe_host else []
    if step in ("2", "3"):
        out = []
        for pool in pools:
            addr = node_addr(pool_node(nodes, pool), 10250)
            if addr:
                out.append(_target("kubelet-%s" % pool, addr, step))
        return out
    api = (_get(infrastructure, "status", "apiServerInternalURI") or "").replace("https://", "", 1).rstrip("/")
    return [_target("api", api, 4)] if api else []


def step_name(step):
    step = str(step)
    if step not in STEPS:
        raise ValueError("tls_step must be 1, 2, 3 or 4 (got %s)" % step)
    return STEP_NAMES[step]


def verify_targets(raw, params, oauth_host=None, step=None):
    """Every surface the steps change, for a full check. With step: only
    the surfaces of that step."""
    targets = _all_targets(raw, params, oauth_host)
    if step in (None, ""):
        return targets
    step_name(step)
    return [t for t in targets if t["step"] == str(step)]


def _all_targets(raw, params, oauth_host=None):
    nodes = raw.get("nodes") or []
    infra = (raw.get("infrastructure") or [None])[0]
    hosted = _get(infra, "status", "controlPlaneTopology") == "External"
    targets = step_targets(1, nodes, [], infra, ingress_probe_host(raw.get("routes"), params["ingress_controller"]))
    targets += step_targets(2, nodes, [params["worker_pool"]], infra, None)
    if hosted:
        return targets
    cp = pool_node(nodes, params["control_plane_pool"])
    if cp is None:
        ready = [n for n in etcd_backup.control_plane_nodes(nodes) if n["ready"]]
        cp = next((n for n in nodes if ready and _name(n) == ready[0]["name"]), None)
    kubelet = node_addr(cp, 10250)
    if kubelet:
        targets.append(_target("kubelet-%s" % params["control_plane_pool"], kubelet, 3))
    targets += step_targets(4, nodes, [], infra, None)
    if oauth_host:
        targets.append(_target("oauth", "%s:443" % oauth_host, 4))
    for name, port in (("etcd", 2379), ("kube-controller-manager", 10257), ("kube-scheduler", 10259)):
        addr = node_addr(cp, port)
        if addr:
            targets.append(_target(name, addr, 4))
    return targets


def route_host(routes, namespace, name):
    """spec.host, or the admitted host in status. None if there is no such route."""
    for r in routes or []:
        if (_get(r, "metadata", "namespace"), _name(r)) == (namespace, name):
            return _get(r, "spec", "host") or next(
                (i.get("host") for i in _get(r, "status", "ingress") or [] if i.get("host")), None)
    return None


def handshake_results(exec_results):
    """Rows from the registered exec loop, each item a target."""
    rows = []
    for r in exec_results or []:
        target = r.get("item") or {}
        out = "%s\n%s" % (r.get("stdout") or "", r.get("stderr") or "")
        failed = bool(r.get("failed")) or "stdout" not in r
        tls12 = "unknown" if failed else classify_tls12(out)
        hybrid = hybrid_group(out)
        if tls12 == "rejected":
            result = ("READY (TLS 1.3 only, PQ hybrid)" if hybrid in HYBRID_GROUPS
                      else "TLS 1.3 only, PQ hybrid not tested (node OpenSSL has no ML-KEM)" if hybrid == "untested"
                      else "TLS 1.3 only, no PQ hybrid yet")
        else:
            result = {"accepted": "ACTION: TLS 1.2 still accepted", "unreachable": "UNREACHABLE"}.get(
                tls12, "UNKNOWN: unexpected handshake result")
        rows.append({"name": target.get("name"), "addr": target.get("addr"), "step": target.get("step"),
                     "tls12": tls12, "hybrid": hybrid if hybrid in HYBRID_GROUPS else "-", "result": result})
    return rows


def handshake_report(rows):
    """{ok, lines}: ok only when every endpoint answered and rejected TLS 1.2."""
    lines = ["%-24s %-5s %-11s %-20s %s" % ("ENDPOINT", "STEP", "TLS1.2", "HYBRID", "RESULT")]
    lines.extend("%-24s %-5s %-11s %-20s %s" % (r["name"], r["step"], r["tls12"], r["hybrid"], r["result"])
                 for r in rows)
    return {"ok": bool(rows) and all(r["tls12"] == "rejected" for r in rows), "lines": lines, "rows": rows}
