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
import re
from urllib.parse import unquote_to_bytes

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup

FIELD_MANAGER = "tls13-prep"
MODERN = {"type": "Modern", "modern": {}}
STEPS = ("1", "2", "3", "4")
NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
POOL_LABEL = "pools.operator.machineconfiguration.openshift.io/%s"
INGRESS_NAMESPACE = "openshift-ingress-operator"
ROUTER_NAMESPACE = "openshift-ingress"
RECOVERY_KUBECONFIG = ("/etc/kubernetes/static-pod-resources/kube-apiserver-certs/secrets/"
                       "node-kubeconfigs/localhost-recovery.kubeconfig")
GITOPS_RE = re.compile(r"argocd|gitops|flux|kustomize-controller|helm-controller|config-policy|governance", re.I)
# A TLS minimum below 1.3 in a node file, as a flag, YAML or JSON.
BELOW_TLS13_RE = re.compile(
    r"(?:tls-min-version[= ]\"?|tlsMinVersion\"?\s*[:=]\s*\"?|minTLSVersion\"?\s*[:=]\s*\"?)VersionTLS1([0-2])")
# Operators with static pods on every control-plane node: (read key, kind).
STATIC_POD_OPERATORS = (("kubeapiserver", "KubeAPIServer"), ("etcd", "Etcd"),
                        ("kubecontrollermanager", "KubeControllerManager"), ("kubescheduler", "KubeScheduler"))
# Operators these steps roll out or depend on. tls_ignore_operators cannot
# excuse them.
PROTECTED_OPERATORS = ("authentication", "dns", "etcd", "ingress", "kube-apiserver", "kube-controller-manager",
                       "kube-scheduler", "machine-config", "network", "openshift-apiserver")
# Reads that exist only where the cluster runs its own control plane.
SELF_MANAGED_READS = ("pools", "kubeletconfigs", "machineconfigs", "kubeapiserver", "etcd",
                      "kubecontrollermanager", "kubescheduler")
DAY = 86400


class ReadError(Exception):
    """A value a decision depends on could not be read."""


# ------------------------------------------------------------------ helpers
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


# ------------------------------------------------------------------ pools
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


def kubeletconfig_failure(kubeletconfig):
    """The newest condition when it is a Failure, else None."""
    conditions = _get(kubeletconfig, "status", "conditions") or []
    if conditions and str(conditions[-1].get("type", "")).startswith("Failure"):
        return "%s %s" % (conditions[-1].get("type"), conditions[-1].get("message") or "")
    return None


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


def parse_node_facts(stdout):
    """{recovery, backup, openssl} from the node check's KEY=value lines.
    Raises ReadError unless both yes/no answers are present."""
    values = dict(line.split("=", 1) for line in (stdout or "").splitlines() if "=" in line)
    if values.get("RECOVERY") not in ("yes", "no") or values.get("BACKUP") not in ("yes", "no"):
        raise ReadError("the node check returned no answer")
    return {"recovery": values["RECOVERY"] == "yes", "backup": values["BACKUP"] == "yes",
            "openssl": values.get("OPENSSL", "").strip()}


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
def preflight(raw, params, node_facts=None, dry_runs=None, local_backup=None, node_checks=True):
    """Read-only checks before any change.

    raw          {key: [objects read with k8s_info]}, plus "machineconfigs"
                 from machineconfig_facts() and "missing_apis": [keys].
    params       ingress_controller, worker_pool, control_plane_pool,
                 ignore_operators (optional).
    node_facts   parse_node_facts() result, {"error": text}, or None (not checked).
    dry_runs     [{"step", "ok", "msg"}] answers to the returned dry_runs
                 requests, or None on the first pass.
    local_backup recent_local_backup() result.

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
                   probe_host=probe_host)


def _result(rep, params, patch_kc, step_pools, cluster, node, reboot_pools, requests, dry_runs, probe_host=None):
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
        "dry_runs": requests,
        "lines": lines,
    }


def preflight_requests(raw, params):
    """What the role must ask the cluster before the final preflight():
    the control-plane node and image for the node check, and the dry runs."""
    first = preflight(raw, params)
    return {"node": first["node"], "image": etcd_backup.tools_image(_one(raw, "tools")),
            "dry_runs": first["dry_runs"], "cluster": first["cluster"]}


def dry_run_answers(apply_results, patch_results):
    """[{step, ok, msg}] from the registered results of the two dry-run loops."""
    answers = []
    for r in list(apply_results or []) + list(patch_results or []):
        failed = bool(r.get("failed")) or "result" not in r
        answers.append({"step": str(_get(r, "item", "step")), "ok": not failed,
                        "msg": "" if not failed else str(r.get("msg") or "no result returned")})
    return answers
