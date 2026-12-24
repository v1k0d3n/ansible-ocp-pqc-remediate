"""Decisions of the tls role: every helper the spike tested in
scripts/test-lib.sh, and every status the preflight can give a step."""
import copy

import pytest
from conftest import (CLUSTER_ID, PARAMS, apiserver, co, infrastructure, ingresscontroller, kubeletconfig, mc_fact,
                      mc_file, node, pdb, pod, pool, rendered_mc, route, static_operator, tls_raw)

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import tls

GOOD_NODE = {"recovery": True, "backup": True, "openssl": "3.5.8", "pull": True, "pull_error": ""}
NO_PULL = dict(GOOD_NODE, pull=False, pull_error="lookup quay.example.com: i/o timeout")
GOOD_SSH = {"ok": True, "passed": 3, "total": 3, "failed": [], "lines": []}
BAD_SSH = {"ok": False, "passed": 1, "total": 3, "lines": [],
           "failed": [{"name": "cp-b", "text": "the node did not accept your SSH key"},
                      {"name": "cp-c", "text": "not reachable (VPN, firewall or bastion?)"}]}


def run(raw=None, params=None, node_facts=GOOD_NODE, dry_ok=True, local_backup=None, node_checks=True, dry_runs=None,
        ssh=GOOD_SSH):
    raw = raw if raw is not None else tls_raw()
    params = params or PARAMS
    if dry_runs is None:
        dry_runs = [{"step": d["step"], "ok": dry_ok, "msg": ""} for d in tls.preflight_requests(raw, params)["dry_runs"]]
    return tls.preflight(raw, params, node_facts=node_facts, dry_runs=dry_runs, local_backup=local_backup,
                         node_checks=node_checks, ssh=ssh)


def status(result):
    return [result["steps"][s]["status"] for s in tls.STEPS]


def reasons(result, step, level=None):
    return " | ".join(r["text"] for r in result["steps"][step]["reasons"] if level in (None, r["level"]))


def text(result):
    return "\n".join(result["lines"])


def all_done():
    """A cluster where all four steps were applied."""
    raw = tls_raw(
        ingresscontrollers=[ingresscontroller(profile="Modern", minimum="VersionTLS13")],
        apiserver=[apiserver("Modern")],
        kubeletconfigs=[kubeletconfig("tls13-prep-master", "Modern"), kubeletconfig("tls13-prep-worker", "Modern")],
        pools=[pool("master", sources=["00-master", "99-master-generated-kubelet"]),
               pool("worker", machines=2, sources=["00-worker", "99-worker-generated-kubelet"])])
    raw["machineconfigs"].update({"99-master-generated-kubelet": mc_fact("tls13-prep-master"),
                                  "99-worker-generated-kubelet": mc_fact("tls13-prep-worker")})
    return raw


# ------------------------------------------------------------------ settings
def test_params_must_be_kubernetes_names_and_differ():
    assert tls.validate_params(PARAMS) == []
    assert "not a valid" in tls.validate_params(dict(PARAMS, worker_pool="Worker; rm"))[0]
    assert "must differ" in tls.validate_params(dict(PARAMS, worker_pool="master"))[0]
    r = run(params=dict(PARAMS, ingress_controller="-bad"))
    assert r["fail"] and status(r) == ["BLOCK"] * 4 and r["dry_runs"] == []


def test_step_definitions_set_only_the_profile():
    one = tls.step_definition(1, PARAMS)
    assert one["metadata"] == {"name": "default", "namespace": "openshift-ingress-operator"}
    assert one["spec"] == {"tlsSecurityProfile": {"type": "Modern", "modern": {}}}
    two = tls.step_definition("2", PARAMS)
    assert two["metadata"]["name"] == "tls13-prep-worker"
    assert two["spec"]["machineConfigPoolSelector"]["matchExpressions"] == [
        {"key": "pools.operator.machineconfiguration.openshift.io/worker", "operator": "Exists"}]
    assert tls.step_definition(3, PARAMS)["metadata"]["name"] == "tls13-prep-master"
    assert tls.step_definition(4, PARAMS)["kind"] == "APIServer"
    with pytest.raises(ValueError):
        tls.step_definition(5, PARAMS)


def test_profile_patch_restores_or_removes():
    custom = {"type": "Custom", "custom": {"ciphers": ["ECDHE-RSA-AES128-GCM-SHA256"], "minTLSVersion": "VersionTLS12"}}
    assert tls.profile_patch(custom) == [{"op": "add", "path": "/spec/tlsSecurityProfile", "value": custom}]
    assert tls.profile_patch(None) == [{"op": "remove", "path": "/spec/tlsSecurityProfile"}]


# ------------------------------------------------------------------ operators
def test_unstable_operators_match_exact_conditions():
    odd = co("insights")
    odd["status"]["conditions"].append({"type": "ClusterTransferAvailable", "status": "False"})
    assert tls.unstable_operators([odd, co("foo", degraded=True)]) == (["foo (Degraded)"], [])


def test_unstable_operators_empty_list_is_a_read_error():
    with pytest.raises(tls.ReadError):
        tls.unstable_operators([])


def test_operator_without_available_condition_is_unstable():
    bare = {"metadata": {"name": "new"}, "status": {"conditions": []}}
    assert tls.unstable_operators([bare]) == (["new (not Available)"], [])


def test_static_pods_settled():
    ops = {k: static_operator(10) for k, _ in tls.STATIC_POD_OPERATORS}
    assert tls.static_pods_settled(ops, 9)
    assert not tls.static_pods_settled(ops, 10)          # revision not advanced
    behind = dict(ops, etcd=static_operator(10, [{"currentRevision": 9, "targetRevision": 10}]))
    assert not tls.static_pods_settled(behind, 9)        # node still on the old revision
    assert not tls.static_pods_settled(dict(ops, etcd=static_operator(10, [])), 9)   # no node statuses
    assert not tls.static_pods_settled(dict(ops, kubescheduler=None), 9)             # unreadable
    target = dict(ops, etcd=static_operator(10, [{"currentRevision": 10, "targetRevision": 11}]))
    assert not tls.static_pods_settled(target, 9)        # a newer revision is rolling out


# ------------------------------------------------------------------ pools
def test_pool_state_and_machine_count():
    assert tls.pool_state(pool("worker")) == "settled"
    assert tls.pool_state(pool("worker", updated=False)) == "updating"
    assert tls.pool_state(pool("worker", degraded=True)) == "degraded"
    bad = pool("worker")
    bad["status"]["machineCount"] = "abc"
    with pytest.raises(tls.ReadError):
        tls.pool_machines(bad)
    del bad["status"]["machineCount"]
    with pytest.raises(tls.ReadError):
        tls.pool_machines(bad)


def test_pool_selector_label_is_exact():
    assert tls.pool_has_selector_label(pool("worker"))
    assert not tls.pool_has_selector_label(pool("infra", label=False))
    other = pool("worker", label=False)
    other["metadata"]["labels"] = {"pools.operator.machineconfiguration.openshift.io/worker-hp": ""}
    assert not tls.pool_has_selector_label(other)


def custom_pools():
    pools = [pool("master", sources=["00-master"]),
             pool("worker", sources=["00-worker", "99-worker-generated-kubelet"]),
             pool("worker-hp", sources=["00-worker", "99-worker-generated-kubelet", "99-worker-hp-generated-kubelet"])]
    mcs = {"00-master": mc_fact(), "00-worker": mc_fact(), "99-worker-generated-kubelet": mc_fact("kc-workers"),
           "99-worker-hp-generated-kubelet": mc_fact("kc-hp")}
    return pools, mcs


def test_kubeletconfig_ownership_follows_live_machineconfigs():
    pools, mcs = custom_pools()
    by_name = {p["metadata"]["name"]: p for p in pools}
    assert tls.affected_pools(pools, "worker") == ["worker", "worker-hp"]
    assert tls.affected_pools(pools, "master") == ["master"]
    assert tls.kubeletconfigs_in_pools(by_name, ["worker", "worker-hp"], mcs) == ["kc-hp", "kc-workers"]
    assert tls.pools_of_kubeletconfig(pools, "kc-hp", mcs) == ["worker-hp"]
    assert tls.pools_of_kubeletconfig(pools, "kc-workers", mcs) == ["worker", "worker-hp"]


def test_machineconfig_names_cover_sources_and_rendered():
    assert tls.machineconfig_names([pool("worker")]) == ["00-worker", "01-worker-kubelet", "rendered-worker-0a1b2c"]


def test_files_below_tls13_in_every_encoding():
    files = [
        mc_file("/etc/kubernetes/manifests/criometricsproxy.yaml", "args:\n  - --tls-min-version=VersionTLS12\n"),
        mc_file("/etc/kubernetes/kubelet.conf", "kind: KubeletConfiguration\ntlsMinVersion: VersionTLS12\n", "base64"),
        mc_file("/etc/gz", "minTLSVersion: VersionTLS11\n", "base64", gz=True),
        mc_file("/etc/json", '{"tlsMinVersion": "VersionTLS10"}'),
        mc_file("/etc/x", "hello\n"),
        {"path": "/etc/remote", "contents": {"source": "https://example.com/file"}},
    ]
    assert tls.files_below_tls13(rendered_mc("rendered-x", files)) == [
        ("/etc/kubernetes/manifests/criometricsproxy.yaml", "TLS12"), ("/etc/kubernetes/kubelet.conf", "TLS12"),
        ("/etc/gz", "TLS11"), ("/etc/json", "TLS10")]


def test_files_below_tls13_none_after_modern():
    files = [mc_file("/etc/kubernetes/manifests/criometricsproxy.yaml", "- --tls-min-version=VersionTLS13\n"),
             mc_file("/etc/kubernetes/kubelet.conf", "tlsMinVersion: VersionTLS13\n", "base64")]
    assert tls.files_below_tls13(rendered_mc("rendered-x", files)) == []


def test_files_below_tls13_unreadable_is_an_error():
    with pytest.raises(tls.ReadError):
        tls.files_below_tls13(rendered_mc("rendered-x", []))
    with pytest.raises(tls.ReadError):
        tls.files_below_tls13(rendered_mc("rendered-x", [
            {"path": "/etc/bad", "contents": {"source": "data:text/plain;base64,@@@"}}]))
    with pytest.raises(tls.ReadError):
        tls.files_below_tls13(rendered_mc("rendered-x", [
            {"path": "/etc/bad", "contents": {"source": "data:,plain", "compression": "gzip"}}]))


def test_machineconfig_facts_keep_owner_and_rendered_files():
    owned = {"metadata": {"name": "99-worker-generated-kubelet",
                          "ownerReferences": [{"kind": "KubeletConfig", "name": "kc-workers"}]}}
    rendered = rendered_mc("rendered-worker-1", [mc_file("/etc/kubernetes/kubelet.conf", "tlsMinVersion: VersionTLS12")])
    facts = tls.machineconfig_facts([owned, rendered, rendered_mc("rendered-worker-2", [])])
    assert facts["99-worker-generated-kubelet"] == {"owner": "kc-workers", "files": None, "error": None}
    assert facts["rendered-worker-1"]["files"] == [["/etc/kubernetes/kubelet.conf", "TLS12"]]
    assert facts["rendered-worker-2"]["files"] is None and "lists no files" in facts["rendered-worker-2"]["error"]


def test_kubeletconfig_failure_reads_the_newest_condition():
    assert tls.kubeletconfig_failure(kubeletconfig("a")) is None
    assert tls.kubeletconfig_failure(kubeletconfig("a", failure="bad field")) == "Failure bad field"


# ------------------------------------------------------------------ objects
def test_gitops_managers():
    obj = apiserver(managers=("tls13-prep", "kubectl-edit", "argocd-application-controller", "Flux"))
    assert tls.gitops_managers(obj) == ["Flux", "argocd-application-controller"]
    assert tls.gitops_managers(apiserver()) == []


def test_ingress_probe_host():
    canary = route("openshift-ingress-canary", "canary", "passthrough", [("default", "canary.apps.example.com", True)])
    console = route("openshift-console", "console", "reencrypt", [("default", "console.apps.example.com", True)])
    a = route("app", "a", "edge", [("default", "a.apps.example.com", True), ("sharded", "a.shard.example.com", True)])
    b = route("app", "b", "edge", [("default", "b.apps.example.com", False)])
    plain = route("app", "c", None, [("default", "c.apps.example.com", True)])
    assert tls.ingress_probe_host([canary, a, console], "default") == "console.apps.example.com"   # console first
    assert tls.ingress_probe_host([canary, b, a], "default") == "a.apps.example.com"               # admitted only
    assert tls.ingress_probe_host([a], "sharded") == "a.shard.example.com"                         # named controller
    assert tls.ingress_probe_host([canary, plain], "default") is None                              # none


def test_pdbs_blocking_drain_excludes_kubevirt_and_empty_budgets():
    pdbs = [pdb("app", "db", 0, 3), pdb("app", "web", 1, 3), pdb("app", "idle", 0, 0),
            pdb("vms", "kubevirt-disruption-budget-abcde", 0, 1)]
    assert tls.pdbs_blocking_drain(pdbs) == ["app/db"]


def test_parse_node_facts():
    assert tls.parse_node_facts("RECOVERY=yes\nBACKUP=no\nOPENSSL=3.5.8\n") == {
        "recovery": True, "backup": False, "openssl": "3.5.8", "pull": None, "pull_error": ""}
    assert tls.parse_node_facts("RECOVERY=yes\nBACKUP=no\nPULL=unknown\n")["pull"] is None
    assert tls.parse_node_facts("RECOVERY=yes\nBACKUP=no\nPULL=yes\n")["pull"] is True
    failed = tls.parse_node_facts(
        'RECOVERY=yes\nBACKUP=no\nPULL=no\nPULLERR=time="2026-01-01T00:00:00Z" level=fatal msg="Error parsing image '
        'name \\"docker://quay.example.com/release@sha256:1\\": pinging container registry quay.example.com: Get '
        '\\"https://quay.example.com/v2/\\": dial tcp: lookup quay.example.com: i/o timeout"\n')
    assert failed["pull"] is False
    assert failed["pull_error"] == ('pinging container registry quay.example.com: Get "https://quay.example.com/v2/": '
                                    'dial tcp: lookup quay.example.com: i/o timeout')
    assert tls.parse_node_facts("RECOVERY=yes\nBACKUP=no\nPULL=no\n")["pull_error"] == "no error text"
    for bad in ("", "RECOVERY=yes\n", "RECOVERY=maybe\nBACKUP=no\n"):
        with pytest.raises(tls.ReadError):
            tls.parse_node_facts(bad)


def test_recent_local_backup():
    now = 1798000000   # 2026-12-23T04:26:40Z

    def bk(run, cluster=CLUSTER_ID, files=("snapshot_1.db", "static_kuberesources_1.tar.gz"), path=None):
        return {"path": path or "backups/" + run, "files": list(files),
                "meta": {"run": run, "cluster": {"id": cluster},
                         "sha256": {"snapshot_1.db": "a" * 64, "static_kuberesources_1.tar.gz": "b" * 64}}}
    fresh, older, stale = bk("20261223T020000Z"), bk("20261222T200000Z"), bk("20261221T020000Z")
    assert tls.recent_local_backup([older, fresh, stale], CLUSTER_ID, now) == "backups/20261223T020000Z"
    assert tls.recent_local_backup([stale], CLUSTER_ID, now) is None                        # older than 24h
    assert tls.recent_local_backup([bk("20261223T020000Z", cluster="other")], CLUSTER_ID, now) is None
    assert tls.recent_local_backup([bk("20261223T020000Z", files=("snapshot_1.db",))], CLUSTER_ID, now) is None
    assert tls.recent_local_backup([bk("20261224T020000Z")], CLUSTER_ID, now) is None       # dated in the future
    assert tls.recent_local_backup([bk("not-a-date")], CLUSTER_ID, now) is None
    assert tls.recent_local_backup([fresh], None, now) is None


# ------------------------------------------------------------------ preflight: whole cluster
def test_healthy_cluster_steps_are_ready_and_step_4_lists_its_risks():
    r = run()
    assert not r["fail"] and r["complete"]
    assert status(r) == ["READY", "READY", "READY", "RISK"]
    assert "Step 2 is not done" in reasons(r, "4") and "Step 3 is not done" in reasons(r, "4")
    assert r["pools"] == {"2": ["worker"], "3": ["master"]}
    assert r["node"] == "cp-1" and r["probe_host"] == "console.apps.example.com"
    assert r["cluster"]["id"] == CLUSTER_ID
    assert [d["step"] for d in r["dry_runs"]] == ["1", "2", "3", "4"]
    assert "PREFLIGHT OK" in r["lines"][-1]


def test_all_steps_done():
    r = run(all_done())
    assert status(r) == ["DONE"] * 4 and r["dry_runs"] == [] and not r["fail"]


@pytest.mark.parametrize("change, expect", [
    ({"clusteroperators": [co("etcd"), co("ingress", degraded=True)]}, "ClusterOperators not stable: ingress (Degraded)"),
    ({"clusteroperators": [co("etcd", progressing=True)]}, "etcd (Progressing)"),
    ({"clusteroperators": []}, "could not read ClusterOperators"),
    ({"nodes": [node("cp-1", ("master", "control-plane")), node("w-1", ready=False)]}, "nodes not Ready: w-1"),
    ({"nodes": []}, "could not read nodes"),
    ({"pools": [pool("master"), pool("worker", updated=False)]}, "MachineConfigPool worker is updating or degraded"),
    ({"pools": [pool("master", degraded=True), pool("worker")]}, "MachineConfigPool master is updating or degraded"),
    ({"pools": []}, "could not read MachineConfigPools"),
    ({"etcd": [static_operator(10, [{"currentRevision": 9, "targetRevision": 10}])]}, "control-plane rollout is in progress"),
    ({"kubeapiserver": []}, "control-plane rollout is in progress"),
    ({"clusterversion": []}, "could not read cluster version"),
    ({"infrastructure": []}, "could not read infrastructure"),
    ({"apiserver": []}, "could not read APIServer"),
    ({"oauth": []}, "could not read OAuth"),
    ({"router": []}, "could not read router deployment"),
    ({"missing_apis": ["routes"]}, "could not read routes (the API does not serve this kind)"),
    ({"ingresscontrollers": []}, "IngressController default not found"),
])
def test_any_failed_check_blocks_every_step(change, expect):
    r = run(tls_raw(**change))
    assert r["fail"], text(r)
    assert expect in text(r)
    assert status(r) == ["BLOCK"] * 4
    assert "PREFLIGHT FAILED" in r["lines"][-1]


def test_unread_machineconfig_is_a_failure():
    raw = tls_raw()
    del raw["machineconfigs"]["01-worker-kubelet"]
    r = run(raw)
    assert r["fail"] and "could not read MachineConfigs 01-worker-kubelet" in text(r)


def test_unreadable_rendered_config_is_a_failure():
    raw = tls_raw()
    raw["machineconfigs"]["rendered-worker-0a1b2c"] = {"owner": None, "files": None, "error": "cannot decode"}
    r = run(raw)
    assert r["fail"] and "could not read rendered config of pool worker (cannot decode)" in text(r)


def test_pool_with_unreadable_machine_count_is_a_failure():
    bad = pool("worker")
    bad["status"]["machineCount"] = None
    r = run(tls_raw(pools=[pool("master"), bad]))
    assert r["fail"] and "could not read MachineConfigPool worker" in text(r)


def test_ignored_operator_is_a_warning_not_a_pass():
    raw = tls_raw(clusteroperators=[co("etcd"), co("insights", available=False, degraded=True)])
    assert run(raw)["fail"]
    r = run(raw, params=dict(PARAMS, ignore_operators=["insights"]))
    assert not r["fail"]
    assert "WARN   ignored by tls_ignore_operators: insights (not Available, Degraded)" in text(r)


def test_operators_the_steps_depend_on_cannot_be_ignored():
    raw = tls_raw(clusteroperators=[co("etcd", degraded=True)])
    r = run(raw, params=dict(PARAMS, ignore_operators=["etcd"]))
    assert r["fail"] and "etcd cannot be ignored" in text(r) and status(r) == ["BLOCK"] * 4


def test_hosted_control_plane_blocks_every_step_without_a_failure():
    raw = tls_raw(infrastructure=[infrastructure("AWS", "External")], pools=[], kubeletconfigs=[], kubeapiserver=[],
                  etcd=[], kubecontrollermanager=[], kubescheduler=[], machineconfigs={},
                  missing_apis=["pools", "kubeletconfigs", "kubeapiserver"])
    r = run(raw)
    assert not r["fail"], text(r)
    assert status(r) == ["BLOCK"] * 4 and "hosted control plane" in reasons(r, "1")
    assert r["dry_runs"] == []


def test_managed_openshift_is_a_risk_on_node_and_control_plane_steps():
    r = run(tls_raw(managed_namespaces=[{"metadata": {"name": "openshift-backplane"}}]))
    assert status(r) == ["READY", "RISK", "RISK", "RISK"]
    assert "confirm with the provider" in reasons(r, "2")


# ------------------------------------------------------------------ preflight: step 1
def test_step_1_done_when_already_modern():
    r = run(tls_raw(ingresscontrollers=[ingresscontroller(profile="Modern", minimum="VersionTLS13")]))
    assert r["steps"]["1"]["status"] == "DONE" and "1" not in [d["step"] for d in r["dry_runs"]]


def test_step_1_gitops_manager_is_a_risk():
    r = run(tls_raw(ingresscontrollers=[ingresscontroller(managers=("argocd-controller",))]))
    assert r["steps"]["1"]["status"] == "RISK" and "managed by: argocd-controller" in reasons(r, "1")


def test_step_1_names_the_other_ingresscontroller():
    raw = tls_raw(ingresscontrollers=[ingresscontroller(), ingresscontroller("sharded")],
                  router=[{"spec": {"replicas": 1}}])
    r = run(raw, params=dict(PARAMS, ingress_controller="sharded"))
    assert "2 IngressControllers exist; this step changes only sharded" in text(r)
    assert "router has 1 replica(s)" in text(r)
    assert "no admitted edge or re-encrypt route on sharded" in text(r) and r["probe_host"] is None


# ------------------------------------------------------------------ preflight: steps 2 and 3
def worker_step(raw, **kw):
    return run(raw, **kw)["steps"]["2"]


def test_step_2_pool_not_found():
    step = worker_step(tls_raw(), params=dict(PARAMS, worker_pool="compute"))
    assert step["status"] == "BLOCK" and "MachineConfigPool compute not found" in step["reasons"][0]["text"]


def test_step_2_paused_pool():
    step = worker_step(tls_raw(pools=[pool("master"), pool("worker", paused=True)]))
    assert step["status"] == "BLOCK" and "is paused" in step["reasons"][0]["text"]


def test_step_2_pool_without_selector_label():
    step = worker_step(tls_raw(pools=[pool("master"), pool("worker", label=False)]))
    assert step["status"] == "BLOCK" and "oc label mcp worker" in step["reasons"][0]["text"]


def test_step_2_skipped_without_machines():
    r = run(tls_raw(pools=[pool("master"), pool("worker", machines=0)]))
    assert r["steps"]["2"]["status"] == "SKIP"
    assert "Step 2 is not done" not in reasons(r, "4") and "Step 3 is not done" in reasons(r, "4")
    assert "2" not in [d["step"] for d in r["dry_runs"]]


def test_step_2_blocked_at_ten_kubeletconfigs():
    step = worker_step(tls_raw(kubeletconfigs=[kubeletconfig("kc-%d" % i) for i in range(10)]))
    assert step["status"] == "BLOCK" and "no machine config for an 11th" in step["reasons"][0]["text"]


def existing_kc(profile=None, managers=()):
    raw = tls_raw(kubeletconfigs=[kubeletconfig("custom-workers", profile, managers=managers)],
                  pools=[pool("master"), pool("worker", machines=2, sources=["00-worker", "99-worker-generated-kubelet"])])
    raw["machineconfigs"]["99-worker-generated-kubelet"] = mc_fact("custom-workers")
    return raw


def test_step_2_existing_kubeletconfig_must_be_patched_not_overridden():
    r = run(existing_kc())
    step = r["steps"]["2"]
    assert step["status"] == "BLOCK"
    assert [x["code"] for x in step["reasons"] if x["level"] == "BLOCK"] == ["patch_existing"]
    assert "tls_patch_existing=custom-workers" in step["reasons"][0]["text"]
    assert r["patch_kc"]["2"] == "custom-workers" and r["pools"]["2"] == ["worker"]
    request = [d for d in r["dry_runs"] if d["step"] == "2"][0]
    assert request["mode"] == "patch" and request["name"] == "custom-workers"
    assert request["patch"] == [{"op": "add", "path": "/spec/tlsSecurityProfile", "value": {"type": "Modern", "modern": {}}}]
    assert "Step 2 (tls_patch_existing=custom-workers): dry run accepted" in text(r)


def test_step_2_existing_kubeletconfig_managed_by_gitops_is_also_a_risk():
    step = worker_step(existing_kc(managers=("flux-client-side-apply",)))
    assert step["status"] == "BLOCK" and "managed by: flux-client-side-apply" in " ".join(
        x["text"] for x in step["reasons"] if x["level"] == "RISK")


def test_step_2_existing_kubeletconfig_already_modern_is_done():
    assert worker_step(existing_kc("Modern"))["status"] == "DONE"


def test_step_2_failed_dry_run_of_the_patch_blocks():
    step = worker_step(existing_kc(), dry_ok=False)
    assert [x["code"] for x in step["reasons"] if x["level"] == "BLOCK"] == ["patch_existing", None]
    assert "dry run of patching custom-workers failed" in step["reasons"][-1]["text"]


def test_step_2_our_kubeletconfig_and_another_is_blocked():
    raw = existing_kc()
    raw["kubeletconfigs"].append(kubeletconfig("tls13-prep-worker", "Modern"))
    step = worker_step(raw)
    assert step["status"] == "BLOCK" and "which one wins is unclear" in step["reasons"][0]["text"]


def test_step_2_our_kubeletconfig_modern_but_not_rendered_is_blocked():
    step = worker_step(tls_raw(kubeletconfigs=[kubeletconfig("tls13-prep-worker", "Modern")]))
    assert step["status"] == "BLOCK" and "is not rendered into pool worker" in step["reasons"][0]["text"]


def test_step_2_our_kubeletconfig_without_profile_is_set():
    r = run(tls_raw(kubeletconfigs=[kubeletconfig("tls13-prep-worker")]))
    assert r["steps"]["2"]["status"] == "READY" and r["pools"]["2"] == ["worker"]
    assert "exists with profile 'unset': will set Modern" in text(r)


def test_step_2_several_kubeletconfigs_are_blocked():
    raw = tls_raw(kubeletconfigs=[kubeletconfig("kc-a"), kubeletconfig("kc-b")],
                  pools=[pool("master"), pool("worker", sources=["00-worker", "99-a", "99-b"])])
    raw["machineconfigs"].update({"99-a": mc_fact("kc-a"), "99-b": mc_fact("kc-b")})
    step = worker_step(raw)
    assert step["status"] == "BLOCK" and "several KubeletConfigs affect worker: kc-a, kc-b" in step["reasons"][0]["text"]


def test_step_2_custom_pool_with_its_own_kubeletconfig_is_blocked():
    pools, mcs = custom_pools()
    del mcs["99-worker-generated-kubelet"]
    pools[1] = pool("worker", sources=["00-worker"])
    pools[2] = pool("worker-hp", sources=["00-worker", "99-worker-hp-generated-kubelet"])
    for p in pools:
        mcs[p["spec"]["configuration"]["name"]] = mc_fact(files=[])
    r = run(tls_raw(pools=pools, machineconfigs=mcs, kubeletconfigs=[kubeletconfig("kc-hp")]))
    step = r["steps"]["2"]
    assert step["status"] == "BLOCK" and "have their own KubeletConfig kc-hp and also inherit pool worker" in step["reasons"][0]["text"]
    assert "custom pools inherit worker configuration" in text(r)


def test_failing_kubeletconfig_blocks_both_kubelet_steps():
    r = run(tls_raw(kubeletconfigs=[kubeletconfig("broken", failure="unknown field")]))
    assert status(r)[1:3] == ["BLOCK", "BLOCK"]
    assert "KubeletConfig broken is failing: Failure unknown field" in reasons(r, "3")


def test_owner_that_cannot_be_read_is_a_failure():
    raw = existing_kc()
    raw["kubeletconfigs"] = []
    r = run(raw)
    assert r["fail"] and "could not read KubeletConfig custom-workers" in text(r)


def test_pdb_that_allows_no_disruption_is_a_risk_except_on_single_node():
    raw = tls_raw(pdbs=[pdb("app", "db", 0, 3)])
    r = run(raw)
    assert status(r)[1:3] == ["RISK", "RISK"] and "app/db" in reasons(r, "2")
    sno = tls_raw(pdbs=[pdb("app", "db", 0, 3)], infrastructure=[infrastructure("None", "SingleReplica")],
                  nodes=[node("sno", ("master", "control-plane", "worker"))],
                  pools=[pool("master", machines=1), pool("worker", machines=0)])
    r = run(sno)
    assert status(r) == ["READY", "SKIP", "READY", "RISK"]
    assert "single-node: the MCO does not drain" in text(r)
    assert "single control-plane node: no API load balancer" in text(r)


# ------------------------------------------------------------------ preflight: step 4
def step4(raw=None, **kw):
    r = run(raw, **kw)
    return r, reasons(r, "4", "RISK")


def test_step_4_ready_only_when_nothing_is_left_to_accept():
    raw = all_done()
    raw["apiserver"] = [apiserver()]
    r, risks = step4(raw)
    assert r["steps"]["4"]["status"] == "READY" and risks == ""


@pytest.mark.parametrize("infra, expect", [
    (infrastructure("AWS"), None),
    (infrastructure("Azure"), "Azure API load balancer uses HTTPS health checks"),
    (infrastructure("GCP"), "GCP API load balancer uses HTTPS health checks"),
    (infrastructure("VSphere"), None),
    (infrastructure("BareMetal", lb="UserManaged"), "user-managed API load balancer"),
    (infrastructure("None"), "external API load balancer"),
])
def test_step_4_load_balancer_risk_by_platform(infra, expect):
    raw = all_done()
    raw.update(apiserver=[apiserver()], infrastructure=[infra])
    r, risks = step4(raw)
    if expect:
        assert expect in risks and r["steps"]["4"]["status"] == "RISK"
    else:
        assert r["steps"]["4"]["status"] == "READY", risks


def test_step_4_lists_the_pools_it_reboots():
    raw = all_done()
    raw["apiserver"] = [apiserver()]
    raw["machineconfigs"]["rendered-worker-0a1b2c"] = mc_fact(files=[["/etc/kubernetes/manifests/criometricsproxy.yaml", "TLS12"]])
    raw["pdbs"] = [pdb("app", "db", 0, 3)]
    r, risks = step4(raw)
    assert r["reboot_pools"] == ["worker"]
    assert "drains and reboots the 2 machines of pool worker" in risks and "criometricsproxy.yaml" in risks
    assert "will stall the drain: app/db" in risks
    assert "pool master: no node file carries a TLS minimum below 1.3" in text(r)


def test_step_4_break_glass_and_backup_checks():
    base = all_done()
    base["apiserver"] = [apiserver()]
    assert "break-glass kubeconfig not found on cp-1" in step4(base, node_facts=dict(GOOD_NODE, recovery=False))[1]
    assert "no etcd backup from the last 24h found locally or on cp-1" in step4(base, node_facts=dict(GOOD_NODE, backup=False))[1]
    r, risks = step4(base, node_facts=dict(GOOD_NODE, backup=False), local_backup="backups/20261223T020000Z")
    assert risks == "" and "verified etcd backup from the last 24h: backups/20261223T020000Z" in text(r)
    _, risks = step4(base, node_facts={"error": "pod did not start"})
    assert "could not be checked on cp-1: pod did not start" in risks and "no etcd backup" in risks
    _, risks = step4(base, node_facts=None, node_checks=False)
    assert "not checked (tls_node_checks=false)" in risks and "no etcd backup from the last 24h found locally." in risks
    _, risks = step4(base, node_facts=None)
    assert "the node check did not run" in risks
    no_cp = copy.deepcopy(base)
    no_cp["nodes"] = [node("cp-1", ("master", "control-plane"), ready=False), node("w-1")]
    assert "no Ready control-plane node" in step4(no_cp)[1]


def test_step_4_gitops_manager_is_a_risk():
    raw = all_done()
    raw["apiserver"] = [apiserver(managers=("openshift-gitops-application-controller",))]
    assert "APIServer cluster is managed by" in step4(raw)[1]


# ------------------------------------------------------------------ preflight: dry runs
def test_field_manager_conflict_blocks_with_the_ownership_code():
    answers = [{"step": s, "ok": s != "4", "msg": 'Failed to apply object: {"reason":"Conflict","code":409}'}
               for s in tls.STEPS]
    step = run(dry_runs=answers)["steps"]["4"]
    assert step["status"] == "BLOCK"
    assert [x["code"] for x in step["reasons"] if x["level"] == "BLOCK"] == ["ownership"]
    assert "tls_take_ownership=true" in step["reasons"][-1]["text"]


def test_rejected_dry_run_blocks():
    step = run(dry_ok=False)["steps"]["1"]
    assert step["status"] == "BLOCK" and step["reasons"][-1]["code"] is None
    assert "dry run failed" in step["reasons"][-1]["text"]


def test_dry_run_that_did_not_run_blocks():
    r = run(dry_runs=[{"step": "1", "ok": True, "msg": ""}])
    assert status(r) == ["READY", "BLOCK", "BLOCK", "BLOCK"]
    assert "dry run did not run" in reasons(r, "2")


def test_first_pass_is_marked_incomplete():
    first = tls.preflight(tls_raw(), PARAMS)
    assert first["complete"] is False
    req = tls.preflight_requests(tls_raw(), PARAMS)
    assert req["node"] == "cp-1" and req["image"].startswith("quay.example.com/") and len(req["dry_runs"]) == 4
    assert tls.preflight_requests(tls_raw(tools=[]), PARAMS)["image"] is None


def test_dry_run_answers_from_registered_results():
    ok = {"item": {"step": "1"}, "result": {"kind": "IngressController"}, "failed": False}
    rejected = {"item": {"step": "4"}, "msg": "Failed to apply object: conflict", "failed": False}
    errored = {"item": {"step": "2"}, "failed": True, "msg": "boom", "result": {}}
    assert tls.dry_run_answers([ok, rejected], [errored]) == [
        {"step": "1", "ok": True, "msg": ""}, {"step": "4", "ok": False, "msg": "Failed to apply object: conflict"},
        {"step": "2", "ok": False, "msg": "boom"}]
    assert tls.dry_run_answers(None, None) == []


# ------------------------------------------------------ break-glass access
def test_step4_passes_break_glass_access_when_ssh_works_on_every_control_plane_node():
    r = run()
    assert r["break_glass"] == "ssh" and "break-glass access: SSH from here works on all 3" in "\n".join(r["lines"])
    assert "break-glass access" not in reasons(r, "4")


def test_step4_is_blocked_when_ssh_fails_and_the_other_steps_are_not():
    r = run(ssh=BAD_SSH)
    assert r["break_glass"] == "failed" and status(r)[:3] == ["READY", "READY", "READY"] and status(r)[3] == "BLOCK"
    text = reasons(r, "4", "BLOCK")
    assert "passed on 1 of 3" in text and "cp-b: the node did not accept your SSH key" in text
    assert "just ssh-verify" in text and "tls_break_glass_access=console" in text
    assert [x["code"] for x in r["steps"]["4"]["reasons"] if x["level"] == "BLOCK"] == ["break_glass"]
    assert not r["fail"]                                         # the other steps may still run


def test_step4_says_when_the_nodes_accept_no_ssh_key_at_all():
    text = "\n".join(run(ssh=dict(BAD_SSH, accepted_keys=0))["lines"])
    assert "accept no SSH key at all" in text
    for count in (None, 2):
        assert "accept no SSH key at all" not in "\n".join(run(ssh=dict(BAD_SSH, accepted_keys=count))["lines"])
    assert "accept no SSH key at all" not in "\n".join(run(ssh=BAD_SSH)["lines"])


def test_step4_break_glass_access_not_checked_is_said_and_never_counts_as_checked():
    r = run(ssh=None)
    assert r["break_glass"] == "unchecked" and "not checked in this run" in "\n".join(r["lines"])
    assert tls.preflight(tls_raw(), PARAMS)["break_glass"] == "unchecked"
    assert run(ssh={})["break_glass"] == "failed"                # an empty answer is a failed check, not a pass


def test_console_access_is_a_stated_risk_and_is_not_checked():
    params = dict(PARAMS, break_glass_access="console")
    r = run(params=params, ssh=BAD_SSH)
    assert r["break_glass"] == "console" and status(r)[3] == "RISK"
    assert "you stated console access" in reasons(r, "4", "RISK") and "BLOCK" not in str(r["steps"]["4"])


def test_break_glass_access_is_not_needed_when_step4_is_done():
    r = run(all_done(), ssh=BAD_SSH)
    assert r["break_glass"] == "not needed" and status(r)[3] == "DONE"


def test_break_glass_access_setting_is_checked():
    r = run(params=dict(PARAMS, break_glass_access="none"))
    assert r["fail"] and "tls_break_glass_access must be ssh or console" in "\n".join(r["lines"])


def test_requests_ask_for_the_ssh_check_only_while_step4_is_open():
    assert tls.preflight_requests(tls_raw(), PARAMS)["ssh"] is True
    assert tls.preflight_requests(all_done(), PARAMS)["ssh"] is False
    hosted = tls_raw(infrastructure=[infrastructure(topology="External")], nodes=[node("w1", ("worker",))])
    assert tls.preflight_requests(hosted, PARAMS)["ssh"] is False


# --------------------------------------------------------------- image pulls
def reboots():
    """A cluster where Step 4 also drains: a node file follows the profile."""
    raw = tls_raw()
    files = [["/etc/kubernetes/kubelet.conf", "TLS12"]]
    raw["machineconfigs"].update({"rendered-master-0a1b2c": mc_fact(files=files),
                                  "rendered-worker-0a1b2c": mc_fact(files=files)})
    return raw


def test_pods_failing_pulls_reads_containers_and_init_containers():
    pods = [pod("b", "init", init_waiting="ImagePullBackOff"), pod("a", "main", waiting="ErrImagePull"),
            pod("c", "creating", waiting="ContainerCreating"), pod("d", "running")]
    assert tls.pods_failing_pulls(pods) == ["a/main", "b/init"]
    assert tls.pods_failing_pulls(None) == [] and tls.pods_failing_pulls([{"metadata": {"name": "x"}}]) == []


def test_release_image_is_never_passed_on_when_it_is_not_an_image_reference():
    image = "quay.example.com/release@sha256:" + "1" * 64
    assert tls.release_image({"status": {"desired": {"image": image}}}) == image
    for bad in ("", None, 5, "quay.example.com/r; rm -rf /", 'x" $(id)', "a b", "-x", "x'y", "x`id`"):
        assert tls.release_image({"status": {"desired": {"image": bad}}}) == ""
    assert tls.release_image({}) == ""


def test_pull_test_is_requested_only_where_a_drain_moves_pods():
    assert tls.preflight_requests(tls_raw(), PARAMS)["release_image"].startswith("quay.example.com/release@sha256:")
    assert tls.preflight_requests(tls_raw(), dict(PARAMS, image_pull_check=False))["release_image"] == ""
    sno = tls_raw(infrastructure=[infrastructure("None", "SingleReplica")],
                  nodes=[node("sno", ("master", "control-plane", "worker"))],
                  pools=[pool("master", machines=1), pool("worker", machines=0)])
    assert tls.preflight_requests(sno, PARAMS)["release_image"] == ""


def test_a_node_that_reaches_the_registry_passes():
    r = run(reboots())
    assert "PASS   cp-1 reached the registry of the release image" in text(r)
    assert "PASS   no pending pod is failing to pull its image" in text(r)
    assert status(r) == ["READY", "READY", "READY", "RISK"]


def test_a_node_that_cannot_reach_the_registry_blocks_every_draining_step():
    r = run(reboots(), node_facts=NO_PULL)
    assert status(r) == ["READY", "BLOCK", "BLOCK", "BLOCK"]
    for s in ("2", "3", "4"):
        block = [x for x in r["steps"][s]["reasons"] if x["level"] == "BLOCK"]
        assert [x["code"] for x in block] == ["image_pull"]
        assert "lookup quay.example.com: i/o timeout" in block[0]["text"] and "tls_image_pull_check=false" in block[0]["text"]
    assert "BLOCK  Steps 2, 3, 4: cp-1 could not reach the registry" in text(r)
    assert not r["fail"]


def test_step4_without_a_reboot_is_not_blocked_by_a_failed_pull_test():
    r = run(node_facts=NO_PULL)
    assert r["reboot_pools"] == [] and status(r) == ["READY", "BLOCK", "BLOCK", "RISK"]
    assert "image" not in reasons(r, "4")
    assert "BLOCK  Steps 2, 3: cp-1 could not reach" in text(r)


def test_a_failed_pull_test_is_not_overridden_by_accepting_risks():
    pf = run(reboots(), node_facts=NO_PULL)
    for s in ("2", "3", "4"):
        g = tls.gate(s, pf, accept_risks=True)
        assert g["action"] == "refuse" and "could not reach the registry" in "\n".join(g["lines"])
    assert tls.gate("1", pf)["action"] == "apply"


def test_pull_test_switched_off_warns_and_blocks_nothing():
    r = run(reboots(), params=dict(PARAMS, image_pull_check=False), node_facts=NO_PULL)
    assert status(r) == ["READY", "READY", "READY", "RISK"]
    assert "WARN   pull test from a node: skipped (tls_image_pull_check=false)" in text(r)


@pytest.mark.parametrize("facts,node_checks", [(None, True), ({"error": "pod did not start"}, True),
                                               (dict(GOOD_NODE, pull=None), True), (GOOD_NODE, False)])
def test_pull_test_that_did_not_run_is_said_and_never_a_pass(facts, node_checks):
    r = run(reboots(), node_facts=facts, node_checks=node_checks)
    assert "WARN   pull test from a node: did not run" in text(r)
    assert "reached the registry" not in text(r)
    assert status(r)[1:3] == ["READY", "READY"]


def test_pods_that_cannot_pull_now_are_a_risk_on_every_draining_step():
    raw = reboots()
    raw["pods_pending"] = [pod("app", "web-%d" % i, waiting="ImagePullBackOff") for i in range(7)]
    r = run(raw)
    assert status(r) == ["READY", "RISK", "RISK", "RISK"]
    assert "7 pods cannot pull an image now: app/web-0, app/web-1, app/web-2, app/web-3, app/web-4 (and 2 more)" \
        in reasons(r, "2", "RISK")
    assert tls.gate("2", r)["action"] == "refuse" and tls.gate("2", r, accept_risks=True)["action"] == "apply"
    raw["pods_pending"] = [pod("app", "web", waiting="ImagePullBackOff")]
    assert "1 pod cannot pull an image now: app/web." in reasons(run(raw), "3", "RISK")


def test_finished_steps_and_single_node_get_no_image_pull_verdict():
    raw = all_done()
    raw["pods_pending"] = [pod("app", "web", waiting="ImagePullBackOff")]
    r = run(raw, node_facts=NO_PULL)
    assert status(r) == ["DONE"] * 4 and "no open step drains a node" in text(r)
    sno = tls_raw(infrastructure=[infrastructure("None", "SingleReplica")],
                  nodes=[node("sno", ("master", "control-plane", "worker"))],
                  pools=[pool("master", machines=1), pool("worker", machines=0)],
                  pods_pending=[pod("app", "web", waiting="ImagePullBackOff")])
    r = run(sno, node_facts=NO_PULL)
    assert "Image pulls" not in text(r) and status(r) == ["READY", "SKIP", "READY", "RISK"]
