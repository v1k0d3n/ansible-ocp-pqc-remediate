"""Apply, rollback and verify decisions of the tls role, and the rollout
checks the waits use. Ported from the spike's scripts/test-lib.sh where it
had a test."""
import json

import pytest
from conftest import (CLUSTER_ID, PARAMS, apiserver, co, cond, infrastructure, ingresscontroller, kubeletconfig,
                      node, pod, pool, route, static_operator, tls_raw)
from test_tls import BAD_SSH, GOOD_NODE, all_done, existing_kc, run

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.module_utils import tls_state
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import tls

CUSTOM = {"type": "Custom", "custom": {"ciphers": ["ECDHE-RSA-AES128-GCM-SHA256"], "minTLSVersion": "VersionTLS12"}}
MODERN = {"type": "Modern", "modern": {}}


def gate(step, pf=None, **kw):
    return tls.gate(step, pf if pf is not None else run(), **kw)


# ------------------------------------------------------------------ gate
def test_ready_step_may_run():
    g = gate(1)
    assert (g["action"], g["mode"]) == ("apply", "ssa") and g["lines"][-1] == "Step 1 may run."


def test_done_and_skipped_steps_do_nothing():
    assert gate(4, run(all_done()))["action"] == "nothing"
    assert gate(2, run(tls_raw(pools=[pool("master"), pool("worker", machines=0)])))["action"] == "nothing"


def test_step4_never_runs_without_break_glass_access():
    for ssh in (BAD_SSH, None, {}):
        for options in ({}, {"accept_risks": True}, {"accept_risks": True, "take_ownership": True}):
            g = gate(4, run(ssh=ssh), **options)
            assert g["action"] == "refuse" and "break-glass access" in g["lines"][1], (ssh, options)
    assert "cp-b: the node did not accept your SSH key" in "\n".join(gate(4, run(ssh=BAD_SSH), accept_risks=True)["lines"])
    assert "was not checked" in "\n".join(gate(4, run(ssh=None), accept_risks=True)["lines"])
    old = run()
    del old["break_glass"]                                       # a result without the answer is not a pass
    assert gate(4, old, accept_risks=True)["action"] == "refuse"
    for step in (1, 2, 3):                                       # the other steps undo through the API
        assert gate(step, run(ssh=BAD_SSH), accept_risks=True)["action"] == "apply"
        assert gate(step, run(ssh=None), accept_risks=True)["action"] == "apply"


def test_step4_with_stated_console_access_needs_the_risk_accepted():
    pf = run(params=dict(PARAMS, break_glass_access="console"), ssh=None)
    assert gate(4, pf)["action"] == "refuse"
    g = gate(4, pf, accept_risks=True)
    assert g["action"] == "apply" and "you stated console access" in "\n".join(g["lines"])


def test_risk_step_needs_acceptance():
    refused = gate(4)
    assert refused["action"] == "refuse" and "tls_accept_risks=true" in refused["lines"][1]
    assert any("Step 2 is not done" in line for line in refused["lines"])
    accepted = gate(4, accept_risks=True)
    assert accepted["action"] == "apply" and "Accepted risks:" in accepted["lines"]


def test_options_for_blocked_steps_are_refused_on_a_step_that_is_not_blocked():
    assert gate(2, patch_existing="custom-workers")["action"] == "refuse"
    assert gate(1, take_ownership=True)["action"] == "refuse"


def test_blocked_step_is_refused_with_its_reasons():
    g = gate(2, run(tls_raw(pools=[pool("master"), pool("worker", paused=True)])), accept_risks=True)
    assert g["action"] == "refuse" and any("is paused" in line for line in g["lines"])


def test_existing_kubeletconfig_runs_only_with_the_name_the_preflight_found():
    pf = run(existing_kc())
    assert gate(2, pf)["action"] == "refuse"
    wrong = gate(2, pf, patch_existing="other")
    assert wrong["action"] == "refuse" and "does not match" in wrong["lines"][-1]
    assert gate(2, pf, patch_existing="custom-workers", take_ownership=True)["action"] == "refuse"
    ok = gate(2, pf, patch_existing="custom-workers")
    assert (ok["action"], ok["mode"]) == ("apply", "patch")


def test_existing_kubeletconfig_with_a_second_block_is_refused():
    pf = run(existing_kc(), dry_ok=False)
    assert gate(2, pf, patch_existing="custom-workers")["action"] == "refuse"


def test_existing_kubeletconfig_managed_by_gitops_also_needs_acceptance():
    pf = run(existing_kc(managers=("argocd-controller",)))
    assert gate(2, pf, patch_existing="custom-workers")["action"] == "refuse"
    assert gate(2, pf, patch_existing="custom-workers", accept_risks=True)["action"] == "apply"


def conflict():
    answers = [{"step": s, "ok": s != "1", "msg": "Apply failed with 1 conflict: conflict with kubectl-edit"}
               for s in tls.STEPS]
    return run(dry_runs=answers)


def test_field_conflict_runs_only_with_take_ownership():
    pf = conflict()
    assert gate(1, pf)["action"] == "refuse"
    assert gate(1, pf, patch_existing="x")["action"] == "refuse"
    g = gate(1, pf, take_ownership=True)
    assert (g["action"], g["mode"]) == ("apply", "ssa")


def test_failed_or_incomplete_preflight_never_runs():
    failed = run(tls_raw(clusteroperators=[co("etcd", degraded=True)]))
    for options in ({}, {"accept_risks": True}, {"take_ownership": True}):
        assert gate(1, failed, **options)["action"] == "refuse"
    first_pass = tls.preflight(tls_raw(), PARAMS)
    assert gate(1, first_pass)["action"] == "refuse"
    with pytest.raises(ValueError):
        gate(5)


# ------------------------------------------------------------------ change plan
def plan(step, raw=None, current=None, pf=None, **kw):
    raw = raw if raw is not None else tls_raw()
    pf = pf if pf is not None else run(raw)
    g = tls.gate(step, pf, accept_risks=True, patch_existing=kw.get("patch_existing", ""))
    return tls.change_plan(step, pf, g, PARAMS, current if current is not None else [], raw["pools"],
                           raw["kubeapiserver"][0] if raw["kubeapiserver"] else None, raw["ingresscontrollers"][0],
                           kw.get("patch_existing", ""))


def test_step_1_plan_records_the_previous_state():
    p = plan(1, current=[ingresscontroller()])
    assert p["object"] == {"api_version": "operator.openshift.io/v1", "kind": "IngressController", "name": "default",
                           "namespace": "openshift-ingress-operator"}
    assert p["existed"] and p["prev_profile"] is None and p["prev_ingress_min"] == "VersionTLS12"
    assert p["problems"] == [] and p["mode"] == "ssa"
    assert "Set tlsSecurityProfile Modern on IngressController default. No other field changes." in p["lines"]
    custom = ingresscontroller()
    custom["spec"]["tlsSecurityProfile"] = CUSTOM
    assert plan(1, current=[custom])["prev_profile"] == CUSTOM


def test_step_1_and_4_need_the_object_to_exist():
    assert plan(1)["problems"] == ["IngressController default does not exist"]
    assert plan(4)["problems"] == ["APIServer cluster does not exist"]


def test_each_step_names_its_own_rollback_command():
    assert [tls.step_name(s) for s in tls.STEPS] == ["ingress", "kubelet-worker", "kubelet-master", "api"]
    assert plan(1, current=[ingresscontroller()])["lines"][-1].startswith("Undo: just tls-ingress-rollback ")
    assert plan(2)["lines"][-1].startswith("Undo: just tls-kubelet-worker-rollback ")
    with pytest.raises(ValueError):
        tls.step_name("0")


def test_step_2_plan_creates_a_kubeletconfig_and_knows_its_pools():
    p = plan(2)
    assert not p["existed"] and p["pools"] == ["worker"] and p["machines"] == 2
    assert p["rendered_before"] == {"worker": "rendered-worker-0a1b2c"}
    assert "Create KubeletConfig tls13-prep-worker with tlsSecurityProfile Modern for pool worker." in p["lines"]
    assert p["definition"]["spec"]["tlsSecurityProfile"] == MODERN


def test_step_2_plan_refuses_without_machines():
    raw = tls_raw()
    pf = run(raw)
    raw["pools"][1]["status"]["machineCount"] = 0     # the pool emptied after the preflight
    p = plan(2, raw=raw, pf=pf)
    assert "no pool with machines to update" in p["problems"][0]


def test_patch_plan_targets_the_existing_kubeletconfig():
    raw = existing_kc()
    p = plan(2, raw=raw, current=[kubeletconfig("custom-workers")], patch_existing="custom-workers")
    assert p["mode"] == "patch" and p["object"]["name"] == "custom-workers" and p["existed"]
    assert p["patch"] == [{"op": "add", "path": "/spec/tlsSecurityProfile", "value": MODERN}]
    assert plan(2, raw=raw, patch_existing="custom-workers")["problems"] == ["KubeletConfig custom-workers does not exist"]


def test_step_4_plan_knows_the_reboots_and_the_revision():
    raw = all_done()
    raw["apiserver"] = [apiserver()]
    raw["machineconfigs"]["rendered-worker-0a1b2c"]["files"] = [["/etc/kubernetes/kubelet.conf", "TLS12"]]
    p = plan(4, raw=raw, current=[apiserver()])
    assert p["reboot_pools"] == ["worker"] and p["rendered_before"] == {"worker": "rendered-worker-0a1b2c"}
    assert p["kas_revision_before"] == 10 and p["prev_kas_min"] == "VersionTLS12" and p["machines"] == 5
    assert "Pools that will reboot: worker" in p["lines"]
    raw["kubeapiserver"] = []
    assert "could not read the kube-apiserver revision" in plan(4, raw=raw, current=[apiserver()], pf=run(all_done()))["problems"]


def test_backup_state_survives_json():
    p = plan(1, current=[dict(ingresscontroller(), spec={"tlsSecurityProfile": CUSTOM})])
    state = tls.backup_state(p, CLUSTER_ID, "2026-12-23T00:00:00Z")
    assert json.loads(json.dumps(state)) == state
    assert state["prev_profile"] == CUSTOM and state["version"] == 1 and state["object"]["name"] == "default"


def test_object_unchanged_after_a_failed_request():
    created = plan(2)
    assert tls.object_unchanged(created, [])
    assert not tls.object_unchanged(created, [kubeletconfig("tls13-prep-worker", "Modern")])
    patched = plan(1, current=[ingresscontroller()])
    assert tls.object_unchanged(patched, [ingresscontroller()])
    assert not tls.object_unchanged(patched, [ingresscontroller(profile="Modern")])
    assert not tls.object_unchanged(patched, [])


def test_wait_limits():
    assert tls.wait_seconds("pool", 2) == (60 + 40) * 60
    assert tls.wait_seconds("control_plane", 5) == (90 + 100) * 60
    assert tls.wait_seconds("pool", 2, 45) == 45 * 60
    assert tls.wait_seconds("pool", 2, "0") == (60 + 40) * 60


# ------------------------------------------------------------------ rollback
def saved(step, cluster=CLUSTER_ID, applied=True, name=None):
    return {"path": name or "tls-backups/20260101T000000Z-step%s" % step, "applied": applied,
            "state": {"step": str(step), "cluster_id": cluster}}


def test_latest_backup_is_the_newest_applied_one_of_this_cluster():
    backups = [saved(4, name="b/20260101T000000Z-step4"), saved(4, "cluster-b", name="b/20260102T000000Z-step4"),
               saved(4, applied=False, name="b/20260103T000000Z-step4"), saved(1, name="b/20260104T000000Z-step1")]
    assert tls.latest_backup(backups, 4, CLUSTER_ID) == "b/20260101T000000Z-step4"
    assert tls.latest_backup(backups, "4", "cluster-b") == "b/20260102T000000Z-step4"
    assert tls.latest_backup(backups, 4, "cluster-c") is None
    assert tls.latest_backup(backups, 4, None) is None


def state(step, **changes):
    obj = tls.step_object(step, PARAMS)
    s = {"version": 1, "step": str(step), "mode": "ssa", "cluster_id": CLUSTER_ID, "time": "2026-12-23T00:00:00Z",
         "object": obj, "existed": True, "prev_profile": None, "pools": [], "reboot_pools": [],
         "prev_ingress_min": "VersionTLS12", "prev_kas_min": "VersionTLS12"}
    s.update(changes)
    return s


def test_rollback_removes_a_profile_that_was_unset():
    p = tls.rollback_plan(1, state(1), CLUSTER_ID, [ingresscontroller(profile="Modern")])
    assert p["action"] == "patch" and p["patch"] == [{"op": "remove", "path": "/spec/tlsSecurityProfile"}]
    assert p["problems"] == [] and "-> unset (removed)" in p["lines"][0]


def test_rollback_restores_the_exact_previous_profile():
    p = tls.rollback_plan(4, state(4, prev_profile=CUSTOM), CLUSTER_ID, [apiserver("Modern")])
    assert p["patch"] == [{"op": "add", "path": "/spec/tlsSecurityProfile", "value": CUSTOM}]
    assert tls.rollback_check(p, [dict(apiserver(), spec={"tlsSecurityProfile": CUSTOM})]) is None
    assert "expected" in tls.rollback_check(p, [apiserver("Modern")])


def test_rollback_deletes_a_kubeletconfig_the_apply_created():
    s = state(2, existed=False, pools=["worker"])
    p = tls.rollback_plan(2, s, CLUSTER_ID, [kubeletconfig("tls13-prep-worker", "Modern")])
    assert p["action"] == "delete" and p["pools"] == ["worker"] and p["problems"] == []
    assert tls.rollback_check(p, []) is None
    assert "still exists" in tls.rollback_check(p, [kubeletconfig("tls13-prep-worker", "Modern")])
    assert tls.rollback_plan(2, s, CLUSTER_ID, [])["action"] == "nothing"


def rollback_cases():
    """A rollback of each step that changes the cluster: (step, state, current)."""
    return [(1, state(1), [ingresscontroller(profile="Modern")]),
            (2, state(2, existed=False, pools=["worker"]), [kubeletconfig("tls13-prep-worker", "Modern")]),
            (3, state(3, existed=False, pools=["master"]), [kubeletconfig("tls13-prep-master", "Modern")]),
            (4, state(4), [apiserver("Modern")])]


def test_rollback_that_drains_warns_about_pods_that_cannot_pull_and_still_runs():
    stuck = [pod("app", "web-%d" % i, waiting="ImagePullBackOff") for i in range(6)] + [pod("app", "fine")]
    for step, saved, current in rollback_cases():
        quiet = tls.rollback_plan(step, saved, CLUSTER_ID, current, pods_pending=[pod("app", "fine")])
        loud = tls.rollback_plan(step, saved, CLUSTER_ID, current, pods_pending=stuck)
        assert "WARNING" not in "\n".join(quiet["lines"])
        assert loud["action"] == quiet["action"] != "nothing" and loud["problems"] == [] and loud["patch"] == quiet["patch"]
        warned = [x for x in loud["lines"] if x.startswith("WARNING")]
        if step == 1:
            assert warned == []
        else:
            assert len(warned) == 1 and "6 pods cannot pull an image now: app/web-0" in warned[0]
            assert "(and 1 more)" in warned[0] and "not refused" in warned[0]


def test_rollback_says_when_it_could_not_check_image_pulls():
    for step, saved, current in rollback_cases():
        p = tls.rollback_plan(step, saved, CLUSTER_ID, current, pods_pending=None)
        warned = [x for x in p["lines"] if x.startswith("WARNING")]
        assert p["problems"] == [] and p["action"] != "nothing"
        assert (warned == []) if step == 1 else ("could not check whether pods can pull images" in warned[0])


def test_rollback_with_nothing_to_do_gives_no_image_pull_warning():
    stuck = [pod("app", "web", waiting="ImagePullBackOff")]
    p = tls.rollback_plan(4, state(4), CLUSTER_ID, [apiserver()], pods_pending=stuck)
    assert p["action"] == "nothing" and "WARNING" not in "\n".join(p["lines"])
    assert tls.rollback_plan(4, state(4), CLUSTER_ID, [apiserver()], pods_pending=None)["lines"] == p["lines"]


def test_rollback_of_a_patched_kubeletconfig_restores_it():
    s = state(2, mode="patch", existed=True, pools=["worker"], object=tls.step_object(2, PARAMS, "custom-workers"))
    p = tls.rollback_plan(2, s, CLUSTER_ID, [kubeletconfig("custom-workers", "Modern")])
    assert p["action"] == "patch" and p["object"]["name"] == "custom-workers"


def test_rollback_does_nothing_when_already_restored():
    p = tls.rollback_plan(1, state(1), CLUSTER_ID, [ingresscontroller()])
    assert p["action"] == "nothing" and p["lines"] == ["Already at the backed-up state. Nothing to do."]


@pytest.mark.parametrize("step, saved_state, cluster, current, expect", [
    (1, state(4), CLUSTER_ID, [apiserver("Modern")], "the backup is for step 4, not 1"),
    (1, state(1), "other", [ingresscontroller(profile="Modern")], "you are logged in to other"),
    (1, state(1), None, [ingresscontroller(profile="Modern")], "you are logged in to None"),
    (1, state(1), CLUSTER_ID, [], "IngressController default not found"),
    (2, state(2, existed=False, pools=[]), CLUSTER_ID, [kubeletconfig("tls13-prep-worker", "Modern")], "lists no pools"),
    (1, {"step": "1"}, CLUSTER_ID, [], "not one this version wrote"),
])
def test_rollback_refuses_a_backup_it_cannot_trust(step, saved_state, cluster, current, expect):
    p = tls.rollback_plan(step, saved_state, cluster, current)
    assert any(expect in problem for problem in p["problems"]), p["problems"]


def test_rollback_warns_when_the_backup_was_never_applied():
    p = tls.rollback_plan(1, state(1), CLUSTER_ID, [ingresscontroller(profile="Modern")], applied=False)
    assert "not marked applied" in p["lines"][0]


def test_break_glass_text():
    removed = "\n".join(tls.break_glass_text(None, "backup x"))
    assert """oc patch apiserver cluster --type=json -p '[{"op":"remove","path":"/spec/tlsSecurityProfile"}]'""" in removed
    assert "localhost-recovery.kubeconfig" in removed and "Source: backup x" in removed
    restored = "\n".join(tls.break_glass_text(CUSTOM, "backup x"))
    assert '"op":"add"' in restored and '"minTLSVersion":"VersionTLS12"' in restored and "'" + "[{" in restored


# ------------------------------------------------------------------ handshakes
@pytest.mark.parametrize("output, expect", [
    ("CONNECTED\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nRC=0", "accepted"),
    ("error: alert number 40\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nRC=1", "accepted"),   # client-cert failure after TLS 1.2
    ("error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version\nNew, (NONE), Cipher is (NONE)\nRC=1", "rejected"),
    ("BIO_lookup_ex:system lib:Name or service not known\nconnect:errno=0\nRC=1", "unreachable"),
    ("connect:errno=111 Connection refused\nRC=1", "unreachable"),
    ("\nRC=124", "unreachable"),
    ("write:errno=104 Connection reset by peer\nNew, (NONE), Cipher is (NONE)\nRC=1", "unknown"),
    ("\nRC=1", "unknown"),
    ("", "unknown"),
])
def test_classify_tls12(output, expect):
    assert tls.classify_tls12(output) == expect


def test_handshake_command_refuses_anything_but_an_address():
    cmd = tls.handshake_command("console.apps.example.com:443")
    assert cmd.startswith("chroot /host sh -c '") and cmd.count("'") == 2
    assert "-connect console.apps.example.com:443 -tls1_2" in cmd and "X25519MLKEM768" in cmd
    assert "-connect [2001:db8::1]:10250" in tls.handshake_command("[2001:db8::1]:10250")
    for bad in ("host", "host:443; rm -rf /", "$(id):443", "a b:443", "host:port", "", None, "host:443'"):
        with pytest.raises(ValueError):
            tls.handshake_command(bad)


def annotated(name, current, ip, roles=("worker",)):
    n = node(name, roles)
    n["metadata"]["annotations"] = {"machineconfiguration.openshift.io/currentConfig": current}
    n["status"]["addresses"] = [{"type": "Hostname", "address": name}, {"type": "InternalIP", "address": ip}]
    return n


NODES = [annotated("n1", "rendered-worker-hp-0a1b2c", "192.0.2.11"), annotated("n2", "rendered-worker-9f8e7d", "192.0.2.12"),
         annotated("n3", "rendered-master-123abc", "2001:db8::3", ("master", "control-plane"))]


def test_pool_node_matches_the_pool_exactly():
    assert tls.pool_node(NODES, "worker")["metadata"]["name"] == "n2"       # worker is not worker-hp
    assert tls.pool_node(NODES, "worker-hp")["metadata"]["name"] == "n1"
    assert tls.pool_node(NODES, "infra") is None
    assert tls.node_addr(NODES[1], 10250) == "192.0.2.12:10250"
    assert tls.node_addr(NODES[2], 10250) == "[2001:db8::3]:10250"
    assert tls.node_addr(None, 10250) is None


def test_route_host_prefers_spec_then_the_admitted_host():
    canary = route("ns", "canary", "passthrough", [("default", "canary.apps.example.com", True)])
    named = dict(route("ns", "a", "edge", [("default", "other.apps.example.com", True)]), spec={"host": "a.apps.example.com"})
    assert tls.route_host([canary, named], "ns", "canary") == "canary.apps.example.com"
    assert tls.route_host([canary, named], "ns", "a") == "a.apps.example.com"
    assert tls.route_host([canary], "ns", "missing") is None


def test_step_targets():
    infra = dict(infrastructure(), status={"apiServerInternalURI": "https://api-int.cluster.example.com:6443"})
    assert tls.step_targets(1, NODES, [], infra, "console.apps.example.com") == [
        {"name": "ingress", "addr": "console.apps.example.com:443", "step": "1"}]
    assert tls.step_targets(1, NODES, [], infra, None) == []
    assert tls.step_targets(2, NODES, ["worker", "infra"], infra, None) == [
        {"name": "kubelet-worker", "addr": "192.0.2.12:10250", "step": "2"}]
    assert tls.step_targets(4, NODES, [], infra, None) == [
        {"name": "api", "addr": "api-int.cluster.example.com:6443", "step": "4"}]
    assert tls.step_targets(4, NODES, [], infrastructure(), None) == []


def test_verify_targets_cover_every_changed_surface():
    raw = {"nodes": NODES, "routes": tls_raw()["routes"],
           "infrastructure": [dict(infrastructure(), status={"apiServerInternalURI": "https://api-int.cluster.example.com:6443",
                                                              "controlPlaneTopology": "HighlyAvailable"})]}
    names = [t["name"] for t in tls.verify_targets(raw, PARAMS, "oauth.apps.example.com")]
    assert names == ["ingress", "kubelet-worker", "kubelet-master", "api", "oauth", "etcd", "kube-controller-manager",
                     "kube-scheduler"]
    assert [t["name"] for t in tls.verify_targets(raw, PARAMS, "oauth.apps.example.com", "4")] == [
        "api", "oauth", "etcd", "kube-controller-manager", "kube-scheduler"]
    assert [t["name"] for t in tls.verify_targets(raw, PARAMS, None, 1)] == ["ingress"]
    assert [t["name"] for t in tls.verify_targets(raw, PARAMS, None, "3")] == ["kubelet-master"]
    assert len(tls.verify_targets(raw, PARAMS, "oauth.apps.example.com", "")) == 8
    with pytest.raises(ValueError):
        tls.verify_targets(raw, PARAMS, None, "5")
    hosted = dict(raw, infrastructure=[infrastructure("AWS", "External")])
    assert tls.verify_targets(hosted, PARAMS, None, "4") == []
    assert [t["name"] for t in tls.verify_targets(hosted, PARAMS)] == ["ingress", "kubelet-worker"]
    assert tls.test_node(NODES) == "n3" and tls.test_node(NODES[:2]) is None


def executed(name, stdout, failed=False):
    r = {"item": {"name": name, "addr": "x:443", "step": "1"}, "failed": failed}
    if stdout is not None:
        r["stdout"] = stdout
    return r


def test_handshake_report_passes_only_when_every_endpoint_rejects_tls12():
    rejected = "tlsv1 alert protocol version\nNew, (NONE), Cipher is (NONE)\nRC=1\nHYBRID=X25519MLKEM768\n"
    accepted = "New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nRC=0\nHYBRID=-\n"
    good = tls.handshake_report(tls.handshake_results([executed("ingress", rejected)]))
    assert good["ok"] and good["rows"][0]["result"] == "READY (TLS 1.3 only, PQ hybrid)"
    mixed = tls.handshake_report(tls.handshake_results([executed("ingress", rejected), executed("api", accepted)]))
    assert not mixed["ok"] and "ACTION: TLS 1.2 still accepted" in mixed["lines"][2]
    old = tls.handshake_results([executed("a", rejected.replace("HYBRID=X25519MLKEM768", "HYBRID=untested")),
                                 executed("b", rejected.replace("HYBRID=X25519MLKEM768", "HYBRID=-"))])
    assert "not tested" in old[0]["result"] and old[1]["result"] == "TLS 1.3 only, no PQ hybrid yet"
    assert not tls.handshake_report(tls.handshake_results([executed("a", None)]))["ok"]          # exec did not run
    assert not tls.handshake_report(tls.handshake_results([executed("a", rejected, failed=True)]))["ok"]
    assert not tls.handshake_report([])["ok"]                                                    # no results


# ------------------------------------------------------------------ rollout checks (waits)
def router(generation=5, observed=5, replicas=2, current=2, updated=2, available=2, unavailable=None):
    status = {"observedGeneration": observed, "replicas": current, "updatedReplicas": updated, "availableReplicas": available}
    if unavailable is not None:
        status["unavailableReplicas"] = unavailable
    return {"metadata": {"generation": generation}, "spec": {"replicas": replicas}, "status": status}


def router_pod(ready=True, terminating=False):
    meta = {"deletionTimestamp": "2026-01-01T00:00:00Z"} if terminating else {}
    return {"metadata": meta, "status": {"conditions": [cond("Ready", str(ready))]}}


IC13 = ingresscontroller(minimum="VersionTLS13")


@pytest.mark.parametrize("deployment, pods, want, settled", [
    (router(), [router_pod(), router_pod()], "VersionTLS13", True),                       # complete rollout
    (router(current=3), [router_pod(), router_pod(), router_pod(False)], "VersionTLS13", False),   # surge in progress
    (router(), [router_pod(terminating=True), router_pod()], "VersionTLS13", False),      # terminating pod
    (router(unavailable=1), [router_pod(), router_pod()], "VersionTLS13", False),         # unavailable replicas
    (router(generation=6), [router_pod(), router_pod()], "VersionTLS13", False),          # generation not observed
    (router(), [router_pod(), router_pod()], "VersionTLS12", False),                      # wrong minimum
    (router(), [router_pod()], "VersionTLS13", False),                                    # a pod is missing
    (None, [router_pod(), router_pod()], "VersionTLS13", False),                          # unreadable
    (router(), None, "VersionTLS13", False),
])
def test_ingress_rollout(deployment, pods, want, settled):
    v = tls_state.ingress_rollout(IC13, deployment, pods, want)
    assert v["settled"] is settled and v["stop"] is False


def test_ingress_rollout_stops_on_a_degraded_controller():
    degraded = ingresscontroller(minimum="VersionTLS13")
    degraded["status"]["conditions"] = [cond("Degraded", "True")]
    v = tls_state.ingress_rollout(degraded, router(), [router_pod(), router_pod()], "VersionTLS13")
    assert v == {"settled": False, "stop": True, "detail": "IngressController default is Degraded"}
    assert tls_state.ingress_rollout(None, router(), [], "VersionTLS13")["settled"] is False


def test_a_rollout_that_must_stop_is_never_settled():
    assert tls_state.verdict(settled=True, stop=True) == {"settled": False, "stop": True, "detail": ""}
    assert tls_state.verdict(settled=True)["settled"] and not tls_state.verdict()["settled"]


def test_rendered_rollout():
    assert tls_state.rendered_rollout(pool("worker"), "rendered-worker-old")["settled"]
    assert not tls_state.rendered_rollout(pool("worker"), "rendered-worker-0a1b2c")["settled"]
    assert not tls_state.rendered_rollout(None, "x")["settled"]
    failing = tls_state.rendered_rollout(pool("worker"), "rendered-worker-old", kubeletconfig("kc", failure="bad"))
    assert failing["stop"] and not failing["settled"] and "Failure bad" in failing["detail"]


def test_pools_rollout():
    pools = [pool("master"), pool("worker", machines=2)]
    assert tls_state.pools_rollout(pools, ["master", "worker"])["settled"]
    assert tls_state.pools_rollout(pools, [])["stop"]                                     # no pools is a failure
    assert not tls_state.pools_rollout(pools, ["infra"])["settled"]                       # unreadable
    assert not tls_state.pools_rollout(None, ["worker"])["settled"]
    updating = tls_state.pools_rollout([pool("master"), pool("worker", updated=False)], ["master", "worker"])
    assert not updating["settled"] and not updating["stop"] and "pool worker: 0/3 machines updated" in updating["detail"]
    degraded = tls_state.pools_rollout([pool("worker", degraded=True)], ["worker"])
    assert degraded["stop"] and not degraded["settled"]


def test_control_plane_rollouts():
    assert tls_state.kas_min_rollout(static_operator(), "VersionTLS12")["settled"]
    assert not tls_state.kas_min_rollout(static_operator(), "VersionTLS13")["settled"]
    assert not tls_state.kas_min_rollout(None, "VersionTLS13")["settled"]
    ops = {k: static_operator(10) for k, _ in tls_state.STATIC_POD_OPERATORS}
    assert tls_state.static_pods_rollout(ops, 9)["settled"]
    assert not tls_state.static_pods_rollout(ops, 10)["settled"]
    assert not tls_state.static_pods_rollout({}, 9)["settled"]


def test_stable_now():
    pools = [pool("master"), pool("worker")]
    assert tls_state.stable_now([co("etcd")], pools)["settled"]
    assert not tls_state.stable_now([co("etcd", progressing=True)], pools)["settled"]
    assert not tls_state.stable_now([co("etcd")], [pool("worker", updated=False)])["settled"]
    assert not tls_state.stable_now([], pools)["settled"]                                 # a read error is not stable
    assert not tls_state.stable_now([co("etcd")], [])["settled"]
    assert not tls_state.stable_now(None, None)["settled"]
    insights = [co("etcd"), co("insights", degraded=True)]
    assert not tls_state.stable_now(insights, pools)["settled"]
    assert tls_state.stable_now(insights, pools, ["insights"])["settled"]


def test_good_node_fixture_is_what_the_node_check_returns():
    assert tls.parse_node_facts("RECOVERY=yes\nBACKUP=yes\nOPENSSL=3.5.8\nPULL=yes") == GOOD_NODE
