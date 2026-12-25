"""The filters the roles call."""
import base64
import json

import pytest
from conftest import CLUSTER_ID, PARAMS, pool, raw, tls_raw

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.filter import access_check, etcd_backup, tls


def test_filters_are_registered():
    names = (set(etcd_backup.FilterModule().filters()) | set(access_check.FilterModule().filters())
             | set(tls.FilterModule().filters()))
    assert names == {"etcd_backup_plan", "etcd_backup_space", "etcd_backup_sums", "etcd_backup_command",
                     "access_check_line", "access_check_login_problem", "tls_machineconfig_names", "tls_raw", "tls_preflight_requests",
                     "tls_preflight", "tls_node_facts", "tls_recent_backup", "tls_dry_run_answers", "tls_gate",
                     "tls_change", "tls_step_object", "tls_backup_state", "tls_object_unchanged", "tls_wait_seconds",
                     "tls_saved_backups", "tls_latest_backup", "tls_rollback_plan", "tls_rollback_check",
                     "tls_break_glass", "tls_handshake_command", "tls_step_targets", "tls_verify_targets",
                     "tls_handshake_report", "tls_test_node", "tls_tools_image", "tls_step_name"}


def test_space_filter_reads_node_output():
    f = etcd_backup.FilterModule().filters()["etcd_backup_space"]
    assert f("104857600\n%d\n" % (10 << 30)) is None
    assert "not enough free space" in f("104857600\n1024\n")
    assert "could not read" in f("")


def test_plan_filter_treats_empty_node_as_automatic():
    f = etcd_backup.FilterModule().filters()["etcd_backup_plan"]
    assert f(raw(), "", False)["node"] == "cp-1"


def test_access_line_shows_the_can_i_command():
    line = access_check.access_check_line({"verb": "create", "group": "", "resource": "pods", "subresource": "exec",
                                           "why": "Run cluster-backup.sh"})
    assert "check: oc auth can-i create pods/exec" in line


TLS = tls.FilterModule().filters()


def read(key, resources, api_found=True, failed=False):
    r = {"item": {"key": key}, "api_found": api_found, "failed": failed}
    if not failed:
        r["resources"] = resources
    return r


def test_tls_raw_keeps_reads_by_key_and_reduces_machineconfigs():
    owned = {"metadata": {"name": "99-worker-generated-kubelet",
                          "ownerReferences": [{"kind": "KubeletConfig", "name": "kc"}]}}
    out = TLS["tls_raw"]([read("pools", [pool("worker")]), read("ns_backplane", [{"metadata": {"name": "x"}}]),
                          read("ns_azure", []), read("routes", [], api_found=False)],
                         [{"item": "99-worker-generated-kubelet", "resources": [owned], "api_found": True}])
    assert out["pools"][0]["metadata"]["name"] == "worker"
    assert out["managed_namespaces"] == [{"metadata": {"name": "x"}}]
    assert out["missing_apis"] == ["routes"]
    assert out["machineconfigs"] == {"99-worker-generated-kubelet": {"owner": "kc", "files": None, "error": None}}
    assert TLS["tls_machineconfig_names"]([read("nodes", []), read("pools", [pool("worker")])]) == [
        "00-worker", "01-worker-kubelet", "rendered-worker-0a1b2c"]


def test_tls_raw_refuses_a_failed_read():
    with pytest.raises(AnsibleFilterError, match="the read of nodes failed"):
        TLS["tls_raw"]([read("nodes", [], failed=True)], [])
    with pytest.raises(AnsibleFilterError, match="the read of MachineConfig 00-worker failed"):
        TLS["tls_raw"]([], [{"item": "00-worker", "failed": True}])


def test_tls_preflight_filter_treats_empty_values_as_absent():
    out = TLS["tls_preflight"](tls_raw(), PARAMS, {}, [], "", False)
    assert out["complete"] and "not checked (tls_node_checks=false)" in "\n".join(out["lines"])
    assert out["break_glass"] == "unchecked"
    assert TLS["tls_preflight"](tls_raw(), PARAMS, {}, [], "", False, {})["break_glass"] == "unchecked"
    assert TLS["tls_preflight"](tls_raw(), PARAMS, {}, [], "", False, {"ok": True, "total": 3})["break_glass"] == "ssh"


def test_tls_recent_backup_filter_reads_slurped_metadata():
    meta = {"run": "20261223T020000Z", "cluster": {"id": CLUSTER_ID}, "sha256": {"snapshot_1.db": "a" * 64}}
    slurped = [{"source": "/b/20261223T020000Z/backup.json", "content": base64.b64encode(json.dumps(meta).encode())},
               {"source": "/b/broken/backup.json", "content": base64.b64encode(b"not json")}]
    files = ["/b/20261223T020000Z/backup.json", "/b/20261223T020000Z/snapshot_1.db"]
    assert TLS["tls_recent_backup"](slurped, files, CLUSTER_ID, 1798000000) == "/b/20261223T020000Z"
    assert TLS["tls_recent_backup"](slurped, [], CLUSTER_ID, 1798000000) is None


def test_tls_saved_backups_filter_pairs_states_with_applied_markers():
    def slurped(path, content):
        return {"source": path, "content": base64.b64encode(content)}
    state = json.dumps({"step": "1", "cluster_id": CLUSTER_ID}).encode()
    out = TLS["tls_saved_backups"]([slurped("/t/a-step1/state.json", state), slurped("/t/b-step1/state.json", state),
                                    slurped("/t/c-step1/state.json", b"{broken"), slurped("/t/d-step1/state.json", b"[]")],
                                   ["/t/a-step1/applied"])
    assert [(b["path"], b["applied"]) for b in out] == [("/t/a-step1", True), ("/t/b-step1", False)]
    assert TLS["tls_latest_backup"](out, "1", CLUSTER_ID) == "/t/a-step1"


def test_tls_change_filter_reads_the_registered_loop():
    pf = TLS["tls_preflight"](tls_raw(), PARAMS, {"recovery": True, "backup": True, "openssl": "3.5.8"},
                              [{"step": s, "ok": True, "msg": ""} for s in "1234"], "", True)
    gate = TLS["tls_gate"](pf, 2)
    reads = [read("target", []), read("pools", tls_raw()["pools"]), read("kubeapiserver", tls_raw()["kubeapiserver"]),
             read("ingresscontroller", tls_raw()["ingresscontrollers"])]
    change = TLS["tls_change"](pf, gate, PARAMS, reads, "")
    assert change["pools"] == ["worker"] and change["problems"] == []
    with pytest.raises(AnsibleFilterError, match="the read of pools failed"):
        TLS["tls_change"](pf, gate, PARAMS, [read("target", []), read("pools", [], failed=True)], "")
    assert TLS["tls_wait_seconds"](2, "pool", 0) == 6000 and TLS["tls_test_node"]([]) == ""


@pytest.mark.parametrize("msg, expect", [
    ('Failed to create object: {"kind":"Status","message":"Unauthorized","reason":"Unauthorized","code":401}',
     "not logged in to the cluster, or the login has expired (401 Unauthorized)"),
    ("Exception '401\nReason: Unauthorized\nHTTP response headers: HTTPHeaderDict({'Audit-Id': 'x'})", "401 Unauthorized"),
    ("Could not create API client: Invalid kube-config file. No configuration found.", "No cluster login was found"),
    ("HTTPSConnectionPool(host='api.example.com', port=6443): Max retries exceeded", "did not answer"),
    ("[Errno 61] Connection refused", "did not answer"),
    ("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate", "could not be verified"),
    ('Failed to create object: {"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"selfsubjectreviews.authentication.k8s.io is forbidden: User \\"system:anonymous\\" cannot create resource \\"selfsubjectreviews\\" in API group \\"authentication.k8s.io\\" at the cluster scope","reason":"Forbidden","code":403}',
     "not logged in to the cluster: the login holds no token"),
    ('Failed to create object: {"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"the server is currently unable to handle the request","reason":"ServiceUnavailable","code":503}',
     "cannot be used: the server is currently unable to handle the request."),
    ("something new happened.", "cannot be used: something new happened."),
    (None, "cannot be used: no response."),
])
def test_login_problem_is_one_sentence_without_a_traceback(msg, expect):
    from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.filter import access_check
    text = access_check.access_check_login_problem({"msg": msg} if msg else None)
    assert expect in text and "\n" not in text and "HTTPHeaderDict" not in text and '"kind"' not in text and "Traceback" not in text
    assert len(text) < 360


# What kubernetes.core prints when the module itself crashes on an API
# answer. Seen in AAP 2.7 (kubernetes client 29) with a rejected token: the
# registered result says only "MODULE FAILURE" and the cause is in stderr.
CRASH_401 = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/kubernetes/dynamic/client.py", line 270, in request
    api_response = self.client.call_api(
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/api_client.py", line 401, in call_api
    return self.__call_api(resource_path, method,
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/rest.py", line 238, in request
    raise ApiException(http_resp=r)
kubernetes.client.exceptions.ApiException: (401)
Reason: Unauthorized
HTTP response headers: HTTPHeaderDict({'Audit-Id': 'x', 'Content-Type': 'application/json'})
HTTP response body: b'{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}\\n'
"""
CRASH_OTHER = """Traceback (most recent call last):
  File "/usr/local/lib/python3.12/site-packages/kubernetes/client/api_client.py", line 401, in call_api
    return self.__call_api(resource_path, method,
ValueError: something broke in the client
"""


@pytest.mark.parametrize("result, expect, absent", [
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "module_stderr": CRASH_401, "rc": 1},
     "You are not logged in to the cluster, or the login has expired (401 Unauthorized).", "MODULE FAILURE"),
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "exception": CRASH_401.replace("(401)", "(403)").replace("Unauthorized", "Forbidden")},
     "The cluster API cannot be used: 403 Reason: Forbidden.", "MODULE FAILURE"),
    # A line number 401 in a traceback is not a 401 from the API.
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error", "module_stderr": CRASH_OTHER},
     "The cluster API cannot be used: ValueError: something broke in the client.", "401 Unauthorized"),
    ({"msg": "MODULE FAILURE\nSee stdout/stderr for the exact error"},
     "The cluster API cannot be used: the module failed and printed nothing.", "MODULE FAILURE"),
])
def test_a_crashed_module_is_explained_by_its_cause_not_by_module_failure(result, expect, absent):
    text = access_check.access_check_login_problem(result)
    assert text == expect
    assert absent not in text and "Traceback" not in text and "HTTPHeaderDict" not in text and "\n" not in text
