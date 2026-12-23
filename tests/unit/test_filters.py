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
                     "access_check_line", "tls_machineconfig_names", "tls_raw", "tls_preflight_requests",
                     "tls_preflight", "tls_node_facts", "tls_recent_backup", "tls_dry_run_answers"}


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


def test_tls_recent_backup_filter_reads_slurped_metadata():
    meta = {"run": "20261223T020000Z", "cluster": {"id": CLUSTER_ID}, "sha256": {"snapshot_1.db": "a" * 64}}
    slurped = [{"source": "/b/20261223T020000Z/backup.json", "content": base64.b64encode(json.dumps(meta).encode())},
               {"source": "/b/broken/backup.json", "content": base64.b64encode(b"not json")}]
    files = ["/b/20261223T020000Z/backup.json", "/b/20261223T020000Z/snapshot_1.db"]
    assert TLS["tls_recent_backup"](slurped, files, CLUSTER_ID, 1798000000) == "/b/20261223T020000Z"
    assert TLS["tls_recent_backup"](slurped, [], CLUSTER_ID, 1798000000) is None
