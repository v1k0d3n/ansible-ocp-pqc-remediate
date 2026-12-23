"""etcd_backup decisions: never back up from a cluster in the wrong state,
never accept a partial or altered copy."""
import shlex

import pytest
from conftest import co, cond, node, raw

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup as eb

SUMS = "%s  snapshot_2026-12-23_120000.db\n%s  static_kuberesources_2026-12-23_120000.tar.gz\n" % ("a" * 64, "b" * 64)


def test_healthy_multi_node_cluster_picks_first_control_plane_node():
    p = eb.plan(raw())
    assert p["blockers"] == [] and p["warnings"] == []
    assert p["node"] == "cp-1"  # sorted by name; workers are never chosen
    assert p["image"].startswith("quay.example.com/") and p["env"] == {}
    assert p["cluster"] == {"id": "00000000-0000-0000-0000-000000000000", "version": "4.22.22"}


def test_unrelated_degraded_operator_does_not_block():
    assert eb.plan(raw())["blockers"] == []  # insights is degraded in the fixture


def test_cordoned_and_not_ready_nodes_are_skipped():
    nodes = [node("cp-1", ("master",), unschedulable=True), node("cp-2", ("master",), ready=False),
             node("cp-3", ("control-plane",))]
    p = eb.plan(raw(nodes=nodes))
    assert p["node"] == "cp-3"
    assert any("1 of 3 control-plane nodes are not Ready: cp-2" in w for w in p["warnings"])


def test_cordoned_node_is_used_when_it_is_the_only_ready_one():
    assert eb.plan(raw(nodes=[node("cp-1", ("master",), unschedulable=True)]))["node"] == "cp-1"


@pytest.mark.parametrize("name,expect", [("cp-2", None), ("w-1", "not a control-plane node"),
                                         ("nope", "not a control-plane node")])
def test_requested_node_must_be_a_ready_control_plane_node(name, expect):
    p = eb.plan(raw(), node=name)
    if expect is None:
        assert p["node"] == "cp-2" and p["blockers"] == []
    else:
        assert p["node"] is None and any(expect in b for b in p["blockers"])


def test_requested_node_not_ready_blocks():
    nodes = [node("cp-1", ("master",), ready=False)]
    assert "node cp-1 is not Ready" in eb.plan(raw(nodes=nodes), node="cp-1")["blockers"]


def test_no_ready_control_plane_blocks():
    p = eb.plan(raw(nodes=[node("cp-1", ("master",), ready=False), node("w-1")]))
    assert p["node"] is None and "no control-plane node is Ready" in p["blockers"]


@pytest.mark.parametrize("bad,text", [
    (co("etcd", available=False), "ClusterOperator etcd is not Available"),
    (co("etcd", degraded=True), "ClusterOperator etcd is Degraded"),
    (co("kube-apiserver", degraded=True), "ClusterOperator kube-apiserver is Degraded"),
])
def test_unhealthy_etcd_or_apiserver_blocks(bad, text):
    cos = [c for c in raw()["clusteroperators"] if c["metadata"]["name"] != bad["metadata"]["name"]] + [bad]
    assert any(b.startswith(text) for b in eb.plan(raw(clusteroperators=cos))["blockers"])


def test_missing_operator_blocks():
    p = eb.plan(raw(clusteroperators=[co("kube-apiserver")]))
    assert "ClusterOperator etcd not found" in p["blockers"]


def test_progressing_operator_warns():
    p = eb.plan(raw(clusteroperators=[co("etcd", progressing=True), co("kube-apiserver")]))
    assert p["blockers"] == [] and any("etcd is Progressing" in w for w in p["warnings"])


def test_update_in_progress_blocks_unless_allowed():
    cv = raw()["clusterversion"]
    cv["status"]["conditions"] = [cond("Progressing", "True")]
    assert any("the cluster is updating" in b for b in eb.plan(raw(clusterversion=cv))["blockers"])
    p = eb.plan(raw(clusterversion=cv), allow_progressing=True)
    assert p["blockers"] == [] and any("the cluster is updating" in w for w in p["warnings"])


@pytest.mark.parametrize("reason,blocked", [("EncryptionInProgress", True), ("DecryptionInProgress", True),
                                            ("EncryptionCompleted", False), ("DecryptionCompleted", False)])
def test_backup_waits_for_etcd_encryption_to_settle(reason, blocked):
    ops = [{"kind": "KubeAPIServer", "metadata": {"name": "cluster"},
            "status": {"conditions": [cond("Encrypted", "False", reason=reason)]}}]
    blockers = eb.plan(raw(operators=ops))["blockers"]
    assert any("etcd encryption is changing: KubeAPIServer/cluster (%s)" % reason in b for b in blockers) is blocked


def test_missing_tools_image_blocks():
    assert any("openshift/tools" in b for b in eb.plan(raw(tools={}))["blockers"])


def test_cluster_proxy_is_passed_to_cluster_backup():
    proxy = {"status": {"httpProxy": "http://proxy.example.com:3128", "httpsProxy": "http://proxy.example.com:3128",
                        "noProxy": ".cluster.local,.svc,192.0.2.0/24"}}
    env = eb.plan(raw(proxy=proxy))["env"]
    assert env == {"HTTP_PROXY": "http://proxy.example.com:3128", "HTTPS_PROXY": "http://proxy.example.com:3128",
                   "NO_PROXY": ".cluster.local,.svc,192.0.2.0/24"}
    cmd = eb.backup_command("/home/core/assets/backup/20261223T120000Z", env)
    assert shlex.split(cmd) == ["chroot", "/host", "env", "HTTPS_PROXY=http://proxy.example.com:3128",
                                "HTTP_PROXY=http://proxy.example.com:3128", "NO_PROXY=.cluster.local,.svc,192.0.2.0/24",
                                "/usr/local/bin/cluster-backup.sh", "/home/core/assets/backup/20261223T120000Z"]


def test_command_quotes_hostile_values():
    cmd = eb.backup_command("/home/core/x; rm -rf /", {"NO_PROXY": "$(id)"})
    assert shlex.split(cmd)[-1] == "/home/core/x; rm -rf /" and "NO_PROXY=$(id)" in shlex.split(cmd)


@pytest.mark.parametrize("db,avail,ok", [(100 << 20, (100 << 20) + (1 << 30), True),
                                         (100 << 20, (100 << 20) + (1 << 30) - 1, False),
                                         ("x", 1, False), (None, None, False)])
def test_free_space(db, avail, ok):
    assert (eb.space(db, avail) is None) is ok


def test_checksums_need_exactly_both_files():
    assert eb.parse_sums(SUMS) == {"snapshot_2026-12-23_120000.db": "a" * 64,
                                   "static_kuberesources_2026-12-23_120000.tar.gz": "b" * 64}
    with pytest.raises(ValueError, match="one static_kuberesources"):
        eb.parse_sums(SUMS.splitlines()[0])
    with pytest.raises(ValueError, match="one snapshot_"):
        eb.parse_sums(SUMS + "%s  snapshot_other.db\n" % ("c" * 64))
    with pytest.raises(ValueError):
        eb.parse_sums("")
