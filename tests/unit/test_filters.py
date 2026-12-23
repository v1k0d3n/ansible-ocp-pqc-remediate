"""The filters the roles call."""
from conftest import raw

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.filter import access_check, etcd_backup


def test_filters_are_registered():
    names = set(etcd_backup.FilterModule().filters()) | set(access_check.FilterModule().filters())
    assert names == {"etcd_backup_plan", "etcd_backup_space", "etcd_backup_sums", "etcd_backup_command",
                     "access_check_line"}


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
