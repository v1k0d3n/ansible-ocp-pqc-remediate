"""The SSH check behind `just ssh-verify`."""
import pytest
from conftest import node

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.filter import ssh_check as filters
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import ssh_check

SSH = filters.FilterModule().filters()


def addressed(name, roles, **addresses):
    n = node(name, roles)
    n["status"]["addresses"] = [{"type": t, "address": a} for t, a in addresses.items()]
    return n


NODES = [addressed("cp-b", ("master", "control-plane"), InternalIP="192.0.2.12", Hostname="cp-b.example.com"),
         addressed("worker-a", ("worker",), InternalIP="192.0.2.21"),
         addressed("cp-a", ("control-plane",), InternalIP="2001:db8::11"),
         addressed("cp-c", ("master",), Hostname="cp-c.example.com")]


def test_targets_are_the_control_plane_nodes_only():
    assert ssh_check.targets(NODES) == [{"name": "cp-a", "addr": "2001:db8::11"}, {"name": "cp-b", "addr": "192.0.2.12"},
                                        {"name": "cp-c", "addr": None}]
    assert [t["addr"] for t in ssh_check.targets(NODES, "Hostname")] == [None, "cp-b.example.com", "cp-c.example.com"]
    assert ssh_check.targets([NODES[1]]) == [] and ssh_check.targets(None) == []
    with pytest.raises(ValueError):
        ssh_check.targets(NODES, "Anything")


def test_command_never_prompts_and_runs_no_local_shell():
    cmd = ssh_check.command("core", "192.0.2.12", 10)
    assert cmd[:5] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"] and cmd[5] == "core@192.0.2.12"
    assert len(cmd) == 7 and "localhost-recovery.kubeconfig" in cmd[6] and "sudo -n" in cmd[6]
    assert ssh_check.command("core", "2001:db8::11")[5] == "core@2001:db8::11"
    assert ssh_check.command("core", "192.0.2.12", 10, "") == cmd and ssh_check.command("core", "192.0.2.12", 10, None) == cmd


def test_command_with_a_key_file_uses_only_that_key():
    cmd = ssh_check.command("core", "192.0.2.12", 10, "~/.ssh/cluster key")
    assert cmd[5:9] == ["-i", "~/.ssh/cluster key", "-o", "IdentitiesOnly=yes"]
    assert cmd[9] == "core@192.0.2.12" and len(cmd) == 11 and cmd[1:5] == ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]


@pytest.mark.parametrize("key", ["-oProxyCommand=id", " ", "a\nb", 5, ["k"]])
def test_command_refuses_a_key_that_is_not_a_path(key):
    with pytest.raises(ValueError):
        ssh_check.command("core", "192.0.2.12", 10, key)


@pytest.mark.parametrize("user, addr, timeout", [
    ("-oProxyCommand=id", "192.0.2.12", 10), ("core x", "192.0.2.12", 10), ("", "192.0.2.12", 10), (None, "192.0.2.12", 10),
    ("core", "-oProxyCommand=id", 10), ("core", "host; id", 10), ("core", "$(id)", 10), ("core", "a b", 10),
    ("core", "", 10), ("core", None, 10), ("core", "192.0.2.12", 0), ("core", "192.0.2.12", 9999),
])
def test_command_refuses_anything_but_a_login_and_an_address(user, addr, timeout):
    with pytest.raises(ValueError):
        ssh_check.command(user, addr, timeout)


def ran(rc, stdout="", stderr="", name="cp-a", addr="192.0.2.11"):
    return {"item": {"name": name, "addr": addr}, "rc": rc, "stdout": stdout, "stderr": stderr}


@pytest.mark.parametrize("result, ok, expect", [
    (ran(0, "RECOVERY=yes"), True, "recovery kubeconfig is there"),
    (ran(0, "RECOVERY=no"), False, "missing or empty"),
    (ran(0, "SUDO=no"), False, "sudo needs a password"),
    (ran(0, ""), False, "ssh failed"),                                          # logged in, but no answer
    (ran(0, "NOT_RECOVERY=yes"), False, "ssh failed"),
    (ran(255, "", "Host key verification failed."), False, "host key is unknown or changed"),
    (ran(255, "", "@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @"), False, "host key is unknown or changed"),
    (ran(255, "", "core@192.0.2.11: Permission denied (publickey)."), False, "did not accept your SSH key"),
    (ran(255, "", "core@192.0.2.11: Permission denied (publickey)."), False, "99-master-ssh MachineConfig"),
    (ran(255, "", "sign_and_send_pubkey: signing failed for RSA \"k\" from agent: agent refused operation\n"
                  "core@192.0.2.11: Permission denied (publickey)."), False, "agent did not sign"),
    (ran(255, "", "Warning: Identity file /no/such/key not accessible: No such file or directory.\n"
                  "core@192.0.2.11: Permission denied (publickey)."), False, "key file was not found"),
    (ran(255, "", "ssh: connect to host 192.0.2.11 port 22: Operation timed out"), False, "not reachable"),
    (ran(255, "", "ssh: connect to host 192.0.2.11 port 22: Connection refused"), False, "not reachable"),
    (ran(255, "RECOVERY=yes", "Connection reset by peer"), False, "not reachable"),          # rc decides, not the text
    (ran(1, "", "something else\nlast line"), False, "ssh failed (rc 1): last line"),
    (ran(0, "RECOVERY=yes", "Warning: Identity file /no/such/key not accessible: No such file or directory."),
     False, "key file was not found"),                                           # ssh fell back to another key
    ({"item": {"name": "cp-c", "addr": None}, "skipped": True}, False, "no address of that type"),
    ({"item": {"name": "cp-a", "addr": "192.0.2.11"}, "msg": "No such file or directory: ssh"}, False, "ssh did not run"),
])
def test_classify(result, ok, expect):
    got_ok, text = ssh_check.classify(result)
    assert got_ok is ok and expect in text, text


def test_report_passes_only_when_every_control_plane_node_answers():
    good = ssh_check.report([ran(0, "RECOVERY=yes"), ran(0, "RECOVERY=yes", name="cp-b", addr="192.0.2.12")])
    assert good["ok"] and good["lines"][0] == "PASS  cp-a (core@192.0.2.11): SSH works, the recovery kubeconfig is there"
    assert good["lines"][-1].startswith("SSH OK: all 2 control-plane nodes")
    mixed = ssh_check.report([ran(0, "RECOVERY=yes"), ran(255, "", "Permission denied (publickey).", name="cp-b")])
    assert not mixed["ok"] and mixed["lines"][1].startswith("FAIL  cp-b") and "1 of 2" in mixed["lines"][-1]
    assert (good["passed"], good["total"], good["failed"]) == (2, 2, [])
    assert (mixed["passed"], mixed["total"]) == (1, 2) and mixed["failed"][0]["name"] == "cp-b"
    assert "did not accept your SSH key" in mixed["failed"][0]["text"]
    none = ssh_check.report([])
    assert not none["ok"] and "no control-plane nodes found" in none["lines"][0] and none["total"] == 0
    assert not ssh_check.report(None)["ok"]


def test_filters():
    assert set(SSH) == {"ssh_check_targets", "ssh_check_command", "ssh_check_report"}
    assert SSH["ssh_check_targets"](NODES, "InternalIP")[1] == {"name": "cp-b", "addr": "192.0.2.12"}
    assert SSH["ssh_check_command"]("192.0.2.12", "core", "10")[5] == "core@192.0.2.12"
    assert SSH["ssh_check_command"]("192.0.2.12", "core", "10", "/k")[5:7] == ["-i", "/k"]
    with pytest.raises(AnsibleFilterError):
        SSH["ssh_check_command"]("host; id")
    assert SSH["ssh_check_report"]([ran(0, "RECOVERY=yes")], "core")["ok"]
