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
    assert set(SSH) == {"ssh_check_targets", "ssh_check_command", "ssh_check_report", "ssh_check_rendered_configs",
                        "ssh_check_agent_socket", "ssh_check_needs_key_help"}
    assert SSH["ssh_check_targets"](NODES, "InternalIP")[1] == {"name": "cp-b", "addr": "192.0.2.12"}
    assert SSH["ssh_check_command"]("192.0.2.12", "core", "10")[5] == "core@192.0.2.12"
    assert SSH["ssh_check_command"]("192.0.2.12", "core", "10", "/k")[5:7] == ["-i", "/k"]
    with pytest.raises(AnsibleFilterError):
        SSH["ssh_check_command"]("host; id")
    assert SSH["ssh_check_report"]([ran(0, "RECOVERY=yes")], "core")["ok"]


# ---- which key to use ------------------------------------------------------
# Two made-up keys. The fingerprints are what `ssh-keygen -lf` prints for them.
KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g someone@example.com"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9A other@example.com"
FP_A = "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4"
FP_B = "SHA256:yLcHRnrl/YjyiSIWUGY7IPRLbf9VEWEyVnQKRyzhxKw"
DENIED = "core@192.0.2.11: Permission denied (publickey)."


def rendered(name, keys, user="core"):
    return {"item": name, "resources": [{"metadata": {"name": name},
                                         "spec": {"config": {"passwd": {"users": [{"name": user, "sshAuthorizedKeys": keys}]}}}}]}


def slurped(path, text):
    import base64
    return {"source": path, "content": base64.b64encode(text.encode()).decode()}


def test_public_key_fingerprint_is_the_one_ssh_keygen_prints():
    assert ssh_check.public_key(KEY_A) == {"type": "ssh-ed25519", "fingerprint": FP_A}
    assert ssh_check.public_key(KEY_B)["fingerprint"] == FP_B
    # authorized_keys options before the key, and no comment after it
    assert ssh_check.public_key('from="192.0.2.0/24",no-pty ' + " ".join(KEY_A.split()[:2]))["fingerprint"] == FP_A


@pytest.mark.parametrize("line", ["", None, "# a comment", "ssh-ed25519", "ssh-ed25519 not-base64!", "ssh-ed25519 AAAA",
                                  "something AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"])
def test_public_key_reads_nothing_from_a_line_that_is_not_a_key(line):
    assert ssh_check.public_key(line) is None


def test_public_keys_drops_repeats_and_keeps_the_order():
    assert [k["fingerprint"] for k in ssh_check.public_keys("\n".join([KEY_B, "junk", KEY_A, KEY_B]))] == [FP_B, FP_A]


def test_rendered_configs_are_those_of_the_control_plane_nodes():
    nodes = [addressed("cp-a", ("master",)), addressed("cp-b", ("control-plane",)), addressed("w-a", ("worker",)),
             addressed("cp-c", ("master",))]
    for n, config in zip(nodes, ("rendered-master-2", "rendered-master-1", "rendered-worker-9", "rendered-master-2")):
        n["metadata"]["annotations"] = {ssh_check.CURRENT_CONFIG: config}
    assert ssh_check.rendered_configs(nodes) == ["rendered-master-1", "rendered-master-2"]
    assert ssh_check.rendered_configs(NODES) == [] and ssh_check.rendered_configs(None) == []


def test_accepted_keys_are_those_of_the_login_only():
    got = ssh_check.accepted_keys([rendered("rendered-master-1", [KEY_A, KEY_A]),
                                   rendered("rendered-master-2", [KEY_B], user="other")])
    assert got == {"readable": True, "sources": ["rendered-master-1", "rendered-master-2"],
                   "keys": [{"type": "ssh-ed25519", "fingerprint": FP_A}]}
    assert ssh_check.accepted_keys([rendered("m", [])]) == {"readable": True, "sources": ["m"], "keys": []}


@pytest.mark.parametrize("configs", [
    None, [],                                                    # nothing was read
    [{"item": "m", "failed": True, "msg": "forbidden"}],
    [{"item": "m", "resources": []}],                            # the config is gone
    [rendered("m", [KEY_A]), {"item": "n", "resources": []}],    # one of two unread
])
def test_accepted_keys_unread_is_never_an_empty_list_of_keys(configs):
    """An empty list means "the nodes accept no key". Saying that without
    having read every config would send the user to add a key for nothing."""
    assert ssh_check.accepted_keys(configs)["readable"] is False


@pytest.mark.parametrize("config, env, expect", [
    ("", "/tmp/agent.sock", "/tmp/agent.sock"),
    ("user core\nidentityagent SSH_AUTH_SOCK\n", "/tmp/agent.sock", "/tmp/agent.sock"),
    ("identityagent none\n", "/tmp/agent.sock", ""),
    ("identityagent $OTHER\n", "/tmp/agent.sock", ""),
    ("identityagent ~/Library/Group Containers/x/agent.sock\n", "", "/home/me/Library/Group Containers/x/agent.sock"),
    ('IdentityAgent "/run/user/1000/agent.sock"\n', "/tmp/agent.sock", "/run/user/1000/agent.sock"),
    ("", "", ""),
])
def test_agent_socket_follows_the_ssh_configuration(config, env, expect):
    assert ssh_check.agent_socket(config, env, "/home/me") == expect


def test_key_help_is_offered_only_for_a_failure_over_the_key():
    assert ssh_check.needs_key_help([ran(255, "", DENIED)])
    assert ssh_check.needs_key_help([ran(0, "RECOVERY=yes"), ran(255, "", "signing failed for RSA")])
    assert not ssh_check.needs_key_help([ran(255, "", "ssh: connect to host 192.0.2.11 port 22: Operation timed out")])
    assert not ssh_check.needs_key_help([ran(255, "", "Host key verification failed.")])
    assert not ssh_check.needs_key_help([ran(0, "RECOVERY=yes")])
    assert ssh_check.needs_key_help([ran(0, "RECOVERY=yes", "Warning: Identity file /no/such/key not accessible")])
    assert not ssh_check.needs_key_help([{"item": {}, "skipped": True}]) and not ssh_check.needs_key_help(None)


def test_local_keys_come_from_the_agent_and_public_key_files():
    got = ssh_check.local_keys(KEY_B, [slurped("/home/me/.ssh/id_ed25519.pub", KEY_A), slurped("/srv/keys/other", KEY_B),
                                        {"item": "/home/me/.ssh/broken.pub"}], "/home/me")
    assert got == [
        {"type": "ssh-ed25519", "fingerprint": FP_B, "where": "SSH agent", "private": None},
        {"type": "ssh-ed25519", "fingerprint": FP_A, "where": "~/.ssh/id_ed25519.pub", "private": "~/.ssh/id_ed25519"},
        {"type": "ssh-ed25519", "fingerprint": FP_B, "where": "/srv/keys/other", "private": None},
    ]
    assert ssh_check.local_keys(None, None) == [] and ssh_check.local_keys("The agent has no identities.", []) == []


def help_text(accepted, agent=None, files=None, key_failure=True):
    keys = {"configs": [rendered("rendered-master-1", accepted)], "agent": agent, "files": files, "home": "/home/me"}
    result = ran(255, "", DENIED) if key_failure else ran(255, "", "ssh: connect to host 192.0.2.11 port 22: Operation timed out")
    return ssh_check.report([result], "core", keys)


def test_report_names_the_key_file_that_matches():
    r = help_text([KEY_A], agent=KEY_B, files=[slurped("/home/me/.ssh/id_ed25519.pub", KEY_A)])
    text = "\n".join(r["lines"])
    assert "Keys the control-plane nodes accept for core (rendered-master-1):" in text
    assert "  accepted      ssh-ed25519  %s  ~/.ssh/id_ed25519.pub" % FP_A in text
    assert "  not accepted  ssh-ed25519  %s  SSH agent" % FP_B in text
    assert "just ssh-verify -e ssh_check_key=~/.ssh/id_ed25519" in text
    assert "ssh-add -l" in text and "ssh-keygen -lf" in text
    assert not r["ok"] and r["accepted_keys"] == 1


def test_report_says_when_the_agent_holds_an_accepted_key():
    text = "\n".join(help_text([KEY_A], agent=KEY_A, files=[])["lines"])
    assert "Your SSH agent holds an accepted key: unlock the agent" in text and "ssh_check_key" not in text
    # With ssh_check_key the agent was not used: the advice is to drop the setting.
    keys = {"configs": [rendered("m", [KEY_A])], "agent": KEY_A, "files": [slurped("/tmp/k.pub", KEY_B)], "home": "",
            "key": "/tmp/k"}
    given = "\n".join(ssh_check.report([ran(255, "", DENIED)], "core", keys)["lines"])
    assert "Your SSH agent holds an accepted key: run just ssh-verify without ssh_check_key." in given
    assert "  not accepted  ssh-ed25519  %s  /tmp/k.pub" % FP_B in given


def test_report_says_when_no_local_key_matches():
    text = "\n".join(help_text([KEY_A], agent=KEY_B, files=[])["lines"])
    assert "None of your keys is accepted" in text and "ssh_check_key=" not in text
    none = "\n".join(help_text([KEY_A], agent=None, files=[])["lines"])
    assert "none found (no SSH agent answered, ~/.ssh/*.pub)" in none and "None of your keys is accepted" in none


def test_report_says_when_the_nodes_accept_no_key_at_all():
    """Break-glass over SSH is impossible then: said for any failure, also one over the network."""
    for key_failure in (True, False):
        r = help_text([], key_failure=key_failure)
        assert r["accepted_keys"] == 0
        assert "accept no SSH key for core (rendered-master-1): SSH break-glass is not possible." in "\n".join(r["lines"])
        assert "tls_break_glass_access=console" in "\n".join(r["lines"])


def test_report_without_a_key_failure_adds_no_key_list():
    r = help_text([KEY_A], agent=KEY_A, key_failure=False)
    assert "Keys the control-plane nodes accept" not in "\n".join(r["lines"]) and r["accepted_keys"] == 1


def test_report_when_the_accepted_keys_cannot_be_read():
    keys = {"configs": [{"item": "m", "failed": True}], "agent": None, "files": None, "home": ""}
    r = ssh_check.report([ran(255, "", DENIED)], "core", keys)
    text = "\n".join(r["lines"])
    assert r["accepted_keys"] is None and "Could not read the keys the nodes accept" in text
    assert "oc get machineconfig 99-master-ssh" in text and "accept no SSH key" not in text
    quiet = ssh_check.report([ran(255, "", "Connection refused")], "core", keys)
    assert "Could not read" not in "\n".join(quiet["lines"])


def test_report_never_prints_a_key_comment_or_a_home_folder():
    r = help_text([KEY_A, KEY_B], agent=KEY_B, files=[slurped("/home/me/.ssh/id_ed25519.pub", KEY_A)])
    text = "\n".join(r["lines"])
    assert "example.com" not in text and "/home/me" not in text


def test_a_passing_report_stays_short_and_counts_the_accepted_keys():
    keys = {"configs": [rendered("rendered-master-1", [KEY_A])], "agent": None, "files": None, "home": ""}
    r = ssh_check.report([ran(0, "RECOVERY=yes")], "core", keys)
    assert r["ok"] and r["accepted_keys"] == 1 and len(r["lines"]) == 3
    assert ssh_check.report([ran(0, "RECOVERY=yes")])["accepted_keys"] is None


def test_key_filters():
    assert SSH["ssh_check_rendered_configs"](NODES) == []
    assert SSH["ssh_check_agent_socket"]("identityagent none", "/tmp/a.sock", "/home/me") == ""
    assert SSH["ssh_check_needs_key_help"]([ran(255, "", DENIED)]) is True
    keys = {"configs": [rendered("m", [])], "agent": None, "files": None, "home": ""}
    assert SSH["ssh_check_report"]([ran(255, "", DENIED)], "core", keys)["accepted_keys"] == 0
