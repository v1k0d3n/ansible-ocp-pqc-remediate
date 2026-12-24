# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Decisions of the ssh_check role: can this workstation reach every
control-plane node over SSH, and is the recovery kubeconfig there?

That is the access the break-glass restore needs when the API is
unreachable. Plain Python, no Ansible imports, so it is unit-tested.

When a login fails over a key, key_help() says which keys the nodes accept
and which keys on this workstation match. It reads public keys only, and
shows the type and SHA-256 fingerprint: the comment (often an email
address) is dropped, as in the audit (ansible-ocp-pqc-compliance,
PQC-SSH-02)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils.tls import RECOVERY_KUBECONFIG

ADDRESS_TYPES = ("InternalIP", "ExternalIP", "Hostname", "InternalDNS", "ExternalDNS")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")       # a host name, an IPv4 or an IPv6 address
UNREACHABLE_RE = re.compile(r"timed out|No route|refused|not known|resolve|unreachable|Connection closed|reset", re.I)
KEY_TYPE_RE = re.compile(r"^(ssh-(rsa|dss|ed25519)|ecdsa-sha2-nistp(256|384|521)"
                         r"|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)(-cert-v01@openssh\.com)?$")
CURRENT_CONFIG = "machineconfiguration.openshift.io/currentConfig"
KEY_FAILURE_RE = re.compile(r"Permission denied|signing failed|agent refused operation|Identity file", re.I)
KEYS_DOC = 'docs/TLS.md, "SSH access to the control-plane nodes"'
LIST_ACCEPTED = "oc get machineconfig 99-master-ssh -o jsonpath='{.spec.config.passwd.users[*].sshAuthorizedKeys}'"
REMOTE = ("if sudo -n true 2>/dev/null; then "
          "if sudo -n test -s %s; then echo RECOVERY=yes; else echo RECOVERY=no; fi; "
          "else echo SUDO=no; fi" % RECOVERY_KUBECONFIG)


def targets(nodes, address_type="InternalIP"):
    """Every control-plane node, sorted by name: [{name, addr}]. addr is
    None when the node has no address of that type."""
    if address_type not in ADDRESS_TYPES:
        raise ValueError("ssh_check_address_type must be one of %s (got %s)" % (", ".join(ADDRESS_TYPES), address_type))
    by_name = {(n.get("metadata") or {}).get("name"): n for n in nodes or []}
    out = []
    for cp in etcd_backup.control_plane_nodes(nodes):
        addresses = (by_name[cp["name"]].get("status") or {}).get("addresses") or []
        addr = next((a.get("address") for a in addresses if a.get("type") == address_type and a.get("address")), None)
        out.append({"name": cp["name"], "addr": addr})
    return out


def command(user, addr, timeout=10, key=None):
    """The ssh command, as a list (no shell on this side). BatchMode: it
    never asks for a password or to accept a host key; it fails instead.
    key: a private key file to use instead of the agent and default keys."""
    if not isinstance(user, str) or not USER_RE.match(user):
        raise ValueError("not a login name: %r" % (user,))
    if not isinstance(addr, str) or not ADDR_RE.match(addr):
        raise ValueError("not a host name or address: %r" % (addr,))
    seconds = int(timeout)
    if not 1 <= seconds <= 300:
        raise ValueError("the timeout must be 1 to 300 seconds (got %s)" % timeout)
    identity = []
    if key not in (None, ""):
        if not isinstance(key, str) or key.startswith("-") or not key.strip() or re.search(r"[\x00-\x1f]", key):
            raise ValueError("not a key file path: %r" % (key,))
        identity = ["-i", key, "-o", "IdentitiesOnly=yes"]
    return (["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % seconds] + identity
            + ["%s@%s" % (user, addr), REMOTE])


def classify(result):
    """(ok, text) for one registered command result."""
    if result.get("skipped"):
        return False, "the node has no address of that type (try -e ssh_check_address_type=Hostname)"
    out, err = str(result.get("stdout") or ""), str(result.get("stderr") or "")
    rc = result.get("rc")
    # ssh falls back to the default keys when the -i file is missing: a
    # login that works then did not test the key that was asked for.
    if "not accessible" in err and "Identity file" in err:
        return False, "the key file was not found (check -e ssh_check_key)"
    if rc == 0 and "RECOVERY=yes" in out.split():
        return True, "SSH works, the recovery kubeconfig is there"
    if rc == 0 and "RECOVERY=no" in out.split():
        return False, "SSH works, but the recovery kubeconfig is missing or empty"
    if rc == 0 and "SUDO=no" in out.split():
        return False, "SSH works, but sudo needs a password"
    if rc is None:
        return False, "ssh did not run: %s" % (result.get("msg") or "no answer")
    if "Host key verification failed" in err or "REMOTE HOST IDENTIFICATION HAS CHANGED" in err:
        return False, "the host key is unknown or changed: connect once by hand and check it"
    if "signing failed" in err or "agent refused operation" in err:
        return False, "your SSH agent did not sign the login: unlock it or approve its prompt"
    if "Permission denied" in err:
        return False, "the node did not accept your SSH key (the accepted keys are usually in the 99-master-ssh MachineConfig)"
    if UNREACHABLE_RE.search(err):
        return False, "not reachable (VPN, firewall or bastion?)"
    last = [line for line in err.splitlines() if line.strip()]
    return False, "ssh failed (rc %s): %s" % (rc, last[-1].strip() if last else "no message")


def public_key(line):
    """{type, fingerprint} of one OpenSSH public key line (authorized_keys
    or .pub format), or None. The fingerprint is what `ssh-add -l` and
    `ssh-keygen -lf` print. Options before the key and the comment after it
    are dropped."""
    parts = str(line or "").split()
    for i, part in enumerate(parts[:-1]):
        if not KEY_TYPE_RE.match(part):
            continue
        try:
            blob = base64.b64decode(parts[i + 1], validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(blob) < 8:
            return None
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
        return {"type": part, "fingerprint": "SHA256:%s" % digest}
    return None


def public_keys(text):
    """Every key in a text of public key lines, in order, without repeats."""
    out, seen = [], set()
    for line in str(text or "").splitlines():
        key = public_key(line)
        if key and key["fingerprint"] not in seen:
            seen.add(key["fingerprint"])
            out.append(key)
    return out


def rendered_configs(nodes):
    """The rendered MachineConfig each control-plane node runs, by name,
    sorted, without repeats. That config holds the keys the node accepts."""
    by_name = {(n.get("metadata") or {}).get("name"): n for n in nodes or []}
    names = set()
    for cp in etcd_backup.control_plane_nodes(nodes):
        value = ((by_name[cp["name"]].get("metadata") or {}).get("annotations") or {}).get(CURRENT_CONFIG)
        if value:
            names.add(str(value))
    return sorted(names)


def accepted_keys(configs, user="core"):
    """{readable, sources, keys} from the registered k8s_info loop over
    rendered_configs(). readable is False unless every config was read: an
    empty key list then proves nothing."""
    results = list(configs or [])
    keys, seen, sources, readable = [], set(), [], bool(results)
    for r in results:
        found = r.get("resources") or []
        if r.get("failed") or r.get("skipped") or len(found) != 1:
            readable = False
            continue
        sources.append(str((found[0].get("metadata") or {}).get("name") or r.get("item")))
        users = ((((found[0].get("spec") or {}).get("config") or {}).get("passwd") or {}).get("users")) or []
        for entry in users:
            if entry.get("name") != user:
                continue
            for line in entry.get("sshAuthorizedKeys") or []:
                key = public_key(line)
                if key and key["fingerprint"] not in seen:
                    seen.add(key["fingerprint"])
                    keys.append(key)
    return {"readable": readable, "sources": sources, "keys": keys}


def agent_socket(ssh_config, env_socket="", home=""):
    """The SSH agent socket ssh uses for the nodes: IdentityAgent from the
    output of `ssh -G` when it is set, otherwise SSH_AUTH_SOCK. "" for none."""
    value = None
    for line in str(ssh_config or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "identityagent":
            value = parts[1].strip().strip('"')
            break
    if value is None or value == "SSH_AUTH_SOCK":
        return str(env_socket or "")
    if value.lower() == "none" or value.startswith("$"):
        return ""
    if value.startswith("~/") and home:
        value = "%s/%s" % (str(home).rstrip("/"), value[2:])
    return value


def needs_key_help(results):
    """True when a login failed over the key itself, not over the network
    or the host key. That includes a login that worked with another key
    than the one asked for (classify() fails it)."""
    for r in results or []:
        if r.get("skipped"):
            continue
        if KEY_FAILURE_RE.search(str(r.get("stderr") or "")):
            return True
    return False


def _short(path, home):
    path, home = str(path), str(home or "").rstrip("/")
    return "~" + path[len(home):] if home and path.startswith(home + "/") else path


def local_keys(agent=None, files=None, home=""):
    """[{where, private, type, fingerprint}] for the keys on this
    workstation: the SSH agent (agent: the output of `ssh-add -L`, or None
    when no agent answered) and public key files (files: the registered
    ansible.builtin.slurp loop, or [{path, content}] with base64 content).
    Each file counts for its first key. private is the
    private key file next to a public key file; None for an agent key."""
    out = []
    for key in public_keys(agent):
        out.append(dict(key, where="SSH agent", private=None))
    for f in sorted(files or [], key=lambda x: str(x.get("path"))):
        try:
            text = base64.b64decode(f.get("content") or "").decode("utf-8", "replace")
        except (binascii.Error, ValueError):
            continue
        path = str(f.get("path") or f.get("source") or f.get("item") or "")
        for key in public_keys(text)[:1]:
            out.append(dict(key, where=_short(path, home),
                            private=_short(path[:-4], home) if path.endswith(".pub") else None))
    return out


def _own_fingerprints():
    return ["List your own fingerprints:",
            "  ssh-add -l                          keys in your SSH agent",
            "  ssh-keygen -lf ~/.ssh/<name>.pub    one key file"]


def key_help(accepted, local=None, user="core", key_failure=False, agent_asked=True, key_given=False):
    """Lines that tell the user which key to use. accepted: accepted_keys().
    local: local_keys(), or None when this workstation was not looked at.
    key_failure: a login failed over the key (needs_key_help). key_given:
    the check ran with ssh_check_key, so the SSH agent was not used."""
    keys = accepted.get("keys") or []
    if not accepted.get("readable"):
        if not key_failure:
            return []
        return (["Could not read the keys the nodes accept from the API (needs get on machineconfigs). List them with:",
                 "  " + LIST_ACCEPTED] + _own_fingerprints())
    source = ", ".join(accepted.get("sources") or []) or "rendered MachineConfig"
    if not keys:
        return ["The control-plane nodes accept no SSH key for %s (%s): SSH break-glass is not possible." % (user, source),
                "Add a key for %s (%s). Or confirm console access to every control-plane node and set "
                "tls_break_glass_access=console." % (user, KEYS_DOC)]
    if not key_failure:
        return []
    width = max(len(k["type"]) for k in keys + list(local or []))
    lines = ["Keys the control-plane nodes accept for %s (%s):" % (user, source)]
    lines.extend("  %s  %s" % (k["type"].ljust(width), k["fingerprint"]) for k in keys)
    good = {k["fingerprint"] for k in keys}
    if local is not None:
        lines.append("Your keys on this workstation:")
        for k in local:
            lines.append("  %s  %s  %s  %s" % ("accepted    " if k["fingerprint"] in good else "not accepted",
                                               k["type"].ljust(width), k["fingerprint"], k["where"]))
        if not local:
            lines.append("  none found (%s, ~/.ssh/*.pub)" % ("SSH agent" if agent_asked else "no SSH agent answered"))
        elif not agent_asked:
            lines.append("  (no SSH agent answered)")
        matches = [k for k in local if k["fingerprint"] in good]
        files = [k for k in matches if k["private"]]
        lines.append("Next:")
        if files:
            lines.append("  Use the key file that matches: just ssh-verify -e ssh_check_key=%s" % files[0]["private"])
        if any(k["private"] is None for k in matches):
            lines.append("  Your SSH agent holds an accepted key: %s" % (
                "run just ssh-verify without ssh_check_key." if key_given
                else "unlock the agent or approve its prompt, then run just ssh-verify again."))
        if not matches:
            lines.append("  None of your keys is accepted. Load the right key (ssh-add <file>), run this from the host "
                         "that has it, or add one of your keys to the nodes (%s)." % KEYS_DOC)
    lines.extend(_own_fingerprints())
    return lines


def report(results, user="core", keys=None):
    """{ok, lines} from the registered loop. ok only when every
    control-plane node answered and has the recovery kubeconfig.

    keys: {configs, agent, files, home, key} gathered by the role, or None. With
    it, a failed check ends with key_help(): a login refused over the key
    gets the accepted keys and the matching local ones, and a cluster whose
    nodes accept no key says so. accepted_keys: how many keys the nodes
    accept, None when that was not read."""
    lines, good, failed = [], 0, []
    for r in results or []:
        item = r.get("item") or {}
        ok, text = classify(r)
        good += ok
        if not ok:
            failed.append({"name": item.get("name"), "text": text})
        lines.append("%s  %s (%s@%s): %s" % ("PASS" if ok else "FAIL", item.get("name"), user,
                                             item.get("addr") or "no address", text))
    if not lines:
        return {"ok": False, "passed": 0, "total": 0, "failed": [], "accepted_keys": None,
                "lines": ["FAIL  no control-plane nodes found (hosted control plane?)"]}
    total = len(lines)
    lines.append("")
    if good == total:
        lines.append("SSH OK: all %d control-plane nodes are reachable for a break-glass restore." % total)
    else:
        lines.append("SSH NOT OK: %d of %d control-plane nodes passed. Fix this before Step 4 (the API "
                     "change), or confirm console access to the nodes." % (good, total))
    count = None
    if keys is not None:
        accepted = accepted_keys(keys.get("configs"), user)
        count = len(accepted["keys"]) if accepted["readable"] else None
        if good != total:
            looked = keys.get("agent") is not None or keys.get("files") is not None
            local = local_keys(keys.get("agent"), keys.get("files"), keys.get("home") or "") if looked else None
            extra = key_help(accepted, local, user, needs_key_help(results), keys.get("agent") is not None,
                             bool(keys.get("key")))
            if extra:
                lines.extend([""] + extra)
    return {"ok": good == total, "passed": good, "total": total, "failed": failed, "accepted_keys": count,
            "lines": lines}
