# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Decisions of the ssh_check role: can this workstation reach every
control-plane node over SSH, and is the recovery kubeconfig there?

That is the access the break-glass restore needs when the API is
unreachable. Plain Python, no Ansible imports, so it is unit-tested."""
from __future__ import annotations

import re

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils.tls import RECOVERY_KUBECONFIG

ADDRESS_TYPES = ("InternalIP", "ExternalIP", "Hostname", "InternalDNS", "ExternalDNS")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$")       # a host name, an IPv4 or an IPv6 address
UNREACHABLE_RE = re.compile(r"timed out|No route|refused|not known|resolve|unreachable|Connection closed|reset", re.I)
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


def report(results, user="core"):
    """{ok, lines} from the registered loop. ok only when every
    control-plane node answered and has the recovery kubeconfig."""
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
        return {"ok": False, "passed": 0, "total": 0, "failed": [],
                "lines": ["FAIL  no control-plane nodes found (hosted control plane?)"]}
    total = len(lines)
    lines.append("")
    if good == total:
        lines.append("SSH OK: all %d control-plane nodes are reachable for a break-glass restore." % total)
    else:
        lines.append("SSH NOT OK: %d of %d control-plane nodes passed. Fix this before Step 4 (the API "
                     "change), or confirm console access to the nodes." % (good, total))
    return {"ok": good == total, "passed": good, "total": total, "failed": failed, "lines": lines}
