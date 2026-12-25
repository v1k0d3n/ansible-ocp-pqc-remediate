# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Filter for the access_check role."""
from __future__ import annotations

import re

DOCUMENTATION = r"""
name: access_check_line
short_description: One missing permission, with the oc command that checks it
description:
  - Formats one access_check_requirements entry the current identity lacks.
  - Also provides access_check_login_problem, which says in one sentence why
    the cluster API cannot be used (no login, an expired login, no answer).
positional: _input
options:
  _input:
    description: One access_check_requirements entry.
    type: dict
    required: true
"""


def access_check_line(item):
    res = item["resource"] + ("/" + item["subresource"] if item.get("subresource") else "")
    res += ("." + item["group"]) if item.get("group") else ""
    res += ("/" + item["name"]) if item.get("name") else ""
    ns = (" -n " + item["namespace"]) if item.get("namespace") else ""
    return "  %s %s%s  (%s)   check: oc auth can-i %s %s%s" % (
        item["verb"], res, ns, item.get("why", ""), item["verb"], res, ns)


def _crash_cause(result):
    """What made a module crash, from its output: the API status when there
    is one ("401 Reason: Unauthorized"), else the last line. Not the whole
    traceback: its line numbers would be read as status codes."""
    out = "\n".join(str(result.get(key) or "") for key in ("module_stderr", "module_stdout", "exception"))
    api = re.search(r"\((\d{3})\)\s+Reason: ([^\n]+)", out)
    if api:
        return "%s Reason: %s" % (api.group(1), api.group(2).strip())
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    return lines[-1] if lines else "the module failed and printed nothing"


def access_check_login_problem(result):
    """One sentence on why the SelfSubjectReview failed, from the registered
    result. No traceback, no response headers."""
    result = result or {}
    text = str(result.get("msg") or "no response")
    # A module that crashed says only "MODULE FAILURE": the cause is in its output.
    if "MODULE FAILURE" in text:
        text = _crash_cause(result)
    text = " ".join(text.split())
    # The API answers with a JSON Status: keep its message, drop the rest.
    status = re.search(r'"message":"((?:[^"\\]|\\.)*)"', text)
    if status:
        text = status.group(1).replace('\\"', '"')
    low = text.lower()
    if "system:anonymous" in low:
        return "You are not logged in to the cluster: the login holds no token (the API sees system:anonymous)."
    if "401" in low or "unauthorized" in low:
        return "You are not logged in to the cluster, or the login has expired (401 Unauthorized)."
    if "no configuration found" in low or "invalid kube-config" in low:
        return "No cluster login was found (no kubeconfig)."
    if "certificate_verify_failed" in low or "certificate verify failed" in low:
        return "The certificate of the cluster API could not be verified."
    if any(word in low for word in ("max retries", "refused", "timed out", "timeout", "not known", "nodename nor servname",
                                    "failed to establish", "unreachable", "no route")):
        return "The cluster API did not answer (VPN, network or API address?)."
    return "The cluster API cannot be used: %s." % text[:300].rstrip(".")


class FilterModule(object):
    def filters(self):
        return {"access_check_line": access_check_line, "access_check_login_problem": access_check_login_problem}
