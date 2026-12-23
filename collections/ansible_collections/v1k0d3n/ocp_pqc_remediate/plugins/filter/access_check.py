# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Filter for the access_check role."""
from __future__ import annotations

DOCUMENTATION = r"""
name: access_check_line
short_description: One missing permission, with the oc command that checks it
description:
  - Formats one access_check_requirements entry the current identity lacks.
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


class FilterModule(object):
    def filters(self):
        return {"access_check_line": access_check_line}
