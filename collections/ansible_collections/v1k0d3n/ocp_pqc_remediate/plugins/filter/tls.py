# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Filters that expose plugins/plugin_utils/tls.py to the tls role."""
from __future__ import annotations

DOCUMENTATION = r"""
name: tls_preflight
short_description: Decide which TLS 1.3 steps may run, and why
description:
  - See the module docstring of plugins/plugin_utils/tls.py.
  - Also provides tls_raw, tls_machineconfig_names, tls_preflight_requests,
    tls_node_facts, tls_recent_backup and tls_dry_run_answers.
positional: _input
options:
  _input:
    description: Mapping of key to the resources read with k8s_info (see tls_raw).
    type: dict
    required: true
"""

import base64
import json
import os

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import tls


def _wrap(fn):
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise AnsibleFilterError("%s: %s" % (fn.__name__, exc))
    inner.__name__ = fn.__name__
    return inner


def tls_machineconfig_names(read_results):
    """Names of the MachineConfigs to read, from the registered read loop."""
    for r in read_results or []:
        if (r.get("item") or {}).get("key") == "pools":
            return tls.machineconfig_names(r.get("resources"))
    return []


def tls_raw(read_results, machineconfig_results=None):
    """{key: [objects]} from the registered read loops, with missing_apis
    (kinds the API does not serve) and the reduced MachineConfig facts."""
    raw, missing, managed = {}, [], []
    for r in read_results or []:
        key = (r.get("item") or {}).get("key")
        if r.get("failed") or "resources" not in r:
            raise ValueError("the read of %s failed" % key)
        if r.get("api_found") is False:
            missing.append(key)
        if key in ("ns_backplane", "ns_azure"):
            managed.extend(r["resources"])
        else:
            raw[key] = r["resources"]
    machineconfigs = []
    for r in machineconfig_results or []:
        if r.get("failed") or "resources" not in r:
            raise ValueError("the read of MachineConfig %s failed" % r.get("item"))
        if r.get("api_found") is False and "machineconfigs" not in missing:
            missing.append("machineconfigs")
        machineconfigs.extend(r["resources"])
    raw["managed_namespaces"] = managed
    raw["machineconfigs"] = tls.machineconfig_facts(machineconfigs)
    raw["missing_apis"] = missing
    return raw


def tls_preflight_requests(raw, params):
    return tls.preflight_requests(raw, params)


def tls_preflight(raw, params, node_facts=None, dry_runs=None, local_backup=None, node_checks=True):
    return tls.preflight(raw, params, node_facts=node_facts or None, dry_runs=dry_runs or [],
                         local_backup=local_backup or None, node_checks=bool(node_checks))


def tls_node_facts(stdout):
    return tls.parse_node_facts(stdout)


def tls_recent_backup(meta_results, file_paths, cluster_id, now):
    """meta_results: registered slurp loop over backup.json files.
    file_paths: every data file found under the backup folder."""
    by_dir = {}
    for path in file_paths or []:
        by_dir.setdefault(os.path.dirname(path), []).append(os.path.basename(path))
    backups = []
    for r in meta_results or []:
        try:
            meta = json.loads(base64.b64decode(r["content"]))
        except Exception:
            continue
        folder = os.path.dirname(r.get("source") or (r.get("item") or {}).get("path") or "")
        backups.append({"path": folder, "meta": meta, "files": by_dir.get(folder, [])})
    return tls.recent_local_backup(backups, cluster_id, int(now))


def tls_dry_run_answers(apply_results, patch_results=None):
    return tls.dry_run_answers(apply_results, patch_results)


class FilterModule(object):
    def filters(self):
        return {f.__name__: _wrap(f) for f in (
            tls_machineconfig_names, tls_raw, tls_preflight_requests, tls_preflight, tls_node_facts,
            tls_recent_backup, tls_dry_run_answers)}
