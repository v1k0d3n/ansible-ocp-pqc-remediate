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
  - Also provides the other tls_* filters the role uses for the preflight,
    apply, rollback and verify.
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

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup, tls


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


def tls_preflight(raw, params, node_facts=None, dry_runs=None, local_backup=None, node_checks=True, ssh=None):
    return tls.preflight(raw, params, node_facts=node_facts or None, dry_runs=dry_runs or [],
                         local_backup=local_backup or None, node_checks=bool(node_checks), ssh=ssh or None)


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


def tls_gate(pf, step, accept_risks=False, take_ownership=False, patch_existing=""):
    return tls.gate(step, pf, bool(accept_risks), bool(take_ownership), patch_existing or "")


def _by_key(read_results):
    out = {}
    for r in read_results or []:
        if r.get("failed") or "resources" not in r:
            raise ValueError("the read of %s failed" % (r.get("item") or {}).get("key"))
        out[(r.get("item") or {}).get("key")] = r["resources"]
    return out


def _first(items):
    return items[0] if items else None


def tls_change(pf, gate_result, params, read_results, patch_existing=""):
    """read_results: registered loop reading target, pools, kubeapiserver and ingresscontroller."""
    reads = _by_key(read_results)
    return tls.change_plan(gate_result["step"], pf, gate_result, params, reads.get("target") or [],
                           reads.get("pools") or [], _first(reads.get("kubeapiserver")),
                           _first(reads.get("ingresscontroller")), patch_existing or "")


def tls_step_object(step, params, patch_existing=""):
    return tls.step_object(step, params, patch_existing or "")


def tls_backup_state(change, cluster_id, time):
    return tls.backup_state(change, cluster_id, time)


def tls_object_unchanged(change, current):
    return tls.object_unchanged(change, current)


def tls_wait_seconds(machines, kind, override_minutes=0):
    return tls.wait_seconds(kind, machines, override_minutes)


def tls_saved_backups(state_results, marker_paths):
    """[{path, state, applied}] from the slurped state.json files and the
    paths of the applied markers."""
    applied = set(os.path.dirname(p) for p in marker_paths or [])
    out = []
    for r in state_results or []:
        folder = os.path.dirname(r.get("source") or "")
        try:
            state = json.loads(base64.b64decode(r["content"]))
        except Exception:
            continue
        if isinstance(state, dict):
            out.append({"path": folder, "state": state, "applied": folder in applied})
    return out


def tls_latest_backup(backups, step, cluster_id):
    return tls.latest_backup(backups, step, cluster_id)


def tls_rollback_plan(state, step, cluster_id, current, applied=True, pods_pending=()):
    return tls.rollback_plan(step, state, cluster_id, current, bool(applied), pods_pending=pods_pending)


def tls_rollback_check(plan, current):
    return tls.rollback_check(plan, current)


def tls_break_glass(previous, source):
    return tls.break_glass_text(previous or None, source)


def tls_handshake_command(addr):
    return tls.handshake_command(addr)


def tls_step_targets(step, nodes, pools, infrastructure, probe_host=None):
    return tls.step_targets(step, nodes, pools, _first(infrastructure), probe_host or None)


def tls_verify_targets(raw, params, step=""):
    oauth_host = tls.route_host(raw.get("routes"), "openshift-authentication", "oauth-openshift")
    return tls.verify_targets(raw, params, oauth_host, step)


def tls_step_name(step):
    return tls.step_name(step)


def tls_test_node(nodes):
    return tls.test_node(nodes) or ""


def tls_tools_image(imagestream):
    return etcd_backup.tools_image(imagestream) or ""


def tls_handshake_report(exec_results):
    return tls.handshake_report(tls.handshake_results(exec_results))


class FilterModule(object):
    def filters(self):
        return {f.__name__: _wrap(f) for f in (
            tls_machineconfig_names, tls_raw, tls_preflight_requests, tls_preflight, tls_node_facts,
            tls_recent_backup, tls_dry_run_answers, tls_gate, tls_change, tls_step_object, tls_backup_state,
            tls_object_unchanged, tls_wait_seconds, tls_saved_backups, tls_latest_backup, tls_rollback_plan,
            tls_rollback_check, tls_break_glass, tls_handshake_command, tls_step_targets, tls_verify_targets,
            tls_handshake_report, tls_test_node, tls_tools_image, tls_step_name)}
