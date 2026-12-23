# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Filters that expose plugins/plugin_utils/etcd_backup.py to the etcd_backup role."""
from __future__ import annotations

DOCUMENTATION = r"""
name: etcd_backup_plan
short_description: Decide where and whether to take an etcd backup
description:
  - See the module docstring of plugins/plugin_utils/etcd_backup.py.
  - Also provides etcd_backup_space, etcd_backup_sums and etcd_backup_command.
positional: _input
options:
  _input:
    description: Mapping of key to the resources read with k8s_info.
    type: dict
    required: true
"""

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import etcd_backup


def _wrap(fn):
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise AnsibleFilterError("%s: %s" % (fn.__name__, exc))
    inner.__name__ = fn.__name__
    return inner


def etcd_backup_plan(raw, node=None, allow_progressing=False):
    return etcd_backup.plan(raw, node=node or None, allow_progressing=bool(allow_progressing))


def etcd_backup_space(output):
    """output: two lines from the node, the database size then the free bytes."""
    parts = (output or "").split()
    return etcd_backup.space(*(parts + [None, None])[:2])


def etcd_backup_sums(text):
    return etcd_backup.parse_sums(text)


def etcd_backup_command(directory, env):
    return etcd_backup.backup_command(directory, env or {})


class FilterModule(object):
    def filters(self):
        return {f.__name__: _wrap(f) for f in (
            etcd_backup_plan, etcd_backup_space, etcd_backup_sums, etcd_backup_command)}
