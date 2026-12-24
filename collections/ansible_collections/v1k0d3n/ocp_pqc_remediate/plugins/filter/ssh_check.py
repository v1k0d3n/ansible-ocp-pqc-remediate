# -*- coding: utf-8 -*-
# Copyright: contributors to ansible-ocp-pqc-remediate
# Apache License 2.0 (see LICENSE)
"""Filters that expose plugins/plugin_utils/ssh_check.py to the ssh_check role."""
from __future__ import annotations

DOCUMENTATION = r"""
name: ssh_check_targets
short_description: The control-plane nodes to reach over SSH
description:
  - See the module docstring of plugins/plugin_utils/ssh_check.py.
  - Also provides ssh_check_command, ssh_check_report, ssh_check_rendered_configs,
    ssh_check_agent_socket and ssh_check_needs_key_help.
positional: _input
options:
  _input:
    description: Node objects read with k8s_info.
    type: list
    elements: dict
    required: true
"""

from ansible.errors import AnsibleFilterError

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import ssh_check


def _wrap(fn):
    def inner(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            raise AnsibleFilterError("%s: %s" % (fn.__name__, exc))
    inner.__name__ = fn.__name__
    return inner


def ssh_check_targets(nodes, address_type="InternalIP"):
    return ssh_check.targets(nodes, address_type)


def ssh_check_command(addr, user="core", timeout=10, key=""):
    return ssh_check.command(user, addr, timeout, key)


def ssh_check_report(results, user="core", keys=None):
    return ssh_check.report(results, user, keys)


def ssh_check_rendered_configs(nodes):
    return ssh_check.rendered_configs(nodes)


def ssh_check_agent_socket(ssh_config, env_socket="", home=""):
    return ssh_check.agent_socket(ssh_config, env_socket, home)


def ssh_check_needs_key_help(results):
    return ssh_check.needs_key_help(results)


class FilterModule(object):
    def filters(self):
        return {fn.__name__: _wrap(fn) for fn in (
            ssh_check_targets, ssh_check_command, ssh_check_report, ssh_check_rendered_configs,
            ssh_check_agent_socket, ssh_check_needs_key_help)}
