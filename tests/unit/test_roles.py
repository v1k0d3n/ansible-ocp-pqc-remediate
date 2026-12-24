"""Checks on the role files themselves."""
import pathlib
import re

import pytest
import yaml

ROLES = pathlib.Path(__file__).resolve().parents[2] / "collections/ansible_collections/v1k0d3n/ocp_pqc_remediate/roles"


def tasks_of(items):
    for task in items or []:
        if isinstance(task, dict):
            yield task
            for key in ("block", "rescue", "always"):
                for inner in tasks_of(task.get(key)):
                    yield inner


@pytest.mark.parametrize("role", sorted(p.name for p in ROLES.iterdir() if p.is_dir()))
def test_no_task_overwrites_a_role_setting(role):
    """A registered result or a set_fact outranks a role default. One that
    reuses a setting's name replaces it for the rest of the play: the TLS
    backup once went to the wrong folder that way."""
    defaults_file = ROLES / role / "defaults" / "main.yml"
    settings = set(yaml.safe_load(defaults_file.read_text()) or {}) if defaults_file.exists() else set()
    clashes = []
    for path in sorted((ROLES / role / "tasks").glob("*.yml")):
        text = path.read_text()
        for name in re.findall(r"^\s*register:\s*(\S+)", text, re.M):
            if name in settings:
                clashes.append("%s: register %s" % (path.name, name))
        for task in tasks_of(yaml.safe_load(text)):
            for name in task.get("ansible.builtin.set_fact") or {}:
                if name in settings:
                    clashes.append("%s: set_fact %s" % (path.name, name))
    assert not clashes, clashes


# Conditions that are a bare value. Each one is a real boolean: set by this
# collection's Python, or by a module that documents it as one.
BOOLEAN_VALUES = {
    "tls_requests.ssh", "tls_preflight.fail", "ssh_check_result.ok", "tls_handshakes.ok",
    "tls_wait.settled | default(false)", "tls_wait.stop | default(false)",
    "tls_etcd_backup_stat.stat.isdir | default(false)", "access_check_whoami.failed | default(false)",
    "True", "False",
}
BOOLEAN_EXPRESSION = re.compile(r"==|!=|>=|<=|>|<|\bin\b|\bis\b|\|\s*bool\b")


def conditions():
    for path in sorted(ROLES.glob("*/tasks/*.yml")):
        for task in tasks_of(yaml.safe_load(path.read_text())):
            for key in ("when", "failed_when", "changed_when", "until"):
                if key in task:
                    for cond in task[key] if isinstance(task[key], list) else [task[key]]:
                        yield "%s/%s" % (path.parent.parent.name, path.name), str(cond)


def test_every_condition_is_a_boolean():
    """ansible-core 2.19 and later fail a task whose condition is a string,
    a list or a dict. A rollback once restored the profile and then stopped
    at such a condition instead of waiting for the rollout."""
    bad = []
    for where, cond in conditions():
        for term in re.split(r"\s+(?:and|or)\s+", cond):
            term = re.sub(r"^not\s+", "", term.strip())
            if term not in BOOLEAN_VALUES and not BOOLEAN_EXPRESSION.search(term):
                bad.append("%s: %s" % (where, cond))
    assert not bad, bad


def test_every_playbook_checks_the_login_first():
    """An expired login must be one clear line, not a traceback from the
    first read. tls_break_glass.yml is the exception: it must also work
    without the API, and its own read says how."""
    root = ROLES.parents[4]
    playbooks = sorted(p for p in root.glob("*.yml") if p.name not in ("companion.yml",))
    assert len(playbooks) >= 8
    missing = []
    for path in playbooks:
        play = yaml.safe_load(path.read_text())[0]
        first_role = (play.get("roles") or [{}])[0].get("role", "")
        pre = play.get("pre_tasks") or []
        login = any((t.get("ansible.builtin.include_role") or {}).get("tasks_from") == "login" and
                    (t.get("ansible.builtin.include_role") or {}).get("name", "").endswith(".access_check") for t in pre)
        if not login and not first_role.endswith(".access_check") and path.name != "tls_break_glass.yml":
            missing.append(path.name)
    assert not missing, missing
    read = next(t for t in tasks_of(yaml.safe_load((ROLES / "tls/tasks/break_glass.yml").read_text()))
                if t.get("name") == "Read the cluster (read-only)")
    assert read["failed_when"] is False
