"""companion.yml against this project.

The audit (ansible-ocp-pqc-compliance) names this project's commands and
docs in its reports, and both print the same restore commands. companion.yml
records what must stay the same. These tests hold this project to it;
`just companion` compares the two projects' files.
"""
import importlib.util
import re
import subprocess
from pathlib import Path

import yaml

from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.filter import access_check
from ansible_collections.v1k0d3n.ocp_pqc_remediate.plugins.plugin_utils import tls

ROOT = Path(__file__).resolve().parents[2]
COMPANION = yaml.safe_load((ROOT / "companion.yml").read_text())
SHARED, PROVIDES, USES = COMPANION["shared"], COMPANION["provides"], COMPANION["uses"]

spec = importlib.util.spec_from_file_location("check_companion", ROOT / "scripts" / "check-companion.py")
check_companion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_companion)

RECIPES = check_companion.recipes(ROOT)
JUST_RE = re.compile(r"\bjust ([a-z][a-z0-9-]*)(.?)")
CODE_RE = re.compile(r"```.*?```|`[^`\n]+`", re.S)


def tracked(*suffixes):
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    return [ROOT / name for name in out if name.endswith(suffixes)]


def commands_in(text):
    """Recipe names after `just` in a text. tls-<step>-apply is a pattern, not a name."""
    return {name for name, after in JUST_RE.findall(text) if after != "<" and not name.endswith("-")}


def test_this_is_the_remediation_side():
    assert COMPANION["project"] == "ansible-ocp-pqc-remediate"
    assert COMPANION["companion"]["name"] == "ansible-ocp-pqc-compliance"


def test_shared_and_provided_recipes_exist():
    missing = [r for r in SHARED["recipes"] + PROVIDES["recipes"] if r not in RECIPES]
    assert not missing, missing


def test_provided_docs_and_shared_files_exist():
    missing = [p for p in PROVIDES["docs"] + SHARED["files"] if not (ROOT / p).is_file()]
    assert not missing, missing


def test_every_step_has_its_four_commands_under_the_shared_name():
    justfile = (ROOT / "justfile").read_text()
    assert sorted(SHARED["steps"]) == ["1", "2", "3", "4"]
    for number, step in SHARED["steps"].items():
        for action in ("dry-run", "apply", "verify", "rollback"):
            recipe = "tls-%s-%s" % (step["name"], action)
            assert recipe in RECIPES, recipe
            body = justfile.split("\n%s " % recipe, 1)[1].split("\n\n", 1)[0]
            assert "-e tls_step=%s " % number in body, recipe


def test_the_restore_commands_are_the_shared_ones():
    assert tls.RECOVERY_KUBECONFIG == SHARED["recovery_kubeconfig"]
    unset = "\n".join(tls.break_glass_text(None, "test"))
    assert SHARED["restore_unset"] in unset and "export KUBECONFIG=%s" % SHARED["recovery_kubeconfig"] in unset
    previous = {"type": "Custom", "custom": {"minTLSVersion": "VersionTLS12"}}
    value = "\n".join(tls.break_glass_text(previous, "test"))
    assert SHARED["restore_value"].replace("<previous>", '{"type":"Custom","custom":{"minTLSVersion":"VersionTLS12"}}') in value
    guide = (ROOT / "docs" / "BREAK-GLASS.md").read_text()
    assert SHARED["restore_unset"] in guide and SHARED["restore_value"] in guide and SHARED["recovery_kubeconfig"] in guide


def test_every_command_in_the_docs_and_the_menu_exists():
    """A renamed recipe must not leave a stale command behind. A command of
    the companion must be listed under uses.recipes."""
    known = RECIPES | set(USES["recipes"])
    bad = []
    for path in tracked(".md"):
        for name in commands_in(" ".join(CODE_RE.findall(path.read_text()))):
            if name not in known:
                bad.append("%s: just %s" % (path.relative_to(ROOT), name))
    workflow = (ROOT / "scripts" / "menu.sh").read_text().split("<<'TEXT'", 1)[1].split("\nTEXT\n", 1)[0]
    assert "just setup" in workflow
    for name in commands_in(workflow):
        if name not in known:
            bad.append("scripts/menu.sh: just %s" % name)
    assert not bad, bad


def test_every_menu_item_is_a_recipe():
    menu = (ROOT / "scripts" / "menu.sh").read_text()
    items = re.findall(r"^\d+\|([a-z@-]+)\|", menu, re.M)
    assert len(items) > 10
    for item in items:
        names = [item.replace("@", step["name"]) for step in SHARED["steps"].values()] if "@" in item else [item]
        assert all(name in RECIPES for name in names), item


def test_companion_controls_named_here_are_listed():
    named = set()
    for path in tracked(".md", ".py", ".yml", ".sh"):
        if path.name in ("companion.yml", "test_companion.py"):
            continue
        named |= set(re.findall(r"\bPQC-[A-Z]+-\d+\b", path.read_text()))
    assert named == set(USES["controls"]), named


def test_a_login_that_cannot_be_used_is_explained_in_the_shared_words():
    """Both projects say the same sentence for the same API error."""
    cases = SHARED["login_problems"]
    assert len(cases) >= 7 and all(case["for"] for case in cases)
    assert len({case["says"] for case in cases}) == len(cases)
    for case in cases:
        for sample in case["for"]:
            assert access_check.access_check_login_problem({"msg": sample}) == case["says"], sample
    task = " ".join((ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc_remediate/roles/access_check/tasks/login.yml").read_text().split())
    assert "v1k0d3n.ocp_pqc_remediate.access_check_login_problem" in task and SHARED["login_hint"] in task


def test_every_link_to_a_companion_doc_is_listed():
    name = COMPANION["companion"]["name"]
    linked = set()
    for path in tracked(".md", ".j2", ".yml"):
        linked |= set(re.findall(r"%s/blob/main/(docs/[A-Za-z0-9_-]+\.md)" % re.escape(name), path.read_text()))
    assert linked and linked <= set(USES["docs"]), linked - set(USES["docs"])


def test_the_check_script_skips_without_a_checkout_and_fails_when_one_is_required(tmp_path):
    assert check_companion.main([str(tmp_path)]) == 0
    assert check_companion.main(["--require", str(tmp_path)]) == 2
    assert check_companion.main(["--bogus"]) == 2


def test_the_check_script_finds_every_kind_of_difference(tmp_path):
    """A copy of this project stands in for the companion, changed in one
    place at a time."""
    other = tmp_path / "ansible-ocp-pqc-compliance"
    (other / "scripts").mkdir(parents=True)
    (other / "docs").mkdir()

    def write(change=None, justfile=None, script=None):
        theirs = yaml.safe_load((ROOT / "companion.yml").read_text())
        theirs["project"], theirs["companion"]["name"] = "ansible-ocp-pqc-compliance", "ansible-ocp-pqc-remediate"
        theirs["provides"] = {"recipes": ["audit", "audit-measure", "compare"], "docs": list(USES["docs"]),
                              "catalog": "catalog.yml"}
        theirs["uses"] = {"recipes": ["tls-api-apply"], "docs": ["docs/TLS.md"], "controls": []}
        if change:
            change(theirs)
        (other / "companion.yml").write_text(yaml.safe_dump(theirs))
        (other / "justfile").write_text(justfile or "".join("%s:\n    true\n\n" % r for r in SHARED["recipes"] + [
            "audit *args", "audit-measure *args", "compare *args"]))
        (other / "catalog.yml").write_text("controls:\n" + "".join("  - id: %s\n" % c for c in USES["controls"]))
        for doc in USES["docs"]:
            (other / doc).write_text("# a doc\n")
        (other / "scripts" / "check-companion.py").write_bytes(
            script or (ROOT / "scripts" / "check-companion.py").read_bytes())

    def problems():
        return check_companion.compare(ROOT, other)[2]

    write()
    assert problems() == []
    assert check_companion.main([str(other)]) == 0

    write(lambda t: t["shared"]["steps"]["4"].update(name="apiserver"))
    assert any("shared.steps differs" in p for p in problems())
    write(lambda t: t["shared"].update(restore_unset="oc patch something else"))
    assert any("shared.restore_unset differs" in p for p in problems())
    write(lambda t: t["companion"].update(name="another-project"))
    assert any("names its companion another-project" in p for p in problems())
    write(lambda t: t["uses"]["recipes"].append("tls-everything-apply"))
    assert sum("tls-everything-apply" in p for p in problems()) == 2          # not provided, not in the justfile
    write(lambda t: t["uses"]["docs"].append("docs/GONE.md"))
    assert sum("docs/GONE.md" in p for p in problems()) == 2
    write(lambda t: t["provides"]["recipes"].remove("compare"))
    assert any("uses recipe 'compare'" in p and "provides.recipes" in p for p in problems())
    write(justfile="audit:\n    true\n")
    assert any("shared recipe 'setup' is not in the justfile of ansible-ocp-pqc-compliance" in p for p in problems())
    assert any("uses recipe 'compare': not in the justfile" in p for p in problems())
    write(script=b"# changed\n")
    assert any("check-companion.py is not the same file" in p for p in problems())
    (other / "catalog.yml").write_text("controls:\n  - id: PQC-TLS-01\n")
    assert sorted(p.split()[3].rstrip(":") for p in problems() if "uses control" in p) == sorted(USES["controls"])
    assert check_companion.main([str(other)]) == 1
