#!/usr/bin/env python3
"""Check this project against its companion project.

ansible-ocp-pqc-compliance (the audit) and ansible-ocp-pqc-remediate (the
changes) name each other's commands, docs and controls, and print the same
restore commands. Each has a companion.yml that says what it shares, what
it provides and what it uses. This script compares the two.

This file is identical in both projects (listed under shared.files).

Usage: scripts/check-companion.py [--require] [path-to-companion-checkout]
  Default path: ../<companion name>, next to this checkout.
  Without a checkout there it prints "skipped" and exits 0.
  --require: a missing checkout is an error (CI).
Exit code: 0 = in step or skipped, 1 = differences, 2 = could not run.
"""
import re
import sys
from pathlib import Path

import yaml

RECIPE_RE = re.compile(r"^([a-z][a-z0-9-]*)(?:[ \t][^\n:]*)?:(?!=)", re.M)
CONTROL_RE = re.compile(r"^\s*-\s+id:\s*(\S+)", re.M)


def load(root):
    data = yaml.safe_load((root / "companion.yml").read_text())
    if not isinstance(data, dict):
        raise ValueError("%s/companion.yml is not a mapping" % root)
    return data


def recipes(root):
    return set(RECIPE_RE.findall((root / "justfile").read_text()))


def controls(root, side):
    catalog = (side.get("provides") or {}).get("catalog")
    if not catalog:
        return set()
    return set(CONTROL_RE.findall((root / catalog).read_text()))


def one_way(user_name, user, provider_name, provider, provider_root):
    """What `user` names from `provider` must be provided and must exist."""
    problems = []
    uses, provides = user.get("uses") or {}, provider.get("provides") or {}
    have = recipes(provider_root)
    for name in uses.get("recipes") or []:
        if name not in (provides.get("recipes") or []):
            problems.append("%s uses recipe '%s': not under provides.recipes of %s" % (user_name, name, provider_name))
        if name not in have:
            problems.append("%s uses recipe '%s': not in the justfile of %s" % (user_name, name, provider_name))
    for doc in uses.get("docs") or []:
        if doc not in (provides.get("docs") or []):
            problems.append("%s uses %s: not under provides.docs of %s" % (user_name, doc, provider_name))
        if not (provider_root / doc).is_file():
            problems.append("%s uses %s: no such file in %s" % (user_name, doc, provider_name))
    ids = controls(provider_root, provider)
    for control in uses.get("controls") or []:
        if control not in ids:
            problems.append("%s uses control %s: not in the catalog of %s" % (user_name, control, provider_name))
    return problems


def compare(mine_root, theirs_root):
    mine, theirs = load(mine_root), load(theirs_root)
    my_name, their_name = str(mine.get("project")), str(theirs.get("project"))
    problems = []
    if (mine.get("companion") or {}).get("name") != their_name:
        problems.append("%s names its companion %s, the checkout is %s" % (
            my_name, (mine.get("companion") or {}).get("name"), their_name))
    if (theirs.get("companion") or {}).get("name") != my_name:
        problems.append("%s names its companion %s, this project is %s" % (
            their_name, (theirs.get("companion") or {}).get("name"), my_name))
    shared_mine, shared_theirs = mine.get("shared") or {}, theirs.get("shared") or {}
    for key in sorted(set(shared_mine) | set(shared_theirs)):
        if shared_mine.get(key) != shared_theirs.get(key):
            problems.append("shared.%s differs:\n    %s: %r\n    %s: %r" % (
                key, my_name, shared_mine.get(key), their_name, shared_theirs.get(key)))
    for name in shared_mine.get("files") or []:
        a, b = mine_root / name, theirs_root / name
        if not a.is_file() or not b.is_file() or a.read_bytes() != b.read_bytes():
            problems.append("%s is not the same file in both projects" % name)
    for name in shared_mine.get("recipes") or []:
        for label, root in ((my_name, mine_root), (their_name, theirs_root)):
            if name not in recipes(root):
                problems.append("shared recipe '%s' is not in the justfile of %s" % (name, label))
    problems += one_way(my_name, mine, their_name, theirs, theirs_root)
    problems += one_way(their_name, theirs, my_name, mine, mine_root)
    return my_name, their_name, problems


def main(argv):
    args = [a for a in argv if a != "--require"]
    require = "--require" in argv
    if len(args) > 1 or any(a.startswith("-") for a in args):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    mine_root = Path(__file__).resolve().parent.parent
    try:
        name = (load(mine_root).get("companion") or {}).get("name")
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print("companion: cannot read companion.yml: %s" % exc, file=sys.stderr)
        return 2
    theirs_root = Path(args[0]).resolve() if args else mine_root.parent / str(name)
    if not (theirs_root / "companion.yml").is_file():
        if require:
            print("companion: no companion.yml in %s" % theirs_root, file=sys.stderr)
            return 2
        print("companion: %s is not checked out next to this project (or has no companion.yml): skipped" % name)
        return 0
    try:
        my_name, their_name, problems = compare(mine_root, theirs_root)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print("companion: %s" % exc, file=sys.stderr)
        return 2
    if problems:
        print("companion: %s and %s are out of step:" % (my_name, their_name))
        for problem in problems:
            print("  - %s" % problem)
        return 1
    print("companion: %s and %s are in step" % (my_name, their_name))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
