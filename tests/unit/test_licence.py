"""The licence statements match the files.

Everything is Apache-2.0 (LICENSE), except the files the README names in its
License section, which are GPL-3.0-or-later (COPYING). Both texts ship in the
repository and inside the collection, so the built collection file has them.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COLLECTION = ROOT / "collections/ansible_collections/v1k0d3n/ocp_pqc_remediate"
APACHE = "# Apache License 2.0 (see LICENSE)"
GPL = "# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)"


def _plugin_files():
    return sorted(p for p in (COLLECTION / "plugins").rglob("*.py") if p.read_text().strip())


def _head(path):
    return path.read_text().splitlines()[:8]


def test_both_licence_texts_ship_in_the_repository_and_the_collection():
    for name, first in (("LICENSE", "Apache License"), ("COPYING", "GNU GENERAL PUBLIC LICENSE")):
        text = (ROOT / name).read_text()
        assert first in text.splitlines()[0], name
        assert (COLLECTION / name).read_text() == text, "%s differs inside the collection" % name


def test_every_plugin_file_names_exactly_one_licence():
    for path in _plugin_files():
        head = _head(path)
        assert (APACHE in head) != (GPL in head), "%s: licence line missing or doubled" % path.name


def test_the_gpl_files_are_exactly_the_ones_the_readme_names():
    section = (ROOT / "README.md").read_text().split("## License", 1)[1]
    named = set(re.findall(r"`(plugins/[a-z_/]+\.py)`", section))
    actual = {str(p.relative_to(COLLECTION)) for p in _plugin_files() if GPL in _head(p)}
    assert named and named == actual


def test_galaxy_yml_lists_both_licences():
    text = (COLLECTION / "galaxy.yml").read_text()
    assert "  - Apache-2.0\n  - GPL-3.0-or-later\n" in text
