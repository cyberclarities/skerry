"""SBOM.md's component table lists every part of the app, and nothing that
is gone.

The dependency side of the SBOM is generated (scripts/build_spdx_sbom.py);
the component table is written by hand, and it fell months behind before
this test existed. The descriptions stay hand-written. This checks only that
every component has a row.
"""

import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Directories listed as one row: everything inside them is covered.
FOLDERS = ("app/templates/", "app/static/")


def _listed():
    text = open(os.path.join(ROOT, "SBOM.md"), encoding="utf-8").read()
    table = text[text.index("| Component | Type | Description |"):]
    table = table[:table.index("\n\n")]
    return {m.group(1).strip() for m in re.finditer(r"^\| ([^|]+?) \|", table, re.M)
            if m.group(1).strip() not in ("Component", "---")}


def _rel(*parts):
    return "/".join(parts)


def _present():
    found = set(FOLDERS)
    app = os.path.join(ROOT, "app")
    for name in os.listdir(app):
        path = os.path.join(app, name)
        if name.endswith(".py"):
            found.add(_rel("app", name))
        elif name == "routes":
            for f in os.listdir(path):
                # An empty __init__.py only marks the package; it has no role.
                if f.endswith(".py") and os.path.getsize(os.path.join(path, f)):
                    found.add(_rel("app", "routes", f))
        elif os.path.isfile(os.path.join(path, "__init__.py")):
            found.add(f"app/{name}/")
    scripts = os.path.join(ROOT, "scripts")
    for name in os.listdir(scripts):
        if name.endswith((".py", ".sh")):
            found.add(_rel("scripts", name))
    hooks = os.path.join(scripts, "git-hooks")
    if os.path.isdir(hooks):
        found.update(_rel("scripts", "git-hooks", f) for f in os.listdir(hooks)
                     if not f.startswith("."))
    for name in os.listdir(ROOT):
        if name.endswith((".py", ".sh")) and os.path.isfile(os.path.join(ROOT, name)):
            found.add(name)
    return found


def test_every_component_is_in_the_sbom():
    missing = sorted(_present() - _listed())
    assert not missing, ("Add these to the Application components table in SBOM.md: "
                         + ", ".join(missing))


def test_the_sbom_lists_nothing_that_is_gone():
    gone = sorted(_listed() - _present())
    assert not gone, "SBOM.md lists components that no longer exist: " + ", ".join(gone)
