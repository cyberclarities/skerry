"""Build a machine-readable SPDX 2.3 SBOM (JSON) for Skerry.

Reads the facts from the repo so the file cannot drift from what the image
installs:

  app/version.py        application version
  requirements.txt      which Python packages are direct
  requirements.lock     every pinned package, its markers, and "# via" edges
  app/templates/        CDN tags and their SRI hashes
  Dockerfile            base image tag and apk packages

License expressions are the distributions' own declared metadata, kept in
LICENSES below. They are recorded as licenseDeclared; licenseConcluded is
NOASSERTION because no independent license review was done.

Alpine package versions resolve at build time and are not known from source.
For exact versions, run syft against the built image (see SBOM.md section 9).

The output is only rewritten when its content changes. The creation time
and document namespace are new on every build, so they are ignored when
comparing; a commit that touches no dependency leaves the file alone.

The pre-commit hook in scripts/git-hooks/ runs this on every commit and
stages the result. Turn it on once per clone:

    git config core.hooksPath scripts/git-hooks

Usage:
    python3 scripts/build_spdx_sbom.py            # writes manifest/sbom.spdx.json
    python3 scripts/build_spdx_sbom.py -o out.json
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Declared license per distribution (PyPI metadata), as SPDX expressions.
LICENSES = {
    "apscheduler": "MIT",
    "authlib": "BSD-3-Clause",
    "blinker": "MIT",
    "certifi": "MPL-2.0",
    "cffi": "MIT-0",
    "charset-normalizer": "MIT",
    "click": "BSD-3-Clause",
    "cryptography": "Apache-2.0 OR BSD-3-Clause",
    "deprecated": "MIT",
    "dnspython": "ISC",
    "docxtpl": "LGPL-2.1-only",
    "email-validator": "Unlicense",
    "et-xmlfile": "MIT",
    "flask": "BSD-3-Clause",
    "flask-limiter": "MIT",
    "flask-login": "MIT",
    "flask-sqlalchemy": "BSD-3-Clause",
    "flask-wtf": "BSD-3-Clause",
    "greenlet": "MIT AND PSF-2.0",
    "gunicorn": "MIT",
    "idna": "BSD-3-Clause",
    "itsdangerous": "BSD-3-Clause",
    "jinja2": "BSD-3-Clause",
    "joserfc": "BSD-3-Clause",
    "limits": "MIT",
    "lxml": "BSD-3-Clause",
    "markupsafe": "BSD-3-Clause",
    "openpyxl": "MIT",
    "ordered-set": "MIT",
    "packaging": "Apache-2.0 OR BSD-2-Clause",
    "pycparser": "BSD-3-Clause",
    "python-docx": "MIT",
    "python-dotenv": "BSD-3-Clause",
    "requests": "Apache-2.0",
    "segno": "BSD-3-Clause",
    "sqlalchemy": "MIT",
    "typing-extensions": "PSF-2.0",
    "tzdata": "Apache-2.0",
    "tzlocal": "MIT",
    "urllib3": "MIT",
    "werkzeug": "BSD-3-Clause",
    "wrapt": "BSD-2-Clause",
    "wtforms": "BSD-3-Clause",
}

# Display names (PyPI project casing) where it differs from the normalized name.
DISPLAY = {
    "apscheduler": "APScheduler", "authlib": "Authlib", "deprecated": "Deprecated",
    "flask": "Flask", "flask-limiter": "Flask-Limiter", "flask-login": "Flask-Login",
    "flask-sqlalchemy": "Flask-SQLAlchemy", "flask-wtf": "Flask-WTF",
    "jinja2": "Jinja2", "markupsafe": "MarkupSafe", "sqlalchemy": "SQLAlchemy",
    "werkzeug": "Werkzeug", "wtforms": "WTForms",
}

# Markers that mean "not installed in a Linux CPython image".
NOT_IN_IMAGE = ("sys_platform == 'win32'",)

CDN = {  # npm name -> (display name, license)
    "bootstrap": ("Bootstrap", "MIT"),
    "bootstrap-icons": ("Bootstrap Icons", "MIT"),
    "chart.js": ("Chart.js", "MIT"),
    "htmx.org": ("htmx", "BSD-2-Clause"),
}

APK_RUNTIME = {  # name -> (license, purpose)
    "libffi": ("MIT", "FFI runtime for cffi / cryptography (Authlib OIDC)"),
    "curl": ("curl", "docker-compose healthcheck probe"),
    "su-exec": ("MIT", "entrypoint drops from root to the app user"),
}
APK_BUILD = {
    "gcc": ("GPL-3.0-or-later WITH GCC-exception-3.1", "C compiler; removed after pip install"),
    "musl-dev": ("MIT", "C headers; removed after pip install"),
    "libffi-dev": ("MIT", "FFI headers; removed after pip install"),
}
ALPINE_BASE = {
    "musl": "MIT",
    "busybox": "GPL-2.0-only",
    "openssl": "Apache-2.0",
}


def spdx_id(kind: str, name: str) -> str:
    return f"SPDXRef-{kind}-" + re.sub(r"[^A-Za-z0-9.\-]", "-", name)


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_version() -> str:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', (ROOT / "app/version.py").read_text())
    return m.group(1)


def read_direct() -> set[str]:
    out = set()
    for line in (ROOT / "requirements.txt").read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(norm(re.split(r"[=<>!~\[;]", line, maxsplit=1)[0]))
    return out


def read_lock():
    """Return {name: {version, marker, via:set, hashes:list}}."""
    pkgs, cur, in_via = {}, None, False
    for raw in (ROOT / "requirements.lock").read_text().splitlines():
        m = re.match(r"^([A-Za-z0-9_.\-]+)==([^\s;\\]+)\s*(?:;\s*([^\\]+?))?\s*\\?$", raw)
        if m:
            cur = norm(m.group(1))
            pkgs[cur] = {"version": m.group(2), "marker": (m.group(3) or "").strip(),
                         "via": set(), "hashes": []}
            in_via = False
            continue
        if cur is None:
            continue
        h = re.search(r"--hash=sha256:([0-9a-f]{64})", raw)
        if h:
            pkgs[cur]["hashes"].append(h.group(1))
            continue
        s = raw.strip()
        if s.startswith("# via"):
            rest = s[len("# via"):].strip()
            in_via = True
            if rest:
                pkgs[cur]["via"].add(rest)
                in_via = False
            continue
        if in_via and s.startswith("#   "):
            pkgs[cur]["via"].add(s[4:].strip())
        elif in_via and not s.startswith("#"):
            in_via = False
    for p in pkgs.values():
        p["via"] = {("-r" if v.startswith("-r") else norm(v)) for v in p["via"]}
    return pkgs


def read_cdn():
    """Return {npm_name: {version, files:[(url, sri)]}} from the templates."""
    found = {}
    pat = re.compile(r'(?:src|href)="(https://cdn\.jsdelivr\.net/npm/([^@"]+)@([^/"]+)/[^"]+)"'
                     r'[^>]*?integrity="(sha384-[^"]+)"', re.S)
    for tpl in (ROOT / "app/templates").rglob("*.html"):
        for url, name, ver, sri in pat.findall(tpl.read_text()):
            entry = found.setdefault(name, {"version": ver, "files": set()})
            if entry["version"] != ver:
                raise SystemExit(f"{name} loaded at two versions: {entry['version']} and {ver}")
            entry["files"].add((url, sri))
    return found


def read_base_image() -> str:
    m = re.search(r"^FROM\s+(\S+)", (ROOT / "Dockerfile").read_text(), re.M)
    return m.group(1)


def pkg(spdxid, name, version, download, license_declared, purl=None, supplier="NOASSERTION",
        comment=None, purpose=None, checksums=None, homepage=None):
    p = {
        "SPDXID": spdxid,
        "name": name,
        "downloadLocation": download,
        "filesAnalyzed": False,
        "supplier": supplier,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": license_declared,
        "copyrightText": "NOASSERTION",
    }
    if version:
        p["versionInfo"] = version
    if homepage:
        p["homepage"] = homepage
    if purpose:
        p["primaryPackagePurpose"] = purpose
    if checksums:
        p["checksums"] = checksums
    if purl:
        p["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER",
                              "referenceType": "purl", "referenceLocator": purl}]
    if comment:
        p["comment"] = comment
    return p


def build() -> dict:
    version = read_version()
    direct = read_direct()
    lock = read_lock()
    cdn = read_cdn()
    base_image = read_base_image()
    img_name, img_tag = base_image.split(":", 1)
    alpine_branch = re.search(r"alpine(\d+\.\d+)", img_tag).group(1)

    missing = [n for n in lock if n not in LICENSES]
    if missing:
        raise SystemExit(f"No license recorded for: {', '.join(missing)}. Add to LICENSES.")
    missing = [n for n in direct if n not in lock]
    if missing:
        raise SystemExit(f"In requirements.txt but not the lock: {', '.join(missing)}")

    packages, rels, excluded = [], [], []
    app_id = "SPDXRef-Package-skerry"
    packages.append(pkg(
        app_id, "skerry", version, "NOASSERTION", "PolyForm-Noncommercial-1.0.0",
        supplier="Organization: CyberClarities", purpose="APPLICATION",
        comment="Flask risk register. Commercial use under a separate license (COMMERCIAL.md).",
    ))
    packages[-1]["licenseConcluded"] = "PolyForm-Noncommercial-1.0.0"
    packages[-1]["copyrightText"] = "NOASSERTION"
    rels.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                 "relatedSpdxElement": app_id})

    # Python packages from the lock.
    py_ids = {}
    for name, info in sorted(lock.items()):
        if any(m in info["marker"] for m in NOT_IN_IMAGE):
            excluded.append(f"{name} {info['version']} (marker: {info['marker']})")
            continue
        sid = spdx_id("PyPI", name)
        py_ids[name] = sid
        notes = [f"Pinned in requirements.lock with {len(info['hashes'])} sha256 "
                 f"distribution hashes; installed with pip --require-hashes."]
        if info["marker"]:
            notes.append(f"Environment marker: {info['marker']}.")
        packages.append(pkg(
            sid, DISPLAY.get(name, name), info["version"],
            f"https://pypi.org/project/{name}/{info['version']}/",
            LICENSES[name], purl=f"pkg:pypi/{name}@{info['version']}",
            purpose="LIBRARY", comment=" ".join(notes),
        ))

    for name, info in lock.items():
        if name not in py_ids:
            continue
        for parent in sorted(info["via"]):
            if parent == "-r":
                continue
            if parent in py_ids:
                rels.append({"spdxElementId": py_ids[parent], "relationshipType": "DEPENDS_ON",
                             "relatedSpdxElement": py_ids[name]})
        if name in direct:
            rels.append({"spdxElementId": app_id, "relationshipType": "DEPENDS_ON",
                         "relatedSpdxElement": py_ids[name]})

    # Container images.
    py_img = spdx_id("Container", f"{img_name}-{img_tag}")
    packages.append(pkg(
        py_img, img_name, img_tag, f"https://hub.docker.com/_/{img_name}", "PSF-2.0",
        purl=f"pkg:docker/library/{img_name}@{img_tag}",
        supplier="Organization: Docker Official Images", purpose="CONTAINER",
        comment="Base image of the web container. Tag pins the minor release and moves on "
                "patch rebuilds; pin by digest for a reproducible image.",
    ))
    rels.append({"spdxElementId": app_id, "relationshipType": "DEPENDS_ON",
                 "relatedSpdxElement": py_img})

    compose = (ROOT / "docker-compose.yml").read_text()
    for m in re.finditer(r"image:\s*['\"]?([a-z0-9./\-]+):([A-Za-z0-9.\-]+)", compose):
        n, t = m.groups()
        sid = spdx_id("Container", f"{n}-{t}")
        packages.append(pkg(
            sid, n, t, f"https://hub.docker.com/_/{n}",
            "Apache-2.0" if n == "caddy" else "NOASSERTION",
            purl=f"pkg:docker/library/{n}@{t}", purpose="CONTAINER",
            comment="Sidecar container from docker-compose.yml (reverse proxy). Not part of "
                    "the web image.",
        ))
        rels.append({"spdxElementId": app_id, "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": sid})

    # Alpine base OS components (versions resolve at build time).
    alp = f"alpine-{alpine_branch}"
    for name, lic in ALPINE_BASE.items():
        sid = spdx_id("APK", name)
        packages.append(pkg(
            sid, name, None, "NOASSERTION", lic,
            purl=f"pkg:apk/alpine/{name}?distro={alp}", purpose="OPERATING-SYSTEM",
            comment=f"Alpine {alpine_branch} base package; version resolves at build time. "
                    "Run 'apk info -v' in the container for the exact version.",
        ))
        rels.append({"spdxElementId": py_img, "relationshipType": "CONTAINS",
                     "relatedSpdxElement": sid})

    dockerfile = (ROOT / "Dockerfile").read_text()
    for name, (lic, why) in APK_RUNTIME.items():
        if not re.search(rf"^\s+{re.escape(name)}\b", dockerfile, re.M):
            raise SystemExit(f"apk package {name} not found in Dockerfile")
        sid = spdx_id("APK", name)
        packages.append(pkg(
            sid, name, None, "NOASSERTION", lic,
            purl=f"pkg:apk/alpine/{name}?distro={alp}", purpose="LIBRARY",
            comment=f"apk add in Dockerfile: {why}. Version resolves at build time.",
        ))
        rels.append({"spdxElementId": app_id, "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": sid})
    for name, (lic, why) in APK_BUILD.items():
        sid = spdx_id("APK", name)
        packages.append(pkg(
            sid, name, None, "NOASSERTION", lic,
            purl=f"pkg:apk/alpine/{name}?distro={alp}", purpose="APPLICATION",
            comment=f"Build-time only: {why}. Not present in the final image.",
        ))
        rels.append({"spdxElementId": sid, "relationshipType": "BUILD_TOOL_OF",
                     "relatedSpdxElement": app_id})

    # Front-end libraries loaded from CDN.
    for npm, (disp, lic) in CDN.items():
        if npm not in cdn:
            raise SystemExit(f"{npm} not found in templates")
        info = cdn[npm]
        files = sorted(info["files"])
        sid = spdx_id("npm", npm)
        checksums = None
        if len(files) == 1:
            sri = files[0][1].split("-", 1)[1]
            checksums = [{"algorithm": "SHA384",
                          "checksumValue": base64.b64decode(sri).hex()}]
            download = files[0][0]
        else:
            download = f"https://registry.npmjs.org/{npm}/-/{npm}-{info['version']}.tgz"
        sri_note = "; ".join(f"{u} {s}" for u, s in files)
        packages.append(pkg(
            sid, disp, info["version"], download, lic,
            purl=f"pkg:npm/{npm}@{info['version']}", purpose="LIBRARY", checksums=checksums,
            comment="Loaded in the browser from jsDelivr; not in the container image, so "
                    f"image scanners do not see it. SRI: {sri_note}",
        ))
        rels.append({"spdxElementId": app_id, "relationshipType": "DEPENDS_ON",
                     "relatedSpdxElement": sid})

    # Embedded data.
    data = [
        ("NIST-CSF-2.0", "NIST CSF 2.0 subcategory definitions", "2.0",
         "https://www.nist.gov/cyberframework", "LicenseRef-US-Government-Work",
         "Seeded into nist_csf_reference by app/seed.py."),
    ]
    for key, name, ver, dl, lic, note in data:
        sid = spdx_id("Data", key)
        packages.append(pkg(sid, name, ver, dl, lic, purpose="OTHER", comment=note,
                            supplier="Organization: National Institute of Standards and Technology"))
        rels.append({"spdxElementId": app_id, "relationshipType": "CONTAINS",
                     "relatedSpdxElement": sid})

    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc_comment = ("Generated from the source tree by scripts/build_spdx_sbom.py. Python "
                   "packages come from requirements.lock. Alpine package versions resolve at "
                   "build time and are not asserted; generate an image-level SBOM with syft "
                   "for those. licenseConcluded is NOASSERTION for third-party packages: "
                   "declared licenses are the distributions' own metadata, not a legal review.")
    if excluded:
        doc_comment += " Not installed in the image, so not listed: " + ", ".join(excluded) + "."

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"skerry-{version}",
        "documentNamespace": f"https://spdx.org/spdxdocs/skerry-{version}-{uuid.uuid4()}",
        "creationInfo": {
            "created": created,
            "creators": ["Organization: CyberClarities", "Tool: skerry-build_spdx_sbom"],
            "licenseListVersion": "3.25",
        },
        "comment": doc_comment,
        "documentDescribes": [app_id],
        "hasExtractedLicensingInfos": [{
            "licenseId": "LicenseRef-US-Government-Work",
            "name": "U.S. Government Work (public domain in the United States)",
            "extractedText": "Works of the U.S. Federal Government are not subject to "
                             "copyright protection in the United States (17 U.S.C. 105).",
        }],
        "packages": packages,
        "relationships": rels,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-o", "--output", default=str(ROOT / "manifest" / "sbom.spdx.json"))
    args = ap.parse_args()
    out = Path(args.output)
    doc = build()
    summary = f"{len(doc['packages'])} packages, {len(doc['relationships'])} relationships"
    if out.is_file():
        try:
            old = json.loads(out.read_text())
        except ValueError:
            old = None
        if old is not None and _comparable(old) == _comparable(doc):
            print(f"Unchanged {out}: {summary}")
            return
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"Wrote {out}: {summary}")


def _comparable(doc: dict) -> dict:
    """The document minus what differs on every build."""
    doc = dict(doc)
    doc.pop("documentNamespace", None)
    info = dict(doc.get("creationInfo") or {})
    info.pop("created", None)
    doc["creationInfo"] = info
    return doc


if __name__ == "__main__":
    main()
