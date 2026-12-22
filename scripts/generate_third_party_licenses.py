#!/usr/bin/env python3
"""Generate THIRD_PARTY_LICENSES.md from Cargo.lock and the Cargo registry cache.

Usage:
    cargo fetch --locked
    python3 scripts/generate_third_party_licenses.py

The generated file is redistributed with release archives, container images and
installed binaries so that third-party copyright notices and license texts are
preserved. Run this script after updating Cargo.lock or the dependency graph.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import re
import sys
import tomllib

LICENSE_FILE_MARKERS = (
    "LICENSE",
    "LICENCE",
    "COPYING",
    "NOTICE",
    "COPYRIGHT",
    "PATENT",
)

MIT_TEMPLATE = """MIT License

Copyright (c) {copyright}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

STATIC_NOTICES = """## Third-party names and standards

Aegix references or maps findings to third-party security frameworks and
vocabularies. These references are for identification and interoperability;
they do not imply endorsement, sponsorship, or certification by the named
organizations.

- **MITRE ATT&CK®** and **ATT&CK®** are registered trademarks of The MITRE
  Corporation. Technique identifiers, names, and short descriptions in Aegix
  reference the MITRE ATT&CK knowledge base (https://attack.mitre.org). See
  the MITRE ATT&CK Terms of Use and Legal & Branding guidance.
- **CWE™** is a trademark of The MITRE Corporation. CWE identifiers are used
  under the CWE Terms of Use (https://cwe.mitre.org/about/termsofuse.html).
  CWE™, Copyright © The MITRE Corporation.
- **OWASP** and the OWASP logo are registered trademarks of the OWASP
  Foundation. Aegix rule categories reference the OWASP Top 10 and OWASP API
  Security Top 10.
- **CIS** and **CIS Benchmarks** are trademarks or registered trademarks of the
  Center for Internet Security, Inc. Aegix's heuristic scorecard is not a CIS
  Benchmark assessment and is not affiliated with, endorsed by, or certified
  by CIS.
"""


def normalize(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n").rstrip() + "\n"


def is_placeholder_spdx(text: str) -> bool:
    """Return True for one-line license files that only name the SPDX expression."""
    stripped = text.strip()
    if "\n" in stripped or len(stripped) > 80:
        return False
    tokens = stripped.split()
    if len(tokens) < 2:
        return False
    allowed = re.compile(r"^[A-Za-z0-9.+\-()]+$")
    return all(allowed.match(token) for token in tokens) and any(
        token in {"MIT", "Apache-2.0", "ISC", "BSD-3-Clause"} for token in tokens
    )


def find_source(registry_roots: list[pathlib.Path], name: str, version: str) -> pathlib.Path:
    for root in registry_roots:
        candidate = root / f"{name}-{version}"
        if candidate.is_dir():
            return candidate
    raise SystemExit(
        f"missing registry source for {name} {version}; run 'cargo fetch --locked' first"
    )


def apache_text(root: pathlib.Path, copyright_holder: str) -> str:
    text = (root / "LICENSE").read_text()
    text = text.replace("Copyright 2026 Aegix Contributors", f"Copyright {copyright_holder}")
    return normalize(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "root",
        nargs="?",
        default=pathlib.Path(__file__).resolve().parent.parent,
        type=pathlib.Path,
        help="repository root (default: parent of this script)",
    )
    args = parser.parse_args()
    root = args.root.resolve()

    cargo_home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    registry_roots = sorted((cargo_home / "registry" / "src").glob("*"))
    if not registry_roots:
        raise SystemExit(f"no Cargo registry sources found under {cargo_home}; run 'cargo fetch --locked'")

    lock = tomllib.loads((root / "Cargo.lock").read_text())

    license_texts: dict[str, dict] = {}
    packages = []

    for pkg in lock["package"]:
        if "source" not in pkg:
            continue  # workspace member
        name, version = pkg["name"], pkg["version"]
        src = find_source(registry_roots, name, version)
        manifest = tomllib.loads((src / "Cargo.toml").read_text())
        meta = manifest.get("package", {})
        declared = meta.get("license") or "See license files"
        authors = meta.get("authors") or []
        repo = meta.get("repository") or meta.get("homepage") or ""

        files = sorted(
            f
            for f in src.iterdir()
            if f.is_file()
            and any(marker in f.name.upper() for marker in LICENSE_FILE_MARKERS)
        )
        texts = []
        for f in files:
            try:
                raw = f.read_text(errors="replace")
            except OSError:
                continue
            normalized = normalize(raw)
            if normalized.strip():
                texts.append((f, normalized))

        substantive = [(f, text) for f, text in texts if not is_placeholder_spdx(text)]
        if not substantive:
            substantive = texts

        entry = {
            "name": name,
            "version": version,
            "license": declared,
            "repo": repo,
            "authors": authors,
        }

        if substantive:
            for f, text in substantive:
                digest = hashlib.sha256(text.encode()).hexdigest()
                record = license_texts.setdefault(digest, {"text": text, "packages": []})
                record["packages"].append(f"{name} {version}")
                entry.setdefault("sources", []).append(f.name)
        else:
            # Crates that do not ship a license file: synthesize the permissive
            # license texts they declare. The workspace cargo-deny policy only
            # permits permissive licenses; unsupported expressions fail loudly.
            copyright_line = ", ".join(authors) if authors else f"the {name} authors"
            candidates = []
            if "MIT" in declared:
                candidates.append(("MIT", normalize(MIT_TEMPLATE.format(copyright=copyright_line))))
            if "Apache-2.0" in declared:
                candidates.append(("Apache-2.0", apache_text(root, copyright_line)))
            if not candidates:
                raise SystemExit(f"no license text available for {name} {version}: {declared}")
            for kind, text in candidates:
                digest = hashlib.sha256(text.encode()).hexdigest()
                record = license_texts.setdefault(digest, {"text": text, "packages": []})
                record["packages"].append(f"{name} {version}")
                entry.setdefault("sources", []).append(f"synthesized {kind}")
        packages.append(entry)

    packages.sort(key=lambda e: (e["name"].lower(), e["version"]))

    sections = []
    for digest, record in license_texts.items():
        record = dict(record)
        record["digest"] = digest
        record["packages"] = sorted(set(record["packages"]), key=str.lower)
        sections.append(record)
    sections.sort(key=lambda r: (-len(r["packages"]), r["packages"][0].lower()))

    out = []
    out.append("# Third-Party Licenses\n")
    out.append(
        "Aegix is licensed under the Apache License, Version 2.0 (see `LICENSE`). "
        "Aegix binaries and source distributions include third-party Rust crates, "
        "each licensed under its own terms. This file lists those crates and "
        "reproduces the license and notice texts shipped with them.\n"
    )
    out.append(
        "This file is generated from `Cargo.lock` and the local Cargo registry by "
        "`scripts/generate_third_party_licenses.py`. Do not edit it by hand.\n"
    )
    out.append(STATIC_NOTICES)
    out.append("## Dependency index\n")
    out.append("| Package | Version | License | Repository |")
    out.append("| --- | --- | --- | --- |")
    for e in packages:
        repo = e["repo"].replace("|", "\\|") if e["repo"] else ""
        lic = e["license"].replace("|", "\\|")
        out.append(f"| {e['name']} | {e['version']} | {lic} | {repo} |")
    out.append("")
    out.append("## License and notice texts\n")
    for idx, sec in enumerate(sections, 1):
        pkgs = sec["packages"]
        out.append(f"### License text {idx}\n")
        out.append("Applies to: " + ", ".join(f"`{p}`" for p in pkgs) + "\n")
        out.append("```text")
        out.append(sec["text"].rstrip("\n"))
        out.append("```\n")

    output = root / "THIRD_PARTY_LICENSES.md"
    output.write_text("\n".join(out) + "\n")
    print(
        f"wrote {output.name}: {len(packages)} packages, "
        f"{len(sections)} unique license/notice texts, {output.stat().st_size} bytes"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
