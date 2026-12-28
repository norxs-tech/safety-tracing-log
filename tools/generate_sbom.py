#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Writes the bill of materials in SPDX 2.3 with every file of the repository.

Usage: generate_sbom.py            write sbom/<name>-<version>.spdx.json
       generate_sbom.py --check    compare it with the files; exit code 1 if it is out of date
"""

from __future__ import annotations

import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
NAME = "safety-tracing-log"
PACKAGE_ID = "SPDXRef-Package-SafetyTracingLog"
PURPOSE = "LIBRARY"
DESCRIPTION = "Tracing log for safety parameters and safety software in C. No third-party components."
COPYRIGHT = "Copyright 2026 norxs Technology LLC"
LICENSE = "Apache-2.0"
SKIPPED = {".coverage", ".git", ".mypy_cache", ".pytest_cache", ".ruff_cache", "__pycache__", "build", "dist", "sbom"}


def version() -> str:
    """Reads the version from the build description."""
    text = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
    match = re.search(r"VERSION (\d+\.\d+\.\d+)\n", text)
    if match is None:
        sys.exit("no version found in CMakeLists.txt")
    return match.group(1)


def files() -> list[pathlib.Path]:
    """All files of the repository except the bill of materials itself.

    Git knows them best: files that are ignored do not count, new ones do. A source archive has no
    Git directory; there, everything counts but the results of a build.
    """
    if (ROOT / ".git").exists():
        command = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
        output = subprocess.run(command, cwd=ROOT, capture_output=True, check=True).stdout
        found = {ROOT / name.decode() for name in output.split(b"\0") if name}
    else:
        found = set(ROOT.rglob("*"))
    return sorted(
        path
        for path in found
        if path.is_file()
        and not SKIPPED.intersection(path.relative_to(ROOT).parts)
        and not any(part.endswith(".egg-info") for part in path.relative_to(ROOT).parts)
    )


def describe(path: pathlib.Path) -> dict[str, object]:
    """Entry of one file."""
    content = path.read_bytes()
    name = path.relative_to(ROOT).as_posix()
    return {
        "fileName": f"./{name}",
        "SPDXID": "SPDXRef-File-" + hashlib.sha256(name.encode()).hexdigest()[:16],
        "checksums": [
            {"algorithm": "SHA1", "checksumValue": hashlib.sha1(content, usedforsecurity=False).hexdigest()},
            {"algorithm": "SHA256", "checksumValue": hashlib.sha256(content).hexdigest()},
        ],
        "licenseConcluded": LICENSE,
        "licenseInfoInFiles": [LICENSE],
        "copyrightText": COPYRIGHT,
    }


def document(entries: list[dict[str, object]]) -> dict[str, object]:
    """The complete bill of materials."""
    release = version()
    checksums = sorted(entry["checksums"][0]["checksumValue"] for entry in entries)  # type: ignore[index]
    # Defined by SPDX 2.3, section 7.9: SHA-1 over the sorted SHA-1 values of all files.
    code = hashlib.sha1("".join(checksums).encode(), usedforsecurity=False).hexdigest()
    space = f"https://www.norxs.com/spdx/{NAME}-{release}"
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{NAME}-{release}",
        "documentNamespace": f"{space}-{uuid.uuid5(uuid.NAMESPACE_URL, space + code)}",
        "creationInfo": {
            "created": f"{datetime.datetime.now(datetime.UTC):%Y-%m-%dT%H:%M:%SZ}",
            "creators": ["Organization: norxs Technology LLC", "Tool: norxs-sbom-generator-2.0"],
        },
        "packages": [
            {
                "name": NAME,
                "SPDXID": PACKAGE_ID,
                "versionInfo": release,
                "supplier": "Organization: norxs Technology LLC",
                "originator": "Organization: norxs Technology LLC",
                "downloadLocation": f"https://github.com/norxs-tech/{NAME}",
                "homepage": "https://www.norxs.com/",
                "filesAnalyzed": True,
                "packageVerificationCode": {"packageVerificationCodeValue": code},
                "licenseConcluded": LICENSE,
                "licenseDeclared": LICENSE,
                "licenseInfoFromFiles": [LICENSE],
                "copyrightText": COPYRIGHT,
                "description": DESCRIPTION,
                "primaryPackagePurpose": PURPOSE,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": f"pkg:github/norxs-tech/{NAME}@v{release}",
                    }
                ],
            }
        ],
        "files": entries,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": PACKAGE_ID,
            },
            *(
                {
                    "spdxElementId": PACKAGE_ID,
                    "relationshipType": "CONTAINS",
                    "relatedSpdxElement": entry["SPDXID"],
                }
                for entry in entries
            ),
        ],
    }


def main() -> int:
    """Writes or checks the bill of materials."""
    target = ROOT / "sbom" / f"{NAME}-{version()}.spdx.json"
    entries = [describe(path) for path in files()]
    if sys.argv[1:] == ["--check"]:
        known = json.loads(target.read_text(encoding="utf-8"))["files"] if target.exists() else []
        if known != entries:
            names = {entry["fileName"] for entry in known} ^ {entry["fileName"] for entry in entries}
            print(f"{target.name} is out of date; run tools/generate_sbom.py", *sorted(map(str, names)), sep="\n  ")
            return 1
        print(f"{target.name}: {len(entries)} files, up to date")
        return 0
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(document(entries), indent=2) + "\n", encoding="utf-8")
    print(f"{target.relative_to(ROOT)}: {len(entries)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
