#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Checks the library against the MISRA C guidelines as far as free tools can.

Three sources are combined:

1. cppcheck with its MISRA add-on. The add-on uses the numbers of MISRA C:2012.
2. The rules that MISRA C:2025 has added: 8.18, 8.19, 11.11 and 19.3.
3. Parts of the language and of the standard library that whole groups of guidelines restrict.
   The library does not use them, and the check makes sure that it stays that way.

docs/misra.md assigns every guideline to one of these checks, to the compiler or to a review.
The result is not a statement of compliance.

Exit code 0: nothing found. 1: at least one finding. 2: a tool is missing.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
CLANG_QUERY = shutil.which("clang-query-18") or shutil.which("clang-query") or "clang-query"
SOURCES = sorted((ROOT / "src").glob("*.c"))
HEADERS = sorted((ROOT / "src").glob("*.h")) + sorted((ROOT / "include" / "stl").glob("*.h"))

# The only headers of the toolchain that the library includes. Without the others, the guidelines
# of the groups 21 and 22 have nothing to apply to.
PERMITTED_HEADERS = {"stdbool.h", "stddef.h", "stdint.h"}

# Words of the language that must not occur, with the guidelines that restrict them.
ABSENT = {
    "goto": "15.1 to 15.3",
    "union": "19.2, 19.3",
    "volatile": "Dir 1.2, 13.2 (one use, see ALLOWED)",
    "malloc": "Dir 4.12",
    "restrict": "8.14",
    "inline": "8.10",
    "register": "1.4",
    "_Atomic": "Dir 5.1 to 5.3, 12.6, 21.25, 21.26",
    "_Generic": "23.1 to 23.8",
    "_Noreturn": "17.9 to 17.11",
    "_Alignas": "8.15 to 8.17",
    "_Thread_local": "22.11 to 22.20",
    "sizeof": "12.5",
    "char": "Dir 4.6",
    "short": "Dir 4.6",
    "int": "Dir 4.6",
    "long": "Dir 4.6",
    "signed": "Dir 4.6",
    "unsigned": "Dir 4.6",
    "asm": "Dir 4.2, Dir 4.3",
    "float": "Dir 4.15, 14.1",
    "double": "Dir 4.15, 14.1",
}

# File and word of each permitted use.
ALLOWED = {("stl_bytes.c", "volatile")}


def without_comments(text: str) -> str:
    """Removes comments and keeps the line breaks."""
    return re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group().count("\n"), text, flags=re.DOTALL)


def run_cppcheck() -> list[str]:
    """Runs cppcheck with the MISRA add-on on library and example."""
    # The example is part of the call because rule 8.7 and rule 2.5 look at the whole program.
    # Findings in the example itself are not reported; it uses the standard library.
    command = [
        "cppcheck",
        "--std=c11",
        "--platform=arm32-wchar_t4",
        "--enable=all",
        "--inconclusive",
        "--inline-suppr",
        "--addon=misra",
        "--suppress=missingIncludeSystem",
        "--suppress=checkersReport",
        "--suppress=variableScope",
        "--suppress=unusedFunction",
        "--suppress=*:*/examples/*",
        "--template={file}:{line}: {id}: {message}",
        "--quiet",
        "-I",
        str(ROOT / "include"),
        "-I",
        str(ROOT / "src"),
        *map(str, SOURCES),
        str(ROOT / "examples" / "drive.c"),
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    if result.returncode != 0:
        lines.append(f"cppcheck ended with exit code {result.returncode}")
    return [line.replace(str(ROOT) + "/", "") for line in lines]


def check_headers() -> list[str]:
    """Rule 8.18: a file that contains the headers only must not define an object."""
    text = "".join(f'#include "{header}"\n' for header in HEADERS)
    with tempfile.TemporaryDirectory() as name:
        source = pathlib.Path(name) / "headers.c"
        target = pathlib.Path(name) / "headers.o"
        source.write_text(text, encoding="ascii")
        build = subprocess.run(
            ["gcc", "-std=c11", "-fcommon", "-I", ROOT / "include", "-I", ROOT / "src", "-c", source, "-o", target],
            capture_output=True,
            check=False,
        )
        if build.returncode != 0:
            return ["the headers cannot be compiled together"]
        symbols = subprocess.run(["nm", target], capture_output=True, text=True, check=True).stdout
    return [f"rule 8.18: a header defines {line.split()[-1]}" for line in symbols.splitlines() if line.strip()]


def check_words() -> list[str]:
    """Features that are not used, and rule 8.19: no extern in a source file."""
    findings = []
    for path in [*SOURCES, *HEADERS]:
        for number, line in enumerate(without_comments(path.read_text(encoding="utf-8")).splitlines(), 1):
            place = f"{path.relative_to(ROOT)}:{number}"
            header = re.match(r"\s*#\s*include\s*<(.+)>", line)
            if header and header.group(1) not in PERMITTED_HEADERS:
                findings.append(f"{place}: groups 21 and 22: <{header.group(1)}>")
            if re.match(r"\s*#\s*define\s+\w+\(", line):
                findings.append(f"{place}: Dir 4.9: macro with parameters")
            if re.search(r"\bU?INT\d+_C\b", line):
                findings.append(f"{place}: 7.5, 7.6: macro for an integer constant")
            if line.lstrip().startswith("#"):
                continue
            for word in re.findall(r"[A-Za-z_]\w*", line):
                if word in ABSENT and (path.name, word) not in ALLOWED:
                    findings.append(f"{place}: {word}: {ABSENT[word]}")
                if word == "extern" and path.suffix == ".c":
                    findings.append(f"{place}: rule 8.19: extern")
    return findings


def check_guards() -> list[str]:
    """Dir 4.10: every header is protected against a second inclusion by a name of its own."""
    findings = []
    for path in HEADERS:
        name = path.name.upper().replace(".", "_")
        lines = [line for line in without_comments(path.read_text(encoding="utf-8")).splitlines() if line.strip()]
        if lines[:2] != [f"#ifndef {name}", f"#define {name}"] or lines[-1].strip() != "#endif":
            findings.append(f"{path.relative_to(ROOT)}: Dir 4.10: no guard {name}")
    return findings


def check_pointers() -> list[str]:
    """Rule 11.11: a pointer is compared with NULL explicitly."""
    command = [
        CLANG_QUERY,
        "-f",
        str(ROOT / "tools" / "rule_11_11.query"),
        *map(str, SOURCES),
        "--",
        "-std=c11",
        "-I",
        str(ROOT / "include"),
        "-I",
        str(ROOT / "src"),
    ]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    output = result.stdout + result.stderr
    findings = [line.replace(str(ROOT) + "/", "") for line in output.splitlines() if '"root" binds here' in line]
    # Each of the eight queries prints its number of matches. Fewer mean that a query failed.
    if result.returncode != 0 or len(re.findall(r"^\d+ match(?:es)?\.$", output, re.MULTILINE)) != 8:
        findings.append("clang-query could not run all queries")
    return findings


def main() -> int:
    """Runs all checks and prints the findings."""
    missing = [tool for tool in ("cppcheck", CLANG_QUERY, "gcc", "nm") if shutil.which(tool) is None]
    if missing:
        print("missing tools: " + ", ".join(missing), file=sys.stderr)
        return 2
    total = 0
    for name, check in (
        ("cppcheck with the MISRA add-on", run_cppcheck),
        ("rule 8.18, definitions in headers", check_headers),
        ("rules 8.19 and 19.3, features that are not used", check_words),
        ("directive 4.10, guards of the headers", check_guards),
        ("rule 11.11, implicit comparison of pointers", check_pointers),
    ):
        findings = check()
        total += len(findings)
        print(f"{name}: {len(findings)} finding(s)")
        for finding in findings:
            print(f"  {finding}")
    return 0 if total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
