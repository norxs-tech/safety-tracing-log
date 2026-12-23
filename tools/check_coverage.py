#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Measures the coverage of src/ by the tests: functions, lines, branches and MC/DC.

Clang 18 instruments the library. MC/DC (modified condition/decision coverage) asks for more than
branches: each condition of a decision has to be shown to decide its outcome alone.

Exit code 0: everything is covered. 1: something is not. 2: a build or a test has failed.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent
METRICS = ("functions", "lines", "branches", "mcdc")
FLAGS = ["-std=c11", "-O0", "-fprofile-instr-generate", "-fcoverage-mapping", "-fcoverage-mcdc"]


@dataclass(frozen=True)
class Coverage:
    """Covered and existing items of one file, in the order of METRICS."""

    name: str
    values: tuple[tuple[int, int], ...]

    @property
    def is_complete(self) -> bool:
        """True if nothing is missing."""
        return all(covered == count for covered, count in self.values)


def measure() -> list[Coverage]:
    """Builds the tests, runs them and returns the coverage of each file and the total."""
    sources = [str(path) for path in sorted((ROOT / "src").glob("*.c"))]
    tests = [str(path) for path in sorted((ROOT / "tests").glob("*.c")) if path.name != "image_tool.c"]
    with tempfile.TemporaryDirectory() as name:
        program, raw, data = (str(pathlib.Path(name) / file) for file in ("tests", "raw", "data"))
        includes = ["-I", str(ROOT / "include"), "-I", str(ROOT / "src")]
        subprocess.run(["clang-18", *FLAGS, *includes, *sources, *tests, "-o", program], check=True)
        environment = {**os.environ, "LLVM_PROFILE_FILE": raw}
        subprocess.run([program], env=environment, stdout=subprocess.DEVNULL, check=True)
        subprocess.run(["llvm-profdata-18", "merge", raw, "-o", data], check=True)
        export = subprocess.run(
            ["llvm-cov-18", "export", "--summary-only", f"--instr-profile={data}", program, *sources],
            capture_output=True,
            check=True,
        )
    content = json.loads(export.stdout)["data"][0]
    rows = [(pathlib.Path(entry["filename"]).name, entry["summary"]) for entry in content["files"]]
    rows.append(("Total", content["totals"]))
    return [
        Coverage(name, tuple((summary[metric]["covered"], summary[metric]["count"]) for metric in METRICS))
        for name, summary in rows
    ]


def main() -> int:
    """Measures and prints the coverage."""
    try:
        rows = measure()
    except (OSError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 2
    print(f"{'':16}" + "".join(f"{metric:>12}" for metric in METRICS))
    for row in rows:
        print(f"{row.name:16}" + "".join(f"{f'{covered}/{count}':>12}" for covered, count in row.values))
    return 0 if all(row.is_complete for row in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
