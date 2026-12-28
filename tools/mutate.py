#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Plants one error at a time in the library and checks that the tests notice it.

Each mutant differs from the original in one place: a comparison, a logical operator, a
constant, or a statement that is left out. A mutant counts as found if the tests fail, crash or
do not end. A mutant that survives shows a gap in the tests, or a change without an effect.

docs/mutants.md explains every survivor. The program reads the explanations from there and
fails if a survivor has none.

A suite that needs four times its normal processor time counts as endless. The limit is one of
processor time, so the load of the machine has no influence.

What survives the plain build is tested again with AddressSanitizer and
UndefinedBehaviorSanitizer (GCC) and with MemorySanitizer (Clang), like the library itself. They
notice an access outside an array and a value that was never set.

Usage: mutate.py [--jobs N] [--output FILE] [source files]
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import resource
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = ["stl_bytes.c", "stl_format.c", "stl_guard.c", "stl_hmac.c", "stl_log.c", "stl_sha256.c"]
SUITES = ["crypto", "content", "log", "guard", "forged", "tamper", "ports", "wipe", "power", "random"]
TESTS = ["main.c", "sim.c", *(f"test_{suite}.c" for suite in SUITES)]
FLAGS = ["-std=c11", "-w", "-I", str(ROOT / "include"), "-I", str(ROOT / "src"), "-I", str(ROOT / "tests")]
# Builds for the survivors. The suites "power" and "random" are left out there: they take minutes.
SANITIZERS = {
    "address": ["gcc", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"],
    "memory": ["clang-18", "-O1", "-fsanitize=memory", "-fno-sanitize-recover=all"],
}

# Pattern and replacement. Every occurrence gives one mutant.
OPERATORS = [
    (r"==", "!="),
    (r"!=", "=="),
    (r"<=", "<"),
    (r">=", ">"),
    (r"(?<![<\-])<(?![<=])", "<="),
    (r"(?<![>\-])>(?![>=])", ">="),
    (r"&&", "||"),
    (r"\|\|", "&&"),
    (r"\+ 1U", "+ 2U"),
    (r"- 1U", "- 2U"),
    (r"\btrue\b", "false"),
    (r"\bfalse\b", "true"),
    (r"\+=", "-="),
    (r"\+\+", "--"),
    (r"(?<![\w.])0U\b", "1U"),
    (r"\bSTL_OK\b(?= : STL_E_PORT)", "STL_E_PORT"),
]

# A line that is one complete statement and can be left out.
STATEMENT = re.compile(r"^\s+(?!return\b|break\b|const\b|static\b|uint|int32|bool |stl_\w+_t )[\w(*].*;\s*$")


@dataclass(frozen=True)
class Mutant:
    """One changed line."""

    file: str
    function: str
    line: int
    original: str
    changed: str

    @property
    def key(self) -> str:
        """Identifies the mutant independently of line numbers."""
        return f"{self.file}, {self.function}(): `{self.original.strip()}` -> `{self.changed.strip()}`"


def code_lines(text: str) -> list[tuple[int, str]]:
    """Lines with code. Comments are blanked, the numbering stays."""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.DOTALL)
    return [
        (number, line) for number, line in enumerate(text.splitlines(), 1) if line.strip() and not line.lstrip().startswith("#")
    ]


def mutants_of(name: str) -> list[Mutant]:
    """All mutants of one file."""
    source = (ROOT / "src" / name).read_text(encoding="utf-8")
    found = []
    function = ""
    for number, line in code_lines(source):
        start = re.match(r"\w.*?\b(\w+)\(", line)
        if start:
            function = start.group(1)
        for pattern, replacement in OPERATORS:
            for match in re.finditer(pattern, line):
                changed = line[: match.start()] + replacement + line[match.end() :]
                found.append(Mutant(name, function, number, line, changed))
        if STATEMENT.match(line) and line.count("(") == line.count(")"):
            found.append(Mutant(name, function, number, line, re.match(r"\s*", line).group() + ";"))  # type: ignore[union-attr]
    return found


def tree_digest() -> str:
    """SHA-256 over library and tests. It ties a result to the sources it was made with."""
    digest = hashlib.sha256()
    for path in sorted(p for name in ("include", "src", "tests") for p in (ROOT / name).rglob("*.[ch]")):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def measure(objects: pathlib.Path) -> dict[str, int]:
    """Runs the unchanged library once. Returns the limit of processor time for each suite."""
    program = objects / "original"
    subprocess.run(["gcc", *map(str, objects.glob("*.o")), "-o", str(program)], check=True)
    limits = {}
    for suite in SUITES:
        before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
        subprocess.run([str(program), suite], stdout=subprocess.DEVNULL, check=True)
        limits[suite] = int(4 * (resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime - before)) + 2
    return limits


def run_sanitizers(sources: list[str], program: pathlib.Path) -> str | None:
    """Tests a library with the sanitizers. Returns the suite and the sanitizer that object to it."""
    tests = [str(ROOT / "tests" / test) for test in TESTS]
    for name, compiler in SANITIZERS.items():
        subprocess.run([*compiler, *FLAGS, *sources, *tests, "-o", str(program)], check=True)
        for suite in SUITES[:-2]:
            result = subprocess.run([str(program), suite], capture_output=True, check=False)
            if result.returncode != 0:
                return f"{suite}, {name} sanitizer"
    return None


def run_mutant(mutant: Mutant, objects: pathlib.Path, limits: dict[str, int]) -> str:
    """Compiles and tests one mutant. Returns how it was found, or "survived"."""
    with tempfile.TemporaryDirectory() as name:
        directory = pathlib.Path(name)
        lines = (ROOT / "src" / mutant.file).read_text(encoding="utf-8").split("\n")
        lines[mutant.line - 1] = mutant.changed
        source = directory / mutant.file
        source.write_text("\n".join(lines), encoding="utf-8")
        program = directory / "tests"
        others = [str(path) for path in objects.glob("*.o") if path.stem != pathlib.Path(mutant.file).stem]
        build = subprocess.run(["gcc", "-O2", *FLAGS, str(source), *others, "-o", str(program)], capture_output=True, check=False)
        if build.returncode != 0:
            return "does not compile"
        for suite in SUITES:
            command = ["prlimit", f"--cpu={limits[suite]}", str(program), suite]
            result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            if result.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
                return f"{suite}: no end"
            if result.returncode < 0:
                return f"{suite}: crash"
            if result.returncode != 0:
                return suite
        sources = [str(source), *(str(ROOT / "src" / file) for file in FILES if file != mutant.file)]
        return run_sanitizers(sources, program) or "survived"


def explanations() -> set[str]:
    """Survivors that docs/mutants.md lists below an explanation, one per line."""
    path = ROOT / "docs" / "mutants.md"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    return set(re.findall(r"^- (\S+\.c, \w+\(\): `.*` -> `.*`)$", text, re.MULTILINE))


def main() -> int:
    """Runs all mutants and prints the survivors."""
    parser = argparse.ArgumentParser(description="Mutation check of the library.")
    parser.add_argument("files", nargs="*", default=FILES)
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--output", type=pathlib.Path, help="write all results as JSON")
    options = parser.parse_args()

    mutants = [mutant for name in options.files for mutant in mutants_of(name)]
    results: dict[int, str] = {}
    with tempfile.TemporaryDirectory() as name:
        objects = pathlib.Path(name)
        for source in [*(ROOT / "src" / file for file in FILES), *(ROOT / "tests" / test for test in TESTS)]:
            subprocess.run(["gcc", "-O2", *FLAGS, "-c", str(source), "-o", str(objects / f"{source.stem}.o")], check=True)
        limits = measure(objects)
        # A sanitizer that cannot run on this machine would count every survivor as found.
        failure = run_sanitizers([str(ROOT / "src" / file) for file in FILES], objects / "sanitized")
        if failure is not None:
            sys.exit(f"the unchanged library fails: {failure}")
        with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
            futures = {pool.submit(run_mutant, mutant, objects, limits): i for i, mutant in enumerate(mutants)}
            for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
                results[futures[future]] = future.result()
                if done % 50 == 0:
                    print(f"{done} of {len(mutants)}", file=sys.stderr, flush=True)

    known = explanations()
    built = {i: result for i, result in results.items() if result != "does not compile"}
    survivors = [mutants[i] for i, result in sorted(built.items()) if result == "survived"]
    unexplained = [mutant for mutant in survivors if mutant.key not in known]
    print(f"mutants: {len(built)}")
    print(f"found: {len(built) - len(survivors)}")
    print(f"without effect, explained in docs/mutants.md: {len(survivors) - len(unexplained)}")
    print(f"not found: {len(unexplained)}")
    for mutant in unexplained:
        print(f"- {mutant.key}   (line {mutant.line})")
    if options.output:
        content = {
            "tree": tree_digest(),
            "mutants": [{"file": m.file, "line": m.line, "key": m.key, "result": results[i]} for i, m in enumerate(mutants)],
        }
        options.output.write_text(json.dumps(content, indent=1) + "\n", encoding="utf-8")
    return 0 if not unexplained else 1


if __name__ == "__main__":
    sys.exit(main())
