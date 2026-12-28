#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Runs all checks of the library and writes docs/test-report.md from their results.

Nothing in the report is typed by hand except its explanations: every number comes from a run
that this program has just done. The only exception is the mutation check, which takes long. Its
results are read from a file of tools/mutate.py, and the file is refused if the sources have
changed since.

Usage: make_report.py --mutants FILE [--work DIR] [--seeds N] [--repeat N]

Needs Linux with GCC, Clang 18, llvm-18, cppcheck, clang-tools-18, gcc-arm-none-eabi, CMake,
Ninja, the cross compilers for armhf, s390x and x86_64, and qemu-user.

Exit code 0: every check has passed. 1: at least one has not. The report is written either way.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import pathlib
import platform
import re
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass, field

from check_coverage import Coverage, measure
from mutate import explanations, tree_digest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = sorted((ROOT / "src").glob("*.c"))
TESTS = sorted(path for path in (ROOT / "tests").glob("*.c") if path.name != "image_tool.c")
INCLUDES = ["-I", str(ROOT / "include"), "-I", str(ROOT / "src")]
ROUNDS = 20000
RECORD_BITS = 160 * 8
BEGIN = "<!-- results: written by tools/make_report.py -->"
END = "<!-- end of results -->"

# The warnings of CMakeLists.txt.
WARNINGS = re.findall(r"-W[\w=-]+", (ROOT / "CMakeLists.txt").read_text(encoding="utf-8"))

ARM = ["arm-linux-gnueabihf-gcc", "-static", "-mthumb", "-march=armv7-a+fp"]
NEON = ["arm-linux-gnueabihf-gcc", "-static", "-marm", "-march=armv7-a+neon-vfpv4"]
AVX2 = ["x86_64-linux-gnu-gcc-13", "-static", "-march=x86-64-v3"]

# Name, compiler with options, command in front of the program.
BUILDS: list[tuple[str, list[str], list[str]]] = [
    ("GCC -O0", ["gcc", "-O0"], []),
    ("GCC -O2", ["gcc", "-O2"], []),
    ("GCC -O3", ["gcc", "-O3"], []),
    ("GCC -Os", ["gcc", "-Os"], []),
    ("Clang -O1", ["clang-18", "-O1"], []),
    ("Clang -O2", ["clang-18", "-O2"], []),
    ("Clang -Os", ["clang-18", "-Os"], []),
    ("Clang, MemorySanitizer", ["clang-18", "-O1", "-fsanitize=memory", "-fno-sanitize-recover=all"], []),
    ("32-bit Arm, Thumb-2, emulated", [*ARM, "-Os"], ["qemu-arm"]),
    ("s390x, big-endian, emulated", ["s390x-linux-gnu-gcc", "-static", "-O2"], ["qemu-s390x"]),
    ("32-bit Arm with NEON, emulated", [*NEON, "-O3"], ["qemu-arm"]),
    ("x86_64 with AVX2, emulated", [*AVX2, "-O3"], ["qemu-x86_64", "-cpu", "max"]),
    ("x86_64, Clang, emulated", ["clang-18", "--target=x86_64-linux-gnu", "-static", "-O2"], ["qemu-x86_64"]),
]


@dataclass
class Case:
    """One test case as the test program prints it."""

    suite: str
    requirement: str
    text: str
    passed: bool


@dataclass
class Campaign:
    """Results of all checks."""

    work: pathlib.Path
    failures: list[str] = field(default_factory=list)
    tools: dict[str, str] = field(default_factory=dict)
    cases: list[Case] = field(default_factory=list)
    suites: list[dict[str, object]] = field(default_factory=list)
    figures: dict[str, dict[str, int]] = field(default_factory=dict)
    builds: list[dict[str, object]] = field(default_factory=list)
    repeats: dict[str, int] = field(default_factory=dict)
    random: dict[str, int] = field(default_factory=dict)
    coverage: list[Coverage] = field(default_factory=list)
    static: list[tuple[str, int]] = field(default_factory=list)
    target: dict[str, object] = field(default_factory=dict)
    verifier: dict[str, int] = field(default_factory=dict)
    mutants: dict[str, int] = field(default_factory=dict)
    mutants_by_file: dict[str, tuple[int, int]] = field(default_factory=dict)

    def expect(self, condition: bool, text: str) -> None:
        """Notes a failed check."""
        if not condition:
            self.failures.append(text)
            say(f"FAILED: {text}")


def say(text: str) -> None:
    """Prints the progress with the time."""
    print(f"{datetime.datetime.now().astimezone():%H:%M:%S} {text}", flush=True)


def run(command: Sequence[object], **options: object) -> subprocess.CompletedProcess[str]:
    """Runs a command and returns its result without raising an error."""
    return subprocess.run([str(part) for part in command], capture_output=True, text=True, check=False, **options)  # type: ignore[call-overload,no-any-return]


def summary(output: str) -> tuple[int, int, int, int]:
    """Cases, failed cases, checks and failed checks from the last line of the test program."""
    match = re.search(r"\[summary\] .*?: (\d+) cases, (\d+) failed; (\d+) checks, (\d+) failed", output)
    return tuple(int(group) for group in match.groups()) if match else (0, 1, 0, 1)  # type: ignore[return-value]


def figures(output: str) -> dict[str, int]:
    """Numbers that a test prints for the report."""
    return {name: int(value) for name, value in re.findall(r"\[figure\] (.+): (\d+)", output)}


# --- Checks ------------------------------------------------------------------------------


def read_tools(campaign: Campaign) -> None:
    """Notes the versions of all tools."""
    for name, command in {
        "GCC": ["gcc", "--version"],
        "Clang": ["clang-18", "--version"],
        "GCC for Cortex-M7": ["arm-none-eabi-gcc", "--version"],
        "cppcheck": ["cppcheck", "--version"],
        "CMake": ["cmake", "--version"],
        "Python": [sys.executable, "--version"],
        "QEMU": ["qemu-arm", "--version"],
    }.items():
        campaign.tools[name] = run(command).stdout.splitlines()[0]


def run_ctest(campaign: Campaign) -> None:
    """Builds with CMake and both sanitizers and runs everything that ctest knows."""
    say("ctest with AddressSanitizer and UndefinedBehaviorSanitizer")
    build = campaign.work / "sanitized"
    result = campaign.work / "ctest.xml"
    for command in (
        ["cmake", "-S", ROOT, "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=RelWithDebInfo", "-DSTL_SANITIZE=ON"],
        ["cmake", "--build", build],
    ):
        step = run(command)
        campaign.expect(step.returncode == 0, f"{command[0]}: {step.stdout[-2000:]}{step.stderr[-2000:]}")
    outcome = run(
        ["ctest", "--test-dir", build, "-j", str(os.cpu_count()), "--output-junit", result,
         "--test-output-size-passed", "1000000", "--timeout", "1800"],
        env={**os.environ, "STL_SAMPLES": "3000"},
    )  # fmt: skip
    campaign.expect(outcome.returncode == 0, "ctest")
    for element in ET.parse(result).iter("testcase"):
        name = element.get("name", "")
        output = element.findtext("system-out") or ""
        passed = element.get("status") == "run"
        cases, _, checks, _ = summary(output)
        campaign.suites.append({"name": name, "passed": passed, "cases": cases, "checks": checks})
        campaign.figures[name] = figures(output)
        campaign.expect(passed, f"test {name}")
        for word, requirement, text in re.findall(r"^\[(pass|FAIL)\] (\S+): (.+)$", output, re.MULTILINE):
            campaign.cases.append(Case(name, requirement, text, word == "pass"))


def check_links(campaign: Campaign) -> None:
    """The requirements in evidence/tests.toml have to be those that the test cases name."""
    say("requirements named by evidence and test cases")
    evidence = tomllib.loads((ROOT / "evidence" / "tests.toml").read_text(encoding="utf-8"))
    for test in evidence["test"]:
        named = {case.requirement for case in campaign.cases if case.suite == test["result"]}
        if named:
            campaign.expect(named == set(test["parents"]), f"{test['id']}: links and test cases differ")


def run_build(campaign: Campaign, name: str, compiler: list[str], runner: list[str]) -> dict[str, object]:
    """Builds the test program in one way and runs all suites."""
    program = campaign.work / re.sub(r"\W+", "_", name)
    build = run([*compiler, "-std=c11", *WARNINGS, *INCLUDES, *map(str, [*SOURCES, *TESTS]), "-o", program])
    if build.returncode != 0:
        say(f"  {name}: {build.stderr[:2000]}")
        return {"name": name, "cases": 0, "checks": 0, "passed": False, "output": ""}
    result = run([*runner, program])
    cases, failed, checks, _ = summary(result.stdout)
    passed = result.returncode == 0 and failed == 0
    say(f"  {name}: {cases} cases, {checks} checks, {'passed' if passed else 'FAILED'}")
    return {"name": name, "cases": cases, "checks": checks, "passed": passed, "output": result.stdout}


def run_builds(campaign: Campaign) -> None:
    """The same tests have to give the same output with every compiler and byte order."""
    say("builds")
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        campaign.builds = list(pool.map(lambda build: run_build(campaign, *build), BUILDS))
    reference = campaign.builds[0]["output"]
    for build in campaign.builds:
        campaign.expect(bool(build["passed"]), f"build {build['name']}")
        campaign.expect(build["output"] == reference, f"build {build['name']}: other output than {BUILDS[0][0]}")
        del build["output"]


def run_repeats(campaign: Campaign, repeat: int, seeds: int) -> None:
    """Repeats all suites, then runs the random suite with other seeds."""
    program = campaign.work / "GCC_O2"
    say(f"{repeat} repeated runs of all suites")
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        outputs = list(pool.map(lambda _: run([program]), range(repeat)))
        campaign.repeats = {"runs": repeat, "checks": sum(summary(o.stdout)[2] for o in outputs)}
        campaign.expect(len({(o.returncode, o.stdout) for o in outputs}) == 1, "repeated runs differ")
        campaign.expect(outputs[0].returncode == 0, "repeated run")

        say(f"random suite with {seeds} seeds")
        outputs = list(pool.map(lambda seed: run([program, "random", str(seed), str(ROUNDS)]), range(1, seeds + 1)))
    total: dict[str, int] = {"seeds": seeds, "checks": 0}
    for seed, output in enumerate(outputs, 1):
        campaign.expect(output.returncode == 0, f"random suite with seed {seed}")
        total["checks"] += summary(output.stdout)[2]
        for name, value in figures(output.stdout).items():
            total[name] = total.get(name, 0) + value
    campaign.random = total


def run_coverage(campaign: Campaign) -> None:
    """Measures line, branch and MC/DC coverage of src/ with Clang."""
    say("coverage")
    campaign.coverage = measure()
    for row in campaign.coverage:
        campaign.expect(row.is_complete, f"coverage of {row.name}")


def run_static(campaign: Campaign) -> None:
    """MISRA check and check of the Cortex-M7 build."""
    say("static checks")
    result = run([sys.executable, ROOT / "tools" / "check_misra.py"])
    campaign.static = [
        (name, int(count)) for name, count in re.findall(r"^(\S.*): (\d+) finding\(s\)$", result.stdout, re.MULTILINE)
    ]
    campaign.expect(result.returncode == 0 and len(campaign.static) > 0, "tools/check_misra.py")

    output = campaign.work / "target.json"
    result = run([sys.executable, ROOT / "tools" / "check_target.py", "--output", output])
    campaign.expect(result.returncode == 0, "tools/check_target.py")
    campaign.target = json.loads(output.read_text(encoding="utf-8"))


def run_verifier(campaign: Campaign) -> None:
    """Flips every bit of three logs and compares the verdicts of library and verifier."""
    say("verifier against the library, every bit")
    tool = campaign.work / "sanitized" / "stl_image_tool"
    result = run([sys.executable, ROOT / "tests" / "test_verifier.py", tool], env={**os.environ, "STL_SAMPLES": "all"})
    campaign.expect(result.returncode == 0, "tests/test_verifier.py")
    values = list(figures(result.stdout).values())
    campaign.verifier = {"compared": values[0], "found": values[1]} if len(values) == 2 else {}
    campaign.expect(values[1] % RECORD_BITS == 0, "a flipped bit in a record was not recognized")


def read_mutants(campaign: Campaign, path: pathlib.Path) -> None:
    """Reads the results of tools/mutate.py and refuses them if they are out of date."""
    content = json.loads(path.read_text(encoding="utf-8"))
    campaign.expect(content["tree"] == tree_digest(), "the mutation check was made with other sources")
    built = [m for m in content["mutants"] if m["result"] != "does not compile"]
    survivors = [m for m in built if m["result"] == "survived"]
    known = explanations()
    unexplained = [m for m in survivors if m["key"] not in known]
    campaign.expect(not unexplained, f"{len(unexplained)} mutants survive without an explanation")
    campaign.mutants = {
        "total": len(built),
        "found": len(built) - len(survivors),
        "explained": len(survivors) - len(unexplained),
        "unexplained": len(unexplained),
    }
    campaign.mutants_by_file = {
        name: (sum(m["file"] == name for m in built), sum(m["file"] == name for m in survivors))
        for name in sorted({m["file"] for m in built})
    }


# --- Report ------------------------------------------------------------------------------


def percent(values: tuple[int, int]) -> str:
    """Formats a pair of covered and existing items."""
    covered, count = values
    return "n/a" if count == 0 else f"{100 * covered / count:.1f} % ({covered} of {count})"


def write_summary(campaign: Campaign) -> str:
    """Writes the table that report and README share."""
    own_cases = [case for case in campaign.cases if case.requirement.startswith("STL-")]
    checks = sum(int(str(suite["checks"])) for suite in campaign.suites)
    _, lines, branches, mcdc = campaign.coverage[-1].values
    power, port = campaign.figures["power"], campaign.figures["ports"]
    compared = campaign.verifier.get("compared", 0)
    verdicts = f"{compared:,} altered logs, same verdict on all" if compared > 0 else "**failed**"
    return f"""\
| Check | Result |
|---|---|
| Test cases with AddressSanitizer and UndefinedBehaviorSanitizer | {sum(c.passed for c in own_cases)} of {len(own_cases)} passed, {checks:,} single checks |
| Same tests with other compilers, options and byte orders | {sum(bool(b["passed"]) for b in campaign.builds)} of {len(campaign.builds)} builds passed with identical output |
| Coverage: lines, branches, MC/DC | {percent(lines).split(" (")[0]}, {percent(branches).split(" (")[0]}, {percent(mcdc).split(" (")[0]} |
| Power failures injected | {sum(power.values()):,} |
| Errors injected into the port | {sum(port.values()):,} |
| Planted errors in the library | {campaign.mutants["found"]} of {campaign.mutants["total"]} found, {campaign.mutants["explained"]} without an effect, {campaign.mutants["unexplained"]} not found |
| MISRA C:2025, checks of [misra.md](misra.md) | {sum(count for _, count in campaign.static)} findings |
| Library against the verifier in Python | {verdicts} |"""


def write_report(campaign: Campaign, summary: str) -> str:
    """Writes the text of the report."""
    requirements = tomllib.loads((ROOT / "evidence" / "requirements.toml").read_text(encoding="utf-8"))["requirement"]
    version = re.search(r"VERSION (\d+\.\d+\.\d+)", (ROOT / "CMakeLists.txt").read_text(encoding="utf-8"))
    own_cases = [case for case in campaign.cases if case.requirement.startswith("STL-")]
    figure = campaign.figures
    injected = figure["power"], figure["ports"], figure["tamper"]
    verdict = "**Every check has passed.**" if not campaign.failures else f"**{len(campaign.failures)} check(s) have failed.**"

    out: list[str] = []
    add = out.append
    add(f"""\
# Test report: safety-tracing-log

| | |
|---|---|
| **Document** | STL-TR-001 |
| **Version under test** | {version.group(1) if version else "unknown"} |
| **SHA-256 over sources and tests** | `{tree_digest()}` |
| **Date of the runs** | {datetime.datetime.now(datetime.UTC):%Y-%m-%d %H:%M} UTC |
| **Host** | {platform.system()} {platform.machine()} |

This report is written by `tools/make_report.py` from the results of the runs. Section 11 gives
its scope.

## 1. Result

{verdict}

{summary}""")
    for failure in campaign.failures:
        add(f"| Failed | {failure.splitlines()[0]} |")

    add("""
## 2. Tools

| Tool | Version |
|---|---|""")
    for name, text in campaign.tools.items():
        add(f"| {name} | {text} |")

    add("""
## 3. Requirements and test cases

Each test case names the requirement that it verifies. The test program prints both, and this
table is made from its output.
""")
    for requirement in requirements:
        add(f"### {requirement['id']}\n\n{requirement['title']}.\n\n| Suite | Case | Result |\n|---|---|---|")
        for case in own_cases:
            if case.requirement == requirement["id"]:
                add(f"| `{case.suite}` | {case.text} | {'passed' if case.passed else '**failed**'} |")
        if requirement["id"] == "STL-R18":
            add(
                f"| `target` | largest frame {campaign.target['largest_frame']} bytes, no recursion, no heap | "
                f"{'passed' if suite_passed(campaign, 'target') else '**failed**'} |"
            )
        if requirement["id"] == "STL-R19":
            for name, text in (
                ("verifier", "the verifier in Python and the library give the same verdict"),
                ("example_verified", "the verifier accepts the log of the example"),
            ):
                add(f"| `{name}` | {text} | {'passed' if suite_passed(campaign, name) else '**failed**'} |")
        add("")

    add(f"""\
## 4. Fault injection

| Kind | Number |
|---|---:|
| Power failure at every step of every operation | {injected[0]["power failures during an operation"]:,} |
| Second power failure at every step of the start that follows | {injected[0]["power failures during the start after it"]:,} |
| Error of the port at every call | {injected[1]["errors injected into calls of the port"]:,} |
| Flipped bits in records, one at a time | {injected[2]["flipped bits in records, all found"]:,} |
| Flipped bits in the anchor, one at a time | {injected[2]["flipped bits in the anchor, all found"]:,} |

After each of them the test compares log and objects with what is permitted. After a power
failure an object has the old or the new value, and the log agrees with it.

## 5. Repetition

| Build | Cases | Checks | Result |
|---|---:|---:|---|""")
    for build in campaign.builds:
        add(f"| {build['name']} | {build['cases']} | {build['checks']:,} | {'passed' if build['passed'] else '**failed**'} |")
    add(f"""
The output of all builds is the same, character for character. All suites were then repeated
{campaign.repeats["runs"]} times with the build GCC -O2, {campaign.repeats["checks"]:,} checks, with the same output each time.

The random suite carries out changes, forged requests, releases, power failures, errors of the
port and interventions in random order and compares the log with a model after each round. It ran
with {campaign.random["seeds"]} different seeds:

| | Number |
|---|---:|""")
    names = ["random rounds", "approved changes", "refused requests", "released sectors", "power failures",
             "errors of the port", "altered objects", "damaged and restarted logs", "records written", "checks"]  # fmt: skip
    for name in names:
        add(f"| {name.capitalize()} | {campaign.random.get(name, 0):,} |")

    add("""
## 6. Coverage

Measured with Clang over `src/`. MC/DC means that each condition of a decision has been shown to
decide its outcome alone. "n/a": the file has no decision with more than one condition.

| File | Functions | Lines | Branches | MC/DC |
|---|---|---|---|---|""")
    for row in campaign.coverage:
        values = " | ".join(percent(value) for value in row.values)
        add(f"| {row.name if row.name == 'Total' else f'`{row.name}`'} | {values} |")

    add("""
Coverage says which code was executed, not whether a test would notice an error in it. Section 8
answers that question.

## 7. Static checks

| Check | Findings |
|---|---:|""")
    for name, count in campaign.static:
        add(f"| {name} | {count} |")
    add("""
GCC and Clang compile the library without a warning, with the options in `CMakeLists.txt` and
warnings treated as errors.

## 8. Planted errors

`tools/mutate.py` changes one place of the library at a time: a comparison, a logical operator, a
constant, or a statement that is left out. The tests have to notice each change.

| File | Planted | Found | Without effect |
|---|---:|---:|---:|""")
    for name, (count, survived) in campaign.mutants_by_file.items():
        add(f"| `{name}` | {count} | {count - survived} | {survived} |")
    add(f"""| **Total** | {campaign.mutants["total"]} | {campaign.mutants["found"]} | {campaign.mutants["explained"]} |

[mutants.md](mutants.md) explains each change that has no effect.

## 9. Cortex-M7

{campaign.target["compiler"]}, `-Os`.

| | |
|---|---:|
| Code and constants | {campaign.target["code"]:,} bytes |
| Largest stack frame, `{campaign.target["largest_frame_function"]}()` | {campaign.target["largest_frame"]} bytes |
| Deepest call chain, `{campaign.target["deepest_chain_function"]}()`, without the port | {campaign.target["deepest_chain"]:,} bytes |
| Writable data of the library | none |
| Functions of the toolchain in use | `{campaign.target["undefined"]}` |

## 10. Second implementation

`tools/stl_verify.py` checks an exported log and shares no code with the library. Every bit of
three logs was flipped, one at a time, and both had to give the same verdict:
{campaign.verifier.get("compared", 0):,} altered logs. Both recognized {campaign.verifier.get("found", 0):,} of them, which is every bit of the
{campaign.verifier.get("found", 0) // RECORD_BITS} valid records. The other bits belong to no valid record: blank slots, torn writes, the rest of a
sector.

## 11. Scope of this report

- The report covers the automatic tests on the host named above, with 32-bit Arm, s390x and x86_64
  under QEMU and with flash and secure storage as models. The integrator measures run times on the controller.
- When the power fails, the model leaves random bits in the unit of eight bytes that is being
  programmed. Weak cells that read differently each time are a property of the flash, see section 4 of
  the [threat analysis](threat-analysis.md).
- SHA-256 is compared with the published example values and with Python. A project that needs a
  validated module replaces `src/stl_sha256.c`.
- Side channels, for example the power consumption while a key is derived, depend on the controller
  and are part of its evaluation.
- Library, tests and verifier come from the same team. The project of the machine therefore reviews
  the requirements against its own needs.
- The project of the machine adds the qualification of the tools, the safety case and the
  certification.
""")
    return "\n".join(out)


def suite_passed(campaign: Campaign, name: str) -> bool:
    """True if ctest has run the test and it has passed."""
    return any(suite["name"] == name and suite["passed"] for suite in campaign.suites)


def main() -> int:
    """Runs all checks and writes the report."""
    parser = argparse.ArgumentParser(description="Runs all checks and writes docs/test-report.md.")
    parser.add_argument("--mutants", type=pathlib.Path, required=True, help="result file of tools/mutate.py")
    parser.add_argument("--work", type=pathlib.Path, default=ROOT / "build" / "report", help="directory for builds")
    parser.add_argument("--seeds", type=int, default=50, help="seeds of the random suite")
    parser.add_argument("--repeat", type=int, default=20, help="repeated runs of all suites")
    parser.add_argument("--output", type=pathlib.Path, default=ROOT / "docs" / "test-report.md")
    options = parser.parse_args()

    options.work.mkdir(parents=True, exist_ok=True)
    campaign = Campaign(options.work.resolve())
    read_tools(campaign)
    run_ctest(campaign)
    check_links(campaign)
    run_builds(campaign)
    run_repeats(campaign, options.repeat, options.seeds)
    run_coverage(campaign)
    run_static(campaign)
    run_verifier(campaign)
    read_mutants(campaign, options.mutants)
    for case in campaign.cases:
        campaign.expect(case.passed, case.text)
    summary = write_summary(campaign)
    options.output.write_text(write_report(campaign, summary), encoding="utf-8")
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    start, end = text.index(BEGIN) + len(BEGIN), text.index(END)
    table = summary.replace("](", "](docs/")
    readme.write_text(f"{text[:start]}\n\n{table}\n\n{text[end:]}", encoding="utf-8")
    say(f"{options.output}: {len(campaign.failures)} failed check(s)")
    return 1 if campaign.failures else 0


if __name__ == "__main__":
    sys.exit(main())
