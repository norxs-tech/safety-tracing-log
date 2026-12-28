#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Builds the library for the Cortex-M7 and checks what a small controller cannot forgive.

- Every stack frame has a fixed size of at most 512 bytes.
- No function calls itself, directly or through others.
- stl_bytes_wipe_stack() reaches as deep as the functions whose traces it wipes.
- The library asks the toolchain for memcpy() only: no heap, no other library function.
- It has no writable data of its own.

It also prints the code size and the deepest call chain, without the functions of the port.

Exit code 0: all conditions hold. 1: at least one does not. 2: the build failed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PREFIX = "arm-none-eabi-"
FRAME_LIMIT = 512
PERMITTED_SYMBOLS = {"memcpy"}
WIPE = "stl_bytes_wipe_stack"
FLAGS = [
    "-std=c11", "-mcpu=cortex-m7", "-mthumb", "-Os", "-ffreestanding", "-ffunction-sections",
    "-fdata-sections", "-fstack-usage", "-fcallgraph-info=su", "-Wall", "-Wextra", "-Werror",
]  # fmt: skip


def build(directory: pathlib.Path) -> list[pathlib.Path]:
    """Compiles all files of the library and returns the objects."""
    objects = []
    for source in sorted((ROOT / "src").glob("*.c")):
        target = directory / f"{source.stem}.o"
        subprocess.run(
            [f"{PREFIX}gcc", *FLAGS, "-I", ROOT / "include", "-I", ROOT / "src", "-c", source, "-o", target],
            check=True,
        )
        objects.append(target)
    return objects


def stack_frames(directory: pathlib.Path) -> tuple[dict[str, int], list[str]]:
    """Reads the size of every frame. Returns the frames and those without a fixed size."""
    frames = {}
    unknown = []
    for path in directory.glob("*.su"):
        for line in path.read_text(encoding="utf-8").splitlines():
            place, size, kind = line.split("\t")
            name = place.rsplit(":", 1)[1]
            frames[name] = int(size)
            if kind != "static":
                unknown.append(name)
    return frames, unknown


def call_graph(directory: pathlib.Path) -> dict[str, set[str]]:
    """Reads who calls whom. Calls through pointers go to the port and are left out."""
    calls: dict[str, set[str]] = {}
    for path in directory.glob("*.ci"):
        text = path.read_text(encoding="utf-8")
        for source, target in re.findall(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"', text):
            caller, callee = source.rsplit(":", 1)[-1], target.rsplit(":", 1)[-1]
            if callee != "__indirect_call":
                calls.setdefault(caller, set()).add(callee)
    return calls


def deepest(name: str, frames: dict[str, int], calls: dict[str, set[str]], above: tuple[str, ...] = ()) -> int:
    """Stack of a function and the functions below it. Raises RecursionError for a loop."""
    if name in above:
        raise RecursionError(" -> ".join([*above, name]))
    below = [deepest(callee, frames, calls, (*above, name)) for callee in calls.get(name, ())]
    return frames.get(name, 0) + max(below, default=0)


def not_wiped(frames: dict[str, int], calls: dict[str, set[str]]) -> list[str]:
    """Functions that use more stack than is wiped after them."""
    findings = []
    for caller in sorted(name for name, callees in calls.items() if WIPE in callees):
        for callee in sorted(calls[caller] - {WIPE}):
            depth = deepest(callee, frames, calls)
            if depth > frames[WIPE]:
                findings.append(f"{callee}: {depth} bytes of stack, {caller}() wipes {frames[WIPE]}")
    return findings


def main() -> int:
    """Builds, checks and prints the result."""
    parser = argparse.ArgumentParser(description="Checks of the Cortex-M7 build.")
    parser.add_argument("--output", type=pathlib.Path, help="write the figures as JSON")
    options = parser.parse_args()

    if shutil.which(f"{PREFIX}gcc") is None:
        print(f"{PREFIX}gcc is missing", file=sys.stderr)
        return 2

    findings = []
    with tempfile.TemporaryDirectory() as name:
        directory = pathlib.Path(name)
        try:
            objects = build(directory)
        except subprocess.CalledProcessError:
            return 2
        frames, unknown = stack_frames(directory)
        calls = call_graph(directory)

        total = {"text": 0, "data": 0, "bss": 0}
        sizes = subprocess.run([f"{PREFIX}size", *objects], capture_output=True, text=True, check=True).stdout
        for line in sizes.splitlines()[1:]:
            for section, value in zip(total, line.split(), strict=False):
                total[section] += int(value)

        library = directory / "stl.o"
        subprocess.run([f"{PREFIX}ld", "-r", *objects, "-o", library], check=True)
        symbols = subprocess.run([f"{PREFIX}nm", "-u", library], capture_output=True, text=True, check=True)
        undefined = {line.split()[-1] for line in symbols.stdout.splitlines()}

    findings += [f"{function}: the stack frame has no fixed size" for function in unknown]
    findings += [
        f"{function}: {size} bytes of stack, limit {FRAME_LIMIT}"
        for function, size in sorted(frames.items())
        if size > FRAME_LIMIT
    ]
    findings += [f"undefined symbol {symbol}" for symbol in sorted(undefined - PERMITTED_SYMBOLS)]
    if total["data"] + total["bss"] > 0:
        findings.append("the library has writable data of its own")
    depth = {}
    for function in frames:
        try:
            depth[function] = deepest(function, frames, calls)
        except RecursionError as error:
            findings.append(f"recursion: {error}")
    if len(depth) == len(frames):
        findings += not_wiped(frames, calls)

    version = subprocess.run([f"{PREFIX}gcc", "--version"], capture_output=True, text=True, check=True).stdout
    largest = max(frames, key=lambda function: frames[function])
    chain = max(depth, key=lambda function: depth[function], default="")
    figures = {
        "compiler": version.splitlines()[0],
        "code": total["text"],
        "largest_frame": frames[largest],
        "largest_frame_function": largest,
        "deepest_chain": depth.get(chain, 0),
        "deepest_chain_function": chain,
        "functions": len(frames),
        "undefined": ", ".join(sorted(undefined)),
    }
    print(f"code and constants: {total['text']} bytes")
    print(f"largest stack frame: {frames[largest]} bytes in {largest}()")
    print(f"deepest call chain: {depth.get(chain, 0)} bytes from {chain}() downwards, without the port")
    print(f"functions of the toolchain in use: {', '.join(sorted(undefined)) or 'none'}")
    for finding in findings:
        print(f"finding: {finding}")
    if options.output:
        options.output.write_text(json.dumps(figures, indent=1) + "\n", encoding="utf-8")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
