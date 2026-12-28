#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Compares the external verifier with the device.

Usage: test_verifier.py <stl_image_tool>

The environment variable STL_SAMPLES sets how many bits per scenario are flipped. "all" flips
every bit of the flash and takes some minutes.
"""

import os
import pathlib
import random
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import stl_verify

KEY = bytes.fromhex("102132435465768798a9bacbdcedfe0f1e2d3c4b5a69788796a5b4c3d2e1f00f")
DEVICE = b"TEST-DEVICE-0001"
NONCE = b"\x42" * 32
SECTOR = 1024
SCENARIOS = ("plain", "torn", "ring")
SAMPLES = os.environ.get("STL_SAMPLES", "3000")

tool = ""


class VerifierTest(unittest.TestCase):
    """Requirement STL-R19: the format is documented well enough for a second implementation."""

    flash: dict[str, bytes]
    statement: dict[str, bytes]
    verdicts: dict[str, bytes]

    @classmethod
    def setUpClass(cls) -> None:
        with tempfile.TemporaryDirectory() as name:
            subprocess.run([tool, name], check=True)
            directory = pathlib.Path(name)
            read = {
                suffix: {s: (directory / f"{s}.{suffix}").read_bytes() for s in (*SCENARIOS, "empty")}
                for suffix in ("flash", "statement", "verdicts")
            }
        cls.flash, cls.statement, cls.verdicts = read["flash"], read["statement"], read["verdicts"]

    def verify(
        self, flash: bytes, statement: bytes | None = None, nonce: bytes | None = NONCE, key: bytes = KEY, device: bytes = DEVICE
    ) -> stl_verify.Report:
        return stl_verify.Verifier(flash, SECTOR, key, device).verify(statement, nonce)

    def test_intact_logs(self) -> None:
        for name in (*SCENARIOS, "empty"):
            with self.subTest(name):
                report = self.verify(self.flash[name], self.statement[name])
                self.assertEqual(report.findings, [])

    def test_content(self) -> None:
        records = self.verify(self.flash["plain"], self.statement["plain"]).records
        names = [record.event_name for record in records]
        self.assertEqual(names, ["baseline"] * 3 + ["change", "rejected", "application 64"])
        self.assertEqual(stl_verify.describe_value(records[3].before), "1500")
        self.assertEqual(stl_verify.describe_value(records[3].after), "800")
        self.assertEqual(stl_verify.OUTCOMES[records[4].outcome], "out of range")

    def test_same_verdict_as_the_device(self) -> None:
        """Flips single bits all over the flash. Both sides have to agree on each of them."""
        choice = random.Random(20261223)
        compared = 0
        found = 0
        for name in SCENARIOS:
            size = len(self.flash[name]) * 8
            samples = size if SAMPLES == "all" else int(SAMPLES)
            for bit in choice.sample(range(size), samples):
                altered = bytearray(self.flash[name])
                altered[bit // 8] ^= 1 << (bit % 8)
                report = self.verify(bytes(altered), self.statement[name])
                expected = self.verdicts[name][bit] == ord("1")
                self.assertEqual(not report.intact, expected, f"{name}, bit {bit}: {report.findings}")
                compared += 1
                found += expected
        self.assertGreater(found, compared // 10)
        self.assertLess(found, compared)
        print(f"[figure] flipped bits compared between device and verifier: {compared}")
        print(f"[figure] of these, found by both: {found}")

    def test_end_cut_off(self) -> None:
        """Only the statement shows that the newest records are missing."""
        flash = bytearray(self.flash["plain"])
        flash[5 * 160 : 6 * 160] = b"\xff" * 160
        self.assertTrue(self.verify(bytes(flash)).intact)
        self.assertFalse(self.verify(bytes(flash), self.statement["plain"]).intact)

    def test_statement(self) -> None:
        flash, statement = self.flash["plain"], self.statement["plain"]
        self.assertFalse(self.verify(flash, statement, b"\x43" * 32).intact)
        self.assertFalse(self.verify(flash, self.statement["torn"]).intact)
        for index in range(8, len(statement)):
            altered = bytearray(statement)
            altered[index] ^= 1
            self.assertFalse(self.verify(flash, bytes(altered)).intact, f"byte {index}")
        with self.assertRaises(stl_verify.InputError):
            self.verify(flash, b"TLST")

    def test_wrong_key_or_device(self) -> None:
        other = bytes([KEY[0] ^ 1]) + KEY[1:]
        self.assertFalse(self.verify(self.flash["plain"], key=other).intact)
        self.assertFalse(self.verify(self.flash["plain"], device=b"TEST-DEVICE-0002").intact)

    def test_forged_number(self) -> None:
        """A record with a huge number is refused without calculating millions of keys."""
        flash = bytearray(self.flash["plain"])
        flash[2 * 160 + 8 : 2 * 160 + 12] = b"\xff\xff\xff\xff"
        self.assertFalse(self.verify(bytes(flash)).intact)

    def test_input_errors(self) -> None:
        for flash, key, device in (
            (b"", KEY, DEVICE),
            (b"\xff" * 1000, KEY, DEVICE),
            (b"\xff" * 1024, KEY[:31], DEVICE),
            (b"\xff" * 1024, KEY, DEVICE[:15]),
        ):
            with self.assertRaises(stl_verify.InputError):
                stl_verify.Verifier(flash, SECTOR, key, device)

    def test_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            directory = pathlib.Path(name)
            (directory / "flash").write_bytes(self.flash["plain"])
            (directory / "statement").write_bytes(self.statement["plain"])
            (directory / "key").write_text(KEY.hex() + "\n", encoding="ascii")
            arguments = [
                str(directory / "flash"),
                "--sector-size",
                "1024",
                "--key",
                f"@{directory / 'key'}",
                "--device-id",
                DEVICE.hex(),
                "--statement",
                str(directory / "statement"),
                "--nonce",
                NONCE.hex(),
                "--csv",
                str(directory / "log.csv"),
                "--json",
                str(directory / "log.json"),
            ]
            self.assertEqual(stl_verify.main(arguments), 0)
            self.assertEqual(len((directory / "log.csv").read_text(encoding="utf-8").splitlines()), 7)
            self.assertIn('"intact": true', (directory / "log.json").read_text(encoding="utf-8"))
            self.assertEqual(stl_verify.main([*arguments[:-6], "--key", "xyz"]), 2)
            self.assertEqual(stl_verify.main([*arguments, "--device-id", "00" * 16]), 1)


if __name__ == "__main__":
    tool = sys.argv.pop(1)
    unittest.main(verbosity=2)
