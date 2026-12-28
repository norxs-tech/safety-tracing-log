#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
"""Verifies an exported tracing log outside the device.

The program follows docs/format.md and shares no code with the library. It needs the
flash content, the device key that the manufacturer kept, and the identity of the device. With
a statement from the device it also proves that no records were cut off at the end.

Exit code 0: nothing found. 1: at least one finding. 2: the input cannot be used.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import hmac
import json
import pathlib
import struct
import sys
from dataclasses import dataclass, field

RECORD_SIZE = 160
TAG_OFFSET = 128
STATEMENT_SIZE = 136
KEY_SIZE = 32
DEVICE_ID_SIZE = 16
NONCE_SIZE = 32
FORMAT_VERSION = 1

PURPOSE_SEAL = 1
PURPOSE_NEXT = 2
PURPOSE_STATEMENT = 3

EVENT_CHANGE = 2
EVENT_RELEASED = 8
EVENT_TORN = 9
EVENT_DAMAGE_ACCEPTED = 10

EVENTS = {
    1: "baseline",
    2: "change",
    3: "change failed",
    4: "change finished",
    5: "rejected",
    6: "mismatch",
    7: "carried",
    8: "released",
    9: "torn",
    10: "damage accepted",
}
OUTCOMES = {
    0: "done",
    1: "unknown object",
    2: "not approved",
    3: "out of range",
    4: "unsafe state",
    5: "store failed",
}
CLOCK_UPTIME = 1
CLOCK_SYNCED = 2

# Number of keys that are calculated at most. A forged record with a huge number must not keep
# the program busy for hours.
DEFAULT_LIMIT = 1_000_000


class InputError(Exception):
    """The files or parameters do not fit together."""


@dataclass(frozen=True)
class Record:
    """One record and the slot that holds it."""

    slot: int
    raw: bytes
    event: int
    outcome: int
    clock: int
    repeat: int
    sequence: int
    change: int
    time: int
    actor: int
    object: int
    before: bytes
    after: bytes
    previous: bytes

    @property
    def digest(self) -> bytes:
        return hashlib.sha256(self.raw).digest()

    @property
    def event_name(self) -> str:
        return EVENTS.get(self.event, f"application {self.event}")

    @property
    def time_text(self) -> str:
        if self.clock == CLOCK_SYNCED:
            try:
                moment = datetime.datetime.fromtimestamp(self.time, datetime.UTC)
                return moment.strftime("%Y-%m-%d %H:%M:%S UTC")
            except (OverflowError, ValueError, OSError):
                return f"{self.time} s since 1970"
        if self.clock == CLOCK_UPTIME:
            return f"{self.time} s after start"
        return "unknown"


@dataclass
class Report:
    """Result of a verification."""

    records: list[Record] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def intact(self) -> bool:
        return not self.findings


def derive(key: bytes, purpose: int) -> bytes:
    """Key for one purpose, see "Keys" in docs/format.md."""
    return hmac.digest(key, b"TL-KDF" + bytes([FORMAT_VERSION, purpose]), "sha256")


def genesis(device_id: bytes) -> bytes:
    """Digest that record zero names as its predecessor."""
    return hashlib.sha256(b"TL-START" + device_id).digest()


def parse(slot: int, raw: bytes) -> Record | None:
    """Reads the fields of a slot. Returns None if the mark or the version is wrong."""
    if raw[0:2] != b"TL" or raw[2] != FORMAT_VERSION:
        return None
    event, outcome, clock, repeat, sequence, change, time, actor, obj = struct.unpack_from("<BBBHIIQII", raw, 3)
    return Record(
        slot=slot,
        raw=raw,
        event=event,
        outcome=outcome,
        clock=clock,
        repeat=repeat,
        sequence=sequence,
        change=change,
        time=time,
        actor=actor,
        object=obj,
        before=raw[32:64],
        after=raw[64:96],
        previous=raw[96:128],
    )


class KeyChain:
    """Keys of the records, calculated from the device key in ascending order."""

    def __init__(self, device_key: bytes, limit: int) -> None:
        self._keys = [device_key]
        self._limit = limit

    def key(self, sequence: int) -> bytes | None:
        """Key of a record, or None if its number is beyond the limit."""
        if sequence > self._limit:
            return None
        while len(self._keys) <= sequence:
            self._keys.append(derive(self._keys[-1], PURPOSE_NEXT))
        return self._keys[sequence]

    def seals(self, record: Record) -> bool:
        """True if the tag of the record is right."""
        key = self.key(record.sequence)
        if key is None:
            return False
        tag = hmac.digest(derive(key, PURPOSE_SEAL), record.raw[:TAG_OFFSET], "sha256")
        return hmac.compare_digest(tag, record.raw[TAG_OFFSET:])


class Verifier:
    """Checks one flash image."""

    def __init__(self, flash: bytes, sector_size: int, key: bytes, device_id: bytes, limit: int = DEFAULT_LIMIT) -> None:
        if sector_size < RECORD_SIZE or not flash or len(flash) % sector_size != 0:
            raise InputError("the size of the flash image is not a multiple of the sector size")
        if len(key) != KEY_SIZE:
            raise InputError(f"the device key has to have {KEY_SIZE} bytes")
        if len(device_id) != DEVICE_ID_SIZE:
            raise InputError(f"the device identity has to have {DEVICE_ID_SIZE} bytes")
        self._device_id = device_id
        self._keys = KeyChain(key, limit)
        self._per_sector = sector_size // RECORD_SIZE
        self._slots: list[bytes] = []
        for start in range(0, len(flash), sector_size):
            for index in range(self._per_sector):
                offset = start + index * RECORD_SIZE
                self._slots.append(flash[offset : offset + RECORD_SIZE])

    def _is_blank(self, slot: int) -> bool:
        return self._slots[slot] == b"\xff" * RECORD_SIZE

    def _gap(self, older: int, newer: int) -> list[int]:
        """Slots between two records in the direction of the ring."""
        count = (newer - older - 1) % len(self._slots)
        return [(older + 1 + i) % len(self._slots) for i in range(count)]

    def verify(self, statement: bytes | None = None, nonce: bytes | None = None) -> Report:
        """Checks all records and, if given, the statement of the device."""
        report = Report()
        sealed: dict[int, Record] = {}
        for slot, raw in enumerate(self._slots):
            record = parse(slot, raw)
            if record is not None and self._keys.seals(record):
                if record.sequence in sealed:
                    report.findings.append(
                        f"record {record.sequence} exists twice, in slots {sealed[record.sequence].slot} and {slot}"
                    )
                else:
                    sealed[record.sequence] = record

        if sealed:
            self._check_chain(sealed, report)
        elif all(self._is_blank(slot) for slot in range(len(self._slots))):
            report.notes.append("the flash is blank")
        else:
            report.findings.append("no slot holds a record of this device")

        if statement is not None:
            self._check_statement(statement, nonce, sealed, report)
        else:
            report.notes.append("no statement of the device: missing records at the end would not be noticed")
        return report

    def _check_chain(self, sealed: dict[int, Record], report: Report) -> None:
        """Checks number, link and position from the oldest kept record to the newest."""
        newest = max(sealed)
        first = 0
        for sequence in sorted(sealed):
            record = sealed[sequence]
            if record.event == EVENT_RELEASED:
                last = struct.unpack_from("<I", record.before, 4)[0]
                first = max(first, last + 1)
        if first > 0:
            report.notes.append(f"records 0 to {first - 1} were released after their retention time")

        accepted = [r for r in sealed.values() if r.event == EVENT_DAMAGE_ACCEPTED]
        for record in accepted:
            report.notes.append(
                f"record {record.sequence}: person {record.actor} accepted a damage of the log on {record.time_text}"
            )

        missing: list[int] = []
        older: Record | None = None
        for sequence in range(first, newest + 1):
            current = sealed.get(sequence)
            if current is None:
                missing.append(sequence)
                older = None
                continue
            report.records.append(current)
            if sequence == 0 and current.previous != genesis(self._device_id):
                report.findings.append("record 0 does not belong to this device")
            if older is not None:
                if current.previous != older.digest:
                    report.findings.append(f"record {sequence} does not follow record {sequence - 1}")
                self._check_gap(older, current, report)
            older = current

        for start, end in _ranges(missing):
            name = f"record {start} is" if start == end else f"records {start} to {end} are"
            report.findings.append(f"{name} missing or altered")

    def _check_gap(self, older: Record, current: Record, report: Report) -> None:
        """Slots without a record have to be named by the record that follows them."""
        gap = self._gap(older.slot, current.slot)
        named: list[int] = []
        if current.event == EVENT_TORN:
            start, count = struct.unpack_from("<II", current.before, 0)
            count = min(count, len(self._slots))
            named = [(start + i) % len(self._slots) for i in range(count)]
        if gap != named:
            report.findings.append(f"the slots between records {older.sequence} and {current.sequence} are not explained")
        elif gap:
            report.notes.append(f"record {current.sequence}: {len(gap)} slot(s) were lost to a power failure")

    def _check_statement(self, statement: bytes, nonce: bytes | None, sealed: dict[int, Record], report: Report) -> None:
        """Compares the statement of the device with the records."""
        if len(statement) != STATEMENT_SIZE or statement[0:4] != b"TLST":
            raise InputError("the statement has the wrong size or mark")
        if statement[4] != FORMAT_VERSION:
            raise InputError(f"the statement has the unknown version {statement[4]}")
        count = struct.unpack_from("<I", statement, 8)[0]
        key = self._keys.key(count)
        if key is None:
            report.findings.append("the statement names more records than the limit permits")
            return
        tag = hmac.digest(derive(key, PURPOSE_STATEMENT), statement[:104], "sha256")
        if not hmac.compare_digest(tag, statement[104:]):
            report.findings.append("the statement was not made by this device")
            return
        if statement[24:40] != self._device_id:
            report.findings.append("the statement names another device")
        if nonce is None:
            report.notes.append("no nonce given: the statement could be an old one")
        elif statement[72:104] != nonce:
            report.findings.append("the statement was made for another nonce and may be old")

        head = genesis(self._device_id) if count == 0 else None
        if count > 0 and count - 1 in sealed:
            head = sealed[count - 1].digest
        if head != statement[40:72]:
            report.findings.append(f"the device has written {count} records, the newest is not here")
        else:
            report.notes.append(f"the device confirms {count} records, none is missing at the end")
        # One record more can exist if the power failed before the device had counted it.
        if sealed and max(sealed) > count:
            report.findings.append("the flash is newer than the statement")


def _ranges(numbers: list[int]) -> list[tuple[int, int]]:
    """Joins consecutive numbers."""
    result: list[tuple[int, int]] = []
    for number in numbers:
        if result and result[-1][1] == number - 1:
            result[-1] = (result[-1][0], number)
        else:
            result.append((number, number))
    return result


def describe_value(value: bytes) -> str:
    """Numbers are stored in the first four bytes. Everything else is shown as digest."""
    if not any(value[4:]):
        return str(struct.unpack_from("<i", value, 0)[0])
    return value.hex()[:16] + "..."


def print_report(report: Report) -> None:
    """Writes the report as text."""
    if report.records:
        print(f"{'no.':>5}  {'time':<24} {'event':<16} {'outcome':<14} {'by':>4}  {'object':<10} change")
    for record in report.records:
        count = f" x{record.repeat}" if record.repeat > 1 else ""
        print(
            f"{record.sequence:>5}  {record.time_text:<24} {record.event_name + count:<16} "
            f"{OUTCOMES.get(record.outcome, str(record.outcome)):<14} {record.actor:>4}  "
            f"0x{record.object:08X} {describe_value(record.before)} -> {describe_value(record.after)}"
        )
    for note in report.notes:
        print(f"note:    {note}")
    for finding in report.findings:
        print(f"FINDING: {finding}")
    print("result:  " + ("intact" if report.intact else "NOT INTACT"))


def as_dictionary(record: Record) -> dict[str, object]:
    """Fields of a record for CSV and JSON."""
    return {
        "sequence": record.sequence,
        "slot": record.slot,
        "time": record.time_text,
        "event": record.event_name,
        "outcome": OUTCOMES.get(record.outcome, str(record.outcome)),
        "repeat": record.repeat,
        "change": record.change,
        "actor": record.actor,
        "object": f"0x{record.object:08X}",
        "before": record.before.hex(),
        "after": record.after.hex(),
        "digest": record.digest.hex(),
    }


def write_csv(report: Report, path: pathlib.Path) -> None:
    """Writes the records as CSV."""
    with path.open("w", newline="", encoding="utf-8") as stream:
        rows = [as_dictionary(record) for record in report.records]
        names = list(rows[0]) if rows else ["sequence"]
        writer = csv.DictWriter(stream, fieldnames=names)
        writer.writeheader()
        writer.writerows(rows)


def write_json(report: Report, path: pathlib.Path) -> None:
    """Writes the whole report as JSON."""
    content = {
        "intact": report.intact,
        "findings": report.findings,
        "notes": report.notes,
        "records": [as_dictionary(record) for record in report.records],
    }
    path.write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")


def read_hex(text: str, name: str) -> bytes:
    """Reads a hexadecimal argument, or the file whose name follows an @."""
    try:
        if text.startswith("@"):
            text = pathlib.Path(text[1:]).read_text(encoding="ascii")
        return bytes.fromhex(text.strip())
    except (OSError, ValueError) as error:
        raise InputError(f"{name}: {error}") from error


def build_parser() -> argparse.ArgumentParser:
    """Command line."""
    parser = argparse.ArgumentParser(description="Verifies an exported tracing log.")
    parser.add_argument("flash", type=pathlib.Path, help="content of the flash area")
    parser.add_argument("--sector-size", type=int, required=True, help="bytes per sector")
    parser.add_argument("--key", required=True, help="device key in hex, or @file")
    parser.add_argument("--device-id", required=True, help="device identity in hex, or @file")
    parser.add_argument("--statement", type=pathlib.Path, help="statement of the device")
    parser.add_argument("--nonce", help="nonce of the statement in hex, or @file")
    parser.add_argument("--csv", type=pathlib.Path, help="write the records to a CSV file")
    parser.add_argument("--json", type=pathlib.Path, help="write the report to a JSON file")
    parser.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="highest record number")
    return parser


def main(arguments: list[str] | None = None) -> int:
    """Runs the program and returns the exit code."""
    options = build_parser().parse_args(arguments)
    try:
        verifier = Verifier(
            options.flash.read_bytes(),
            options.sector_size,
            read_hex(options.key, "key"),
            read_hex(options.device_id, "device identity"),
            options.limit,
        )
        statement = options.statement.read_bytes() if options.statement else None
        nonce = read_hex(options.nonce, "nonce") if options.nonce else None
        if nonce is not None and len(nonce) != NONCE_SIZE:
            raise InputError(f"the nonce has to have {NONCE_SIZE} bytes")
        report = verifier.verify(statement, nonce)
    except (InputError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print_report(report)
    if options.csv:
        write_csv(report, options.csv)
    if options.json:
        write_json(report, options.json)
    return 0 if report.intact else 1


if __name__ == "__main__":
    sys.exit(main())
