# safety-tracing-log

Tracing log for the safety parameters and the safety software of a machine. It records every
change before it takes effect, and nobody can alter the records afterwards without a trace.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 0.1.0 · [Releases](https://github.com/norxs-tech/safety-tracing-log/releases) · [Changes](CHANGELOG.md) |
| **Language** | C11, MISRA C:2025 as coding guideline |
| **Target** | Any 32-bit controller; built and checked for the Cortex-M7 |
| **Designed for** | Regulation (EU) 2023/1230, Annex III, 1.1.9 and 1.2.1 |
| **Evidence** | [Test report](docs/test-report.md) · [Traceability](docs/traceability.md) · [MISRA](docs/misra.md) |
| **Compliance** | [ISO/IEC 5230 and ISO/IEC 18974](docs/openchain.md) |
| **Bill of materials** | [SPDX 2.3](sbom/safety-tracing-log-0.1.0.spdx.json) |
| **License** | [Apache-2.0](LICENSE) |

## Overview

From 20 January 2027, the Machinery Regulation asks for evidence of interventions in safety
software and its settings, and for a tracing log that is kept for five years. An event list in
ordinary flash does not get far there: whoever can open the cabinet can clear it, and after a
power failure nobody can say whether its last line is true.

This library is a tracing log for a small controller. It needs a few sectors of flash, 136 bytes
of secure storage and a clock.

![Structure: the guard decides about changes, the log stores the records, the port connects both with the hardware](docs/img/structure.svg)

- **The record comes first.** A limit, a delay or a software image changes only after the
  approval was checked and the change is in the log.
- **Every start compares.** If a parameter or an image differs from the last approved value, the
  machine is not released, and the log names the object.
- **Old records stay as they are.** Each record is sealed with a key of its own that the device
  forgets at once. Somebody who takes the controller apart finds the key of the next record, but
  none for the past.
- **Power may fail at any moment.** The tests cut it at every single step, and once more at every
  step of the start that follows.
- **Nobody can flood the log.** Of a series of refused requests, the first, second, fourth, eighth
  and so on are recorded. Approved changes always find room.
- **Five years later as well.** Records are released only when a trusted clock says that they are
  old enough. The values that are still in use are recorded again before.

## What happens during a change

![Order of steps of a change and what the next start does after a power failure at each of them](docs/img/change.svg)

An approval covers the device, the number of the change, the person, the object, and the present
and the new value. It works once. The library builds this message and the integrator checks the
signature, so the method is free: Ed25519, ECDSA, ML-DSA or a token.

## Verification

<!-- results: written by tools/make_report.py -->

| Check | Result |
|---|---|
| Test cases with AddressSanitizer and UndefinedBehaviorSanitizer | 114 of 114 passed, 12,460,836 single checks |
| Same tests with other compilers, options and byte orders | 10 of 10 builds passed with identical output |
| Coverage: lines, branches, MC/DC | 100.0 %, 100.0 %, 100.0 % |
| Power failures injected | 16,998 |
| Errors injected into the port | 4,745 |
| Planted errors in the library | 889 of 919 found, 30 without an effect, 0 not found |
| MISRA C:2025, checks of [misra.md](docs/misra.md) | 0 findings |
| Library against the verifier in Python | 196,608 altered logs, same verdict on all |

<!-- end of results -->

The [test report](docs/test-report.md) lists every test case with its requirement. It is written
by the program that runs the tests. [mutants.md](docs/mutants.md) explains the planted errors that
have no effect.

## Example

`examples/drive.c` plays the life of a small drive controller: commissioning, an approved change,
a request with a forged approval, a limit that was changed in flash by hand, and the export.

```bash
cmake -B build -G Ninja && cmake --build build
./build/stl_example build
python3 tools/stl_verify.py build/drive.flash --sector-size 4096 --key @build/drive.key \
    --device-id @build/drive.id --statement build/drive.statement --nonce @build/drive.nonce
```

The verifier reads the exported flash with the device key and prints:

```
  no.  time                     event            outcome          by  object     change
    0  2027-01-15 08:00:00 UTC  baseline         done              1  0x00000001 0 -> 1500
    1  2027-01-15 08:00:00 UTC  baseline         done              1  0x00000002 0 -> 572c1cd681aee50f...
    2  2027-01-16 08:00:00 UTC  change           done             12  0x00000001 1500 -> 800
    3  2027-01-16 08:00:00 UTC  rejected         out of range     12  0x00000001 800 -> 5000
    4  2027-01-16 08:00:00 UTC  rejected x2      unsafe state     12  0x00000001 800 -> 900
    5  2027-01-16 09:00:00 UTC  rejected x4      not approved     12  0x00000001 800 -> 3000
    6  2027-01-16 10:00:00 UTC  mismatch         done              0  0x00000001 800 -> 3000
    7  2027-01-16 12:00:00 UTC  change           done             12  0x00000001 3000 -> 800
note:    the device confirms 8 records, none is missing at the end
result:  intact
```

Record 6 is the interesting one: somebody had set the limit back to 3000 without the library. The
drive noticed it at the next start and did not run until a person had approved a value.

```c
/* Service tool: a person approves a new speed limit for this device, this change, this value. */
status = stl_guard_message(&guard, PERSON_TECHNICIAN, OBJECT_SPEED_LIMIT, value, message);

/* Device: check, record, apply. */
status = stl_guard_change(&guard, &request);
```

The [integration guide](docs/integration.md) shows the order of the calls, the functions that a
device has to supply, and the size that a log needs.

## Status and limitations

- Version 0.1.0 has not run on a real controller. Flash and secure storage are simulated in the
  tests; Arm and a big-endian processor are emulated.
- There is no safety case and no certification. The checks described in [misra.md](docs/misra.md)
  are not a statement of MISRA compliance.
- The library helps to fulfil the two sections of the Regulation named above. It does not replace
  the conformity assessment of a machine. EN 50742, the European standard for this subject, has not
  been mapped yet.
- The secure storage has to keep the anchor confidential and replace it as a whole. Whoever reads
  the present key can write new records from then on.
- The release of old records relies on a trusted clock.
- The functions are not reentrant, and SHA-256 runs in software.

The [threat analysis](docs/threat-analysis.md) says what is covered and what remains.

## Build and test

Requirements: CMake 3.20, GCC or Clang, Python 3.11.

```bash
cmake -B build -G Ninja -DSTL_SANITIZE=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

| Command | Purpose | Needs |
|---|---|---|
| `python3 tools/check_misra.py` | MISRA checks | cppcheck, clang-tools-18 |
| `python3 tools/check_target.py` | Size, stack and symbols for the Cortex-M7 | gcc-arm-none-eabi |
| `python3 tools/mutate.py --output build/mutants.json` | Planted errors, about half an hour | GCC |
| `python3 tools/make_report.py --mutants build/mutants.json` | All of it, and the report | See the head of the file |

To use the library, add `src/*.c` and `include/` to your project, or `add_subdirectory()` with
`STL_BUILD_TESTS=OFF` and link `stl`.

## Documentation

| Document | Content |
|---|---|
| [Design](docs/design.md) | Parts, keys, order of writing, decisions |
| [Format](docs/format.md) | Every byte of record, statement and message |
| [Threats and failures](docs/threat-analysis.md) | Attacks, measures, what remains |
| [Integration](docs/integration.md) | Conditions, calls, size, export |
| [MISRA C:2025](docs/misra.md) | How each guideline is checked |
| [Traceability](docs/traceability.md) | Goal, requirement, design, test |
| [Test report](docs/test-report.md) | Results of the last complete run |
| [Planted errors](docs/mutants.md) | Changes that no test can notice, with the reason |
| [OpenChain](docs/openchain.md) | License compliance and security assurance |

The traceability is kept with [evidence-graph](https://github.com/norxs-tech/evidence-graph): a
changed file makes the evidence that depends on it invalid until the tests have run again.

## Support and security

| Subject | Contact |
|---|---|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/safety-tracing-log/issues) |
| Vulnerability | security@norxs.com, in private. See [SECURITY.md](SECURITY.md) |
| Integration, safety and security work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

## License

[Apache License 2.0](LICENSE).

(c) 2026 norxs Technology LLC
