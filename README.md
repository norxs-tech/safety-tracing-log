# safety-tracing-log

Tracing log for the safety parameters and the safety software of a machine. It records every
change before it takes effect, and nobody can alter the records afterwards without a trace.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/safety-tracing-log/actions/workflows/codeql.yml)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18971/badge)](https://www.bestpractices.dev/projects/18971)

| | |
|---|---|
| **Version** | 0.1.4 · [Releases](https://github.com/norxs-tech/safety-tracing-log/releases) · [Changes](CHANGELOG.md) |
| **Language** | C11, MISRA C:2025 as coding guideline |
| **Target** | Any 32-bit controller; built and checked for the Cortex-M7 |
| **Designed for** | Regulation (EU) 2023/1230, Annex III, 1.1.9 and 1.2.1 |
| **Evidence** | [Test report](docs/test-report.md) · [Traceability](docs/traceability.md) · [MISRA](docs/misra.md) |
| **Compliance** | [ISO/IEC 5230 and ISO/IEC 18974](docs/openchain.md) |
| **Bill of materials** | [SPDX 2.3](sbom/safety-tracing-log-0.1.4.spdx.json) |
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
  forgets at once. The tests search the memory for what could be left of it. Somebody who takes the
  controller apart finds the key of the next record, but none for the past.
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
| Test cases with AddressSanitizer and UndefinedBehaviorSanitizer | 122 of 122 passed, 12,573,898 single checks |
| Same tests with other compilers, options and byte orders | 13 of 13 builds passed with identical output |
| Coverage: lines, branches, MC/DC | 100.0 %, 100.0 %, 100.0 % |
| Power failures injected | 17,058 |
| Errors injected into the port | 4,754 |
| Planted errors in the library | 924 of 945 found, 21 without an effect, 0 not found |
| MISRA C:2025, checks of [misra.md](docs/misra.md) | 0 findings |
| Library against the verifier in Python | 196,608 altered logs, same verdict on all |

<!-- end of results -->

The [test report](docs/test-report.md) lists every test case with its requirement. It is written
by the program that runs the tests. [mutants.md](docs/mutants.md) explains the planted errors that
have no effect.

### Platforms

The following platforms (OS/CPU combinations) are tested in CI with every change. The tests of a
release run on its source archive, on x86_64 and aarch64. A release lists 14 results: ten groups
with the 122 cases, the comparison with the verifier, the example and its log, and the check for
the Cortex-M7.

| OS | CPU | Compiler |
|---|---|---|
| Linux | x86_64 | GCC 13 and Clang 18 with ASan and UBSan |
| Linux | aarch64 | GCC 13 and Clang 18 with ASan and UBSan |
| Linux | 32-bit Arm, Thumb-2, emulated with QEMU | GCC 13 |
| Linux | 32-bit Arm with NEON, emulated with QEMU | GCC 13 |
| Linux | s390x, big-endian, emulated with QEMU | GCC 13 |
| Linux | x86_64 with AVX2 | GCC 13 |
| Linux | x86_64 without sanitizers | Clang 18 |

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

- In the automatic tests, flash and secure storage are models, so that the power can fail at every
  single step. Erase times and the behavior of the flash at low voltage belong to the controller
  and are checked during the port.
- The library helps to meet the two sections of the Regulation named above. The manufacturer carries
  out the conformity assessment of the machine, for example after EN 50742:2026, the European
  standard for the protection against corruption.
- The project of the machine adds the safety case, the qualification of the tools and the
  certification. [misra.md](docs/misra.md) names what it adds for a statement of MISRA compliance.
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

## Releases

Every release is built by GitHub Actions from a tagged commit whose checks have passed. It
contains the source archive, the bill of materials, the results of the tests, SHA-256 checksums,
and signed attestations of the origin and of the tests. To check a download:

```bash
sha256sum --check SHA256SUMS
gh attestation verify safety-tracing-log-0.1.4.tar.gz --repo norxs-tech/safety-tracing-log
gh attestation verify safety-tracing-log-0.1.4.tar.gz --repo norxs-tech/safety-tracing-log \
  --predicate-type https://in-toto.io/attestation/test-result/v0.1
```

The releases meet [SLSA Build Level 2](https://slsa.dev/spec/v1.2/build-track-basics#build-l2-hosted-build-platform)
through [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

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
