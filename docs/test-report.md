# Test report: safety-tracing-log

| | |
|---|---|
| **Document** | STL-TR-001 |
| **Version under test** | 0.1.4 |
| **SHA-256 over sources and tests** | `f04e64307c30f53cafc76c698f0a0ad18ed6e5a94dede24493de867d222492b8` |
| **Date of the runs** | 2026-12-28 15:19 UTC |
| **Host** | Linux aarch64 |

This report is written by `tools/make_report.py` from the results of the runs. Section 11 gives
its scope.

## 1. Result

**Every check has passed.**

| Check | Result |
|---|---|
| Test cases with AddressSanitizer and UndefinedBehaviorSanitizer | 122 of 122 passed, 12,573,898 single checks |
| Same tests with other compilers, options and byte orders | 13 of 13 builds passed with identical output |
| Coverage: lines, branches, MC/DC | 100.0 %, 100.0 %, 100.0 % |
| Power failures injected | 17,058 |
| Errors injected into the port | 4,754 |
| Planted errors in the library | 924 of 945 found, 21 without an effect, 0 not found |
| MISRA C:2025, checks of [misra.md](misra.md) | 0 findings |
| Library against the verifier in Python | 196,608 altered logs, same verdict on all |

## 2. Tools

| Tool | Version |
|---|---|
| GCC | gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0 |
| Clang | Ubuntu clang version 18.1.3 (1ubuntu1) |
| GCC for Cortex-M7 | arm-none-eabi-gcc (15:13.2.rel1-2) 13.2.1 20231009 |
| cppcheck | Cppcheck 2.13.0 |
| CMake | cmake version 3.28.3 |
| Python | Python 3.12.3 |
| QEMU | qemu-arm version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) |

## 3. Requirements and test cases

Each test case names the requirement that it verifies. The test program prints both, and this
table is made from its output.

### STL-R01

An altered, exchanged, missing or added record is found.

| Suite | Case | Result |
|---|---|---|
| `crypto` | a difference in any single bit is noticed when tags are compared | passed |
| `log` | opening finds a damaged newest record, also if it is the only one | passed |
| `log` | records are read back with their content, number, time and link | passed |
| `tamper` | every single flipped bit of every record is found | passed |
| `tamper` | exchanged, repeated and erased records are found | passed |
| `tamper` | data written into the blank part of the flash is named in the log | passed |
| `tamper` | a gap note without a gap and a gap without a note are found | passed |
| `forged` | a wrong number in a sealed record is found | passed |

### STL-R02

The key found on a device does not seal any record that already exists.

| Suite | Case | Result |
|---|---|---|
| `log` | closing the log wipes the key from memory | passed |
| `tamper` | the key found on a device does not seal any record that exists | passed |
| `tamper` | each record has a key of its own | passed |
| `wipe` | the search of the stack finds a key and everything that is worth as much | passed |
| `wipe` | the functions that derive keys leave none of them on the stack | passed |
| `wipe` | creating and opening a log leaves no key on the stack | passed |
| `wipe` | a new record leaves neither its key nor the next one on the stack | passed |
| `wipe` | a statement leaves no key on the stack | passed |

### STL-R03

A shortened log, an older copy, a log of another device and a changed anchor are found.

| Suite | Case | Result |
|---|---|---|
| `tamper` | every single flipped bit of the anchor is found | passed |
| `tamper` | a log that was cut off at the end is found | passed |
| `tamper` | an older copy of the flash is found | passed |
| `tamper` | the records of another device are not taken over | passed |
| `forged` | an anchor that names the wrong oldest record is found | passed |
| `forged` | a log that starts with the identity of another device is found | passed |

### STL-R04

After a power failure at any step, the log is intact and says which slots were lost.

| Suite | Case | Result |
|---|---|---|
| `content` | the note about lost slots names the first one and their number | passed |
| `log` | a complete record that the anchor does not count yet is counted at opening | passed |
| `log` | a sector is erased if any of its bytes was written, the first and the last too | passed |
| `power` | power failure at each step of an entry, for each position in a sector | passed |
| `power` | power failure at each step while a released sector is erased and reused | passed |
| `power` | power failure at each step of creation: the step can be repeated | passed |
| `power` | power failure at each step of commissioning: the step can be repeated | passed |
| `power` | power failures in a row within the same entry leave an explained gap | passed |
| `forged` | a gap has to be named by its first slot and its size | passed |
| `random` | random operation with failures and interventions agrees with a model | passed |

### STL-R05

An existing log cannot be replaced by an empty one.

| Suite | Case | Result |
|---|---|---|
| `log` | an existing log cannot be replaced by an empty one | passed |
| `log` | creation erases all sectors, and its key does not stay in memory | passed |

### STL-R06

A record is kept for the retention time and is never overwritten before.

| Suite | Case | Result |
|---|---|---|
| `log` | a full log refuses entries and overwrites nothing | passed |
| `log` | a reserve above one quarter is kept from entries of the application as well | passed |
| `log` | a retention time of zero releases a sector at once | passed |
| `log` | a log whose sectors have no free rest runs through the flash as well | passed |
| `log` | the log refuses entries when a counter has reached its end | passed |
| `log` | the sector in use is never released, no matter how old it is | passed |
| `log` | records are released after five years and not one second earlier | passed |
| `log` | without a trusted time nothing is released | passed |
| `log` | records without a trusted time count as new as the next one that has it | passed |
| `log` | a clock that was set back in between does not bring a release forward | passed |
| `forged` | even the reserve never runs into the oldest record | passed |
| `guard` | a damaged part is kept for five years after its acceptance | passed |
| `guard` | a log that was damaged while running is not released | passed |

### STL-R07

A change is recorded before it is applied; afterwards the object has the old or the new value.

| Suite | Case | Result |
|---|---|---|
| `content` | the record of a first value names person, object and value | passed |
| `content` | the record of a change names person, object and both values | passed |
| `content` | a value that cannot be stored is recorded, also if the driver says nothing | passed |
| `content` | a change that the start has finished is recorded with its person | passed |
| `power` | power failure at each step of a change: old value or new value, never else | passed |
| `guard` | an approved change is recorded with both values and applied | passed |

### STL-R08

An approval works once, for one device, person, object, present value and new value.

| Suite | Case | Result |
|---|---|---|
| `content` | the message of an approval has the documented bytes | passed |
| `guard` | an approval works once | passed |
| `guard` | an approval is valid for its person, object, value and device only | passed |
| `guard` | every single flipped bit of a proof is refused | passed |
| `guard` | the message names device, number, person, object and both values | passed |

### STL-R09

A value outside its limits and a change in an unsafe state are refused.

| Suite | Case | Result |
|---|---|---|
| `guard` | numbers are converted in both directions, up to the limits of 32 bits | passed |
| `guard` | limits hold on both sides, and a digest has none | passed |
| `guard` | no change while the machine may be dangerous | passed |

### STL-R10

Refused requests are recorded, and no number of them blocks an approved change.

| Suite | Case | Result |
|---|---|---|
| `content` | the record of a refusal names person, object, present and requested value | passed |
| `content` | an unknown object has no present value, its record says zero | passed |
| `guard` | a request for an unknown object is refused and recorded | passed |
| `guard` | 100,000 refused requests leave 17 records with their count | passed |
| `guard` | the counter of refused requests stops at its end | passed |
| `guard` | refused requests with a restart after each cannot block an approved change | passed |

### STL-R11

A machine with an object that differs from its approved value is not released.

| Suite | Case | Result |
|---|---|---|
| `content` | the record of a deviation holds the approved value and the one that was found | passed |
| `guard` | a device without approved values does not start | passed |
| `guard` | commissioning records each object once | passed |
| `guard` | a refused request before commissioning is not taken for a first value | passed |
| `guard` | a value changed behind the guard is found at the next start and recorded once | passed |
| `guard` | an approved change repairs the value, and only a start releases the machine | passed |
| `guard` | all altered objects are named, not only the first | passed |
| `guard` | an altered object stops the machine even if the log has no room to say so | passed |
| `guard` | a value that was approved in the past does not pass | passed |
| `guard` | the value before the newest change does not pass either | passed |
| `guard` | nor does it after the start has finished that change | passed |
| `guard` | an open change ends with the start that finds another value | passed |
| `guard` | a value of zero after commissioning is not taken for an interrupted change | passed |

### STL-R12

A damaged log is restarted only with an approval, and the damaged part is kept.

| Suite | Case | Result |
|---|---|---|
| `content` | the refusal to accept a damage names person and damaged log | passed |
| `content` | the record of an accepted damage holds the end of the damaged log | passed |
| `power` | power failure at each step of accepting a damage: it can be repeated | passed |
| `tamper` | a damaged log still records what happens next | passed |
| `guard` | an intact log cannot be restarted | passed |
| `guard` | a damaged log is restarted with an approval only | passed |
| `guard` | a damaged log cannot be commissioned again | passed |
| `guard` | after that every object needs an approved change, commissioning is refused | passed |
| `guard` | commissioning is refused also if the only record of the log was damaged | passed |

### STL-R13

Approved values survive the release of the records that hold them.

| Suite | Case | Result |
|---|---|---|
| `content` | a repeated value and a release have their content, and the device as actor | passed |
| `log` | the log runs through the flash many times and keeps the approved values | passed |
| `power` | power failure at each step of a release: no approved value is lost | passed |

### STL-R14

The device can prove to a reader where its log ends at this moment.

| Suite | Case | Result |
|---|---|---|
| `content` | a statement has the documented bytes | passed |
| `log` | a statement names the end of the log and depends on the nonce | passed |

### STL-R15

An error of a port function at any call is reported and never releases an altered machine.

| Suite | Case | Result |
|---|---|---|
| `log` | a missing or broken clock does not stop the recording | passed |
| `log` | nothing is programmed into a sector that the driver has not erased | passed |
| `guard` | a refused request that cannot be recorded stops the guard, as does any error | passed |
| `guard` | a start that fails takes back the release of the start before | passed |
| `ports` | an error at any call during commissioning | passed |
| `ports` | an error at any call never releases a machine with an altered object | passed |
| `ports` | an error at any call while a damage is accepted | passed |
| `ports` | an error at any call while an entry is written | passed |
| `ports` | an error at any call while a used sector is erased for an entry | passed |
| `ports` | an error at any call during a change or its refusal | passed |
| `ports` | an error at any call during start, check and release | passed |
| `ports` | an object that cannot be written keeps the machine stopped | passed |

### STL-R16

SHA-256 and HMAC-SHA-256 agree with FIPS 180-4 and RFC 2104.

| Suite | Case | Result |
|---|---|---|
| `crypto` | SHA-256 gives the example values of FIPS 180-4 | passed |
| `crypto` | HMAC-SHA-256 gives the example values of RFC 4231 | passed |
| `crypto` | digests and tags agree with Python for every length from 0 to 199 | passed |

### STL-R17

Invalid arguments, layouts and call sequences are refused without an effect.

| Suite | Case | Result |
|---|---|---|
| `log` | invalid arguments and layouts are refused | passed |
| `log` | an application cannot write the events of the library | passed |
| `log` | the smallest and the largest layout are accepted | passed |
| `tamper` | a layout that does not fit the anchor is refused | passed |
| `forged` | an anchor with impossible positions is refused before it is used | passed |
| `guard` | invalid arguments, ports and tables are refused | passed |
| `guard` | a guard accepts no change before it was started or after its log was closed | passed |

### STL-R18

No heap, no recursion, and no stack frame above 512 bytes on the Cortex-M7.

| Suite | Case | Result |
|---|---|---|
| `target` | largest frame 472 bytes, no recursion, no heap | passed |

### STL-R19

The format is documented so that a second, independent program can verify a log.

| Suite | Case | Result |
|---|---|---|
| `crypto` | numbers are stored little-endian and read back | passed |
| `content` | a record has the documented bytes, and every field is read back | passed |
| `content` | keys and the start of the chain have the documented values | passed |
| `content` | an anchor has the documented bytes, and every field is read back | passed |
| `forged` | an anchor of another kind or version is refused despite a valid checksum | passed |
| `forged` | a record of another kind or version is not read | passed |
| `verifier` | the verifier in Python and the library give the same verdict | passed |
| `example_verified` | the verifier accepts the log of the example | passed |

## 4. Fault injection

| Kind | Number |
|---|---:|
| Power failure at every step of every operation | 1,058 |
| Second power failure at every step of the start that follows | 16,000 |
| Error of the port at every call | 4,754 |
| Flipped bits in records, one at a time | 17,920 |
| Flipped bits in the anchor, one at a time | 1,088 |

After each of them the test compares log and objects with what is permitted. After a power
failure an object has the old or the new value, and the log agrees with it.

## 5. Repetition

| Build | Cases | Checks | Result |
|---|---:|---:|---|
| GCC -O0 | 122 | 12,573,898 | passed |
| GCC -O2 | 122 | 12,573,898 | passed |
| GCC -O3 | 122 | 12,573,898 | passed |
| GCC -Os | 122 | 12,573,898 | passed |
| Clang -O1 | 122 | 12,573,898 | passed |
| Clang -O2 | 122 | 12,573,898 | passed |
| Clang -Os | 122 | 12,573,898 | passed |
| Clang, MemorySanitizer | 122 | 12,573,898 | passed |
| 32-bit Arm, Thumb-2, emulated | 122 | 12,573,898 | passed |
| s390x, big-endian, emulated | 122 | 12,573,898 | passed |
| 32-bit Arm with NEON, emulated | 122 | 12,573,898 | passed |
| x86_64 with AVX2, emulated | 122 | 12,573,898 | passed |
| x86_64, Clang, emulated | 122 | 12,573,898 | passed |

The output of all builds is the same, character for character. All suites were then repeated
20 times with the build GCC -O2, 251,477,960 checks, with the same output each time.

The random suite carries out changes, forged requests, releases, power failures, errors of the
port and interventions in random order and compares the log with a model after each round. It ran
with 50 different seeds:

| | Number |
|---|---:|
| Random rounds | 1,000,000 |
| Approved changes | 261,395 |
| Refused requests | 144,839 |
| Released sectors | 156,527 |
| Power failures | 250,089 |
| Errors of the port | 100,307 |
| Altered objects | 39,529 |
| Damaged and restarted logs | 9,323 |
| Records written | 871,005 |
| Checks | 158,941,600 |

## 6. Coverage

Measured with Clang over `src/`. MC/DC means that each condition of a decision has been shown to
decide its outcome alone. "n/a": the file has no decision with more than one condition.

| File | Functions | Lines | Branches | MC/DC |
|---|---|---|---|---|
| `stl_bytes.c` | 100.0 % (12 of 12) | 100.0 % (81 of 81) | 100.0 % (12 of 12) | n/a |
| `stl_format.c` | 100.0 % (10 of 10) | 100.0 % (115 of 115) | 100.0 % (10 of 10) | 100.0 % (5 of 5) |
| `stl_guard.c` | 100.0 % (25 of 25) | 100.0 % (528 of 528) | 100.0 % (214 of 214) | 100.0 % (42 of 42) |
| `stl_hmac.c` | 100.0 % (1 of 1) | 100.0 % (36 of 36) | 100.0 % (6 of 6) | n/a |
| `stl_log.c` | 100.0 % (44 of 44) | 100.0 % (753 of 753) | 100.0 % (338 of 338) | 100.0 % (88 of 88) |
| `stl_sha256.c` | 100.0 % (8 of 8) | 100.0 % (134 of 134) | 100.0 % (18 of 18) | n/a |
| Total | 100.0 % (100 of 100) | 100.0 % (1647 of 1647) | 100.0 % (598 of 598) | 100.0 % (135 of 135) |

Coverage says which code was executed, not whether a test would notice an error in it. Section 8
answers that question.

## 7. Static checks

| Check | Findings |
|---|---:|
| cppcheck with the MISRA add-on | 0 |
| rule 8.18, definitions in headers | 0 |
| rules 8.19 and 19.3, features that are not used | 0 |
| directive 4.10, guards of the headers | 0 |
| rule 11.11, implicit comparison of pointers | 0 |

GCC and Clang compile the library without a warning, with the options in `CMakeLists.txt` and
warnings treated as errors.

## 8. Planted errors

`tools/mutate.py` changes one place of the library at a time: a comparison, a logical operator, a
constant, or a statement that is left out. The tests have to notice each change.

| File | Planted | Found | Without effect |
|---|---:|---:|---:|
| `stl_bytes.c` | 36 | 36 | 0 |
| `stl_format.c` | 89 | 89 | 0 |
| `stl_guard.c` | 268 | 264 | 4 |
| `stl_hmac.c` | 26 | 26 | 0 |
| `stl_log.c` | 445 | 428 | 17 |
| `stl_sha256.c` | 81 | 81 | 0 |
| **Total** | 945 | 924 | 21 |

[mutants.md](mutants.md) explains each change that has no effect.

## 9. Cortex-M7

arm-none-eabi-gcc (15:13.2.rel1-2) 13.2.1 20231009, `-Os`.

| | |
|---|---:|
| Code and constants | 6,949 bytes |
| Largest stack frame, `write_slot()` | 472 bytes |
| Deepest call chain, `stl_guard_start()`, without the port | 1,840 bytes |
| Writable data of the library | none |
| Functions of the toolchain in use | `memcpy` |

## 10. Second implementation

`tools/stl_verify.py` checks an exported log and shares no code with the library. Every bit of
three logs was flipped, one at a time, and both had to give the same verdict:
196,608 altered logs. Both recognized 52,480 of them, which is every bit of the
41 valid records. The other bits belong to no valid record: blank slots, torn writes, the rest of a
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
