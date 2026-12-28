# Traceability of safety-tracing-log

Evidence: 13 valid, 0 stale, 0 missing.

## Goal

| id | title | requirement |
|---|---|---|
| STL-G01 | Somebody who inspects the machine sees every recorded intervention, or sees that the log was damaged | STL-R01, STL-R02, STL-R03, STL-R04, STL-R05, STL-R07, STL-R10, STL-R12, STL-R14, STL-R15, STL-R16, STL-R17, STL-R19 |
| STL-G02 | The machine runs only with safety parameters and safety software that a person has approved | STL-R07, STL-R08, STL-R09, STL-R11, STL-R12, STL-R13, STL-R15, STL-R17, STL-R18 |
| STL-G03 | The records are still there when they are needed, five years later as well | STL-R04, STL-R06, STL-R10, STL-R19 |

## Requirement

| id | title | parents | design | test |
|---|---|---|---|---|
| STL-R01 | An altered, exchanged, missing or added record is found | STL-G01 | STL-D-hash, STL-D-bytes, STL-D-format, STL-D-log | STL-T-crypto (valid), STL-T-log (valid), STL-T-tamper (valid), STL-T-forged (valid) |
| STL-R02 | The key found on a device does not seal any record that already exists | STL-G01 | STL-D-hash, STL-D-bytes, STL-D-format | STL-T-log (valid), STL-T-tamper (valid), STL-T-wipe (valid) |
| STL-R03 | A shortened log, an older copy, a log of another device and a changed anchor are found | STL-G01 | STL-D-format, STL-D-log | STL-T-tamper (valid), STL-T-forged (valid) |
| STL-R04 | After a power failure at any step, the log is intact and says which slots were lost | STL-G01, STL-G03 | STL-D-log | STL-T-content (valid), STL-T-log (valid), STL-T-power (valid), STL-T-forged (valid), STL-T-random (valid) |
| STL-R05 | An existing log cannot be replaced by an empty one | STL-G01 | STL-D-log | STL-T-log (valid) |
| STL-R06 | A record is kept for the retention time and is never overwritten before | STL-G03 | STL-D-log | STL-T-log (valid), STL-T-forged (valid), STL-T-guard (valid) |
| STL-R07 | A change is recorded before it is applied; afterwards the object has the old or the new value | STL-G01, STL-G02 | STL-D-guard | STL-T-content (valid), STL-T-power (valid), STL-T-guard (valid) |
| STL-R08 | An approval works once, for one device, person, object, present value and new value | STL-G02 | STL-D-bytes, STL-D-guard | STL-T-content (valid), STL-T-guard (valid) |
| STL-R09 | A value outside its limits and a change in an unsafe state are refused | STL-G02 | STL-D-guard | STL-T-guard (valid) |
| STL-R10 | Refused requests are recorded, and no number of them blocks an approved change | STL-G01, STL-G03 | STL-D-log, STL-D-guard | STL-T-content (valid), STL-T-guard (valid) |
| STL-R11 | A machine with an object that differs from its approved value is not released | STL-G02 | STL-D-guard | STL-T-content (valid), STL-T-guard (valid) |
| STL-R12 | A damaged log is restarted only with an approval, and the damaged part is kept | STL-G01, STL-G02 | STL-D-guard | STL-T-content (valid), STL-T-power (valid), STL-T-tamper (valid), STL-T-guard (valid) |
| STL-R13 | Approved values survive the release of the records that hold them | STL-G02 | STL-D-log, STL-D-guard | STL-T-content (valid), STL-T-log (valid), STL-T-power (valid) |
| STL-R14 | The device can prove to a reader where its log ends at this moment | STL-G01 | STL-D-format, STL-D-log | STL-T-content (valid), STL-T-log (valid) |
| STL-R15 | An error of a port function at any call is reported and never releases an altered machine | STL-G01, STL-G02 | STL-D-log, STL-D-guard | STL-T-log (valid), STL-T-guard (valid), STL-T-ports (valid) |
| STL-R16 | SHA-256 and HMAC-SHA-256 agree with FIPS 180-4 and RFC 2104 | STL-G01 | STL-D-hash | STL-T-crypto (valid) |
| STL-R17 | Invalid arguments, layouts and call sequences are refused without an effect | STL-G01, STL-G02 | STL-D-log, STL-D-guard | STL-T-log (valid), STL-T-tamper (valid), STL-T-forged (valid), STL-T-guard (valid) |
| STL-R18 | No heap, no recursion, and no stack frame above 512 bytes on the Cortex-M7 | STL-G02 | STL-D-log, STL-D-guard | STL-T-target (valid) |
| STL-R19 | The format is documented so that a second, independent program can verify a log | STL-G01, STL-G03 | STL-D-bytes, STL-D-format | STL-T-crypto (valid), STL-T-content (valid), STL-T-forged (valid), STL-T-verifier (valid), STL-T-example (valid) |
