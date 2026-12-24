# Design

## 1. Parts

![Structure: the guard decides about changes, the log stores the records, the port connects both with the hardware](img/structure.svg)

| Part | File | Task |
|---|---|---|
| Guard | `src/stl_guard.c` | Approval, limits, order of record and change, comparison at start |
| Log | `src/stl_log.c` | Ring of records in flash, anchor, recovery, retention |
| Format | `src/stl_format.c` | Bytes of record, anchor and statement, derivation of the keys |
| Hash | `src/stl_sha256.c` | SHA-256 and HMAC-SHA-256 |
| Bytes | `src/stl_bytes.c` | Byte order, comparison without early exit, wiping |
| Port | `include/stl/stl_port.h`, `stl_guard_port_t` | Supplied by the integrator |

An application that only needs the log uses it without the guard. The guard needs the log.

The library has no variables of its own. All state is in `stl_log_t` and `stl_guard_t`, which
belong to the caller. It uses no heap and no recursion.

## 2. Records in a ring

The flash area is a ring of slots with 160 bytes each. Records never cross a sector. The
**anchor** in the secure storage holds the number and digest of the newest record, the position
of the oldest record that has to be kept, the number of approved changes, and the key of the
next record.

The anchor is what makes a shortened log visible. The flash alone cannot show that something is
missing at its end.

## 3. One key per record

```
key 0 = device key
key n+1 = HMAC-SHA-256(key n, "next")      key n is overwritten
seal n  = HMAC-SHA-256(key n, "seal")      tag of record n
```

The derivation runs in one direction. Whoever reads the device finds key *n* and can seal the
records from *n* on, but not those before. The manufacturer has the device key and can derive
all of them.

The device itself has no key for its old records. It checks them with the digest chain, whose
end is in the anchor. The tags are for the reader who has the device key and no reason to trust
the device.

## 4. Order of writing

![Order of steps of a change and what the next start does after a power failure at each of them](img/change.svg)

| Step | Power fails after it | Next start |
|---|---|---|
| Record programmed | The slot holds a complete record, or a part of it | A complete record is counted, a part is skipped and noted |
| Anchor stored | The change is recorded and open, the object has the old value | The approved value is applied and `CHANGE_FINISHED` recorded |
| Object written | The object has the approved value, the change is still open | The change is closed |
| Anchor stored again | Everything is done | Nothing |

While a change is open, the anchor holds its number. Only then does the start take the old value
for an interrupted change. Once the change is closed, an object with the old value was set back by
somebody. The start records that as a deviation, and the machine stays stopped.

A record is complete if its tag was made with the key in the anchor. The tag covers all other
bytes, the number and the link included, and the key exists for this one record. Nobody can
therefore plant a record that would be taken for an interrupted write.

## 5. Finding a record

Everything that reads records walks from the newest one backwards. The digest in the anchor
says which bytes the newest record has, and each record says it for the one before. A slot that
does not have the expected digest is not a record, no matter what its first bytes say.

An early version accepted a slot by its mark and number. The test with a power failure at every
step showed that a torn write can leave exactly these bytes intact. `docs/test-report.md` names
the test that covers it.

## 6. Room in the log

| Free slots | What may still be written |
|---|---|
| more than a quarter | Everything |
| more than the reserve | Approved changes, first values |
| the reserve | Notes of the library about its own work: failed or finished change, repeated value, release, accepted damage, lost slots |

Refused requests, deviations and entries of the application stop at a quarter, because somebody
without an approval can cause them. Of a series of refused requests, those with the count 1, 2,
4, 8 … are written.

## 7. Release after five years

Release works by sector. The library looks for the first record behind the oldest sector that
has a trusted time, and for the highest trusted time before it. If that time is five years ago,
all records of the sector are at least that old. The values that only this sector holds are
recorded again, then a release record names the first and last number and the digest of the last
record. The sector is erased when it is needed.

A period of five years can hold two leap days, so it is counted as 1827 days.

## 8. A damaged log

The start reports the damage and the machine stays stopped. A person can approve a restart. The
approval covers the digest of the newest record, so it fits this damage only. From then on, the
log counts from the record of this approval. The damaged part stays in flash for five more
years, counted from the acceptance. Each object needs an approved change before the machine
runs again, because its value cannot be derived from damaged records.

## 9. Decisions

| Decision | Reason | Alternative |
|---|---|---|
| Symmetric keys | 32 bytes per record, no public-key code on the controller, works after the next change of signature methods | Signature per record: readers need no secret, but 64 bytes or, with ML-DSA, more than 2 KB per record |
| Anchor in secure storage | Nothing else shows a missing end | Counter in fuses: runs out |
| Fixed record size | A torn write cannot disturb the position of the following records | Variable size saves flash, needs a length that can be damaged |
| Value of 32 bytes | Holds a digest, so an image is an object like a parameter | Separate events for software and parameters |
| Approval verified by the integrator | Products differ: Ed25519, ECDSA, ML-DSA, a token, a service tool | A fixed method in the library |
| Portable SHA-256 included | The library builds without anything else, and tests run everywhere | Hardware accelerator: replace `src/stl_sha256.c`, same interface |

## 10. Defects found and corrected

| Defect | Found by | Correction |
|---|---|---|
| A torn write whose first half was complete was read as a record. The check then reported an intact log as damaged | Power failure at every step | A slot counts only if its digest is the one that the anchor or the next record names, section 5 |
| Storing the anchor failed after the record was written. The next start compared the objects without this record | Error at every call of the port | `stl_guard_start()` counts such a record first |
| Data in the blank part of the flash needed more than one note, but only one was written | Test with foreign data in blank slots | The library repeats the search until a blank slot follows |
| The first check for rule 11.11 of MISRA C:2025 found nothing, not even in code that violates it | Planted violations | Replaced by queries on the syntax tree, proven with planted violations |
| An object that was set back to the value before the newest change was taken for an interrupted change. The start wrote the approved value again and released the machine, and the log did not show the intervention | Review of version 0.1.0 | The anchor holds the number of the open change, section 4. The suites `content`, `guard`, `power` and `random` cover the case |
