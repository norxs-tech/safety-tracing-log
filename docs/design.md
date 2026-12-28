# Design

## 1. Parts

![Structure: the guard decides about changes, the log stores the records, the port connects both with the hardware](img/structure.svg)

| Part | File | Task |
|---|---|---|
| Guard | `src/stl_guard.c` | Approval, limits, order of record and change, comparison at start |
| Log | `src/stl_log.c` | Ring of records in flash, anchor, recovery, retention |
| Format | `src/stl_format.c` | Bytes of record, anchor and statement, derivation of the keys |
| Hash | `src/stl_sha256.c`, `src/stl_hmac.c` | SHA-256 and HMAC-SHA-256 |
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

Overwriting the key in the anchor is not enough. SHA-256 turns a key into other values that are worth
as much: the last 16 words of its message schedule give back the whole block, and with the chaining
values of HMAC a valid tag can be made without the key. A compiler adds copies of registers that the
source does not show.

Every function therefore wipes its own copies of a key. After each calculation with a key,
`stl_bytes_wipe_stack()` wipes the part of the stack that the calculation has used. HMAC has a file of
its own for this reason, and the library is compiled without link-time optimization: the compiler
cannot merge HMAC with SHA-256, and the stack of SHA-256 lies below it. The suite `wipe` runs each
operation on a stack of its own and searches this stack for all these values, in every build of the
[test report](test-report.md).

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

Mark and number are not enough, because a torn write can leave exactly these bytes intact. The
suite `power` cuts the power at every step of the write and covers this case.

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

## 10. Cases that are easy to miss

| Case | What the library does | Suites |
|---|---|---|
| The first half of a torn write is complete and looks like a record | A slot counts only if its digest is the one that the anchor or the next record names, section 5 | `power` |
| The record is written, but storing the anchor fails | `stl_guard_start()` counts the record first and compares the objects afterwards | `ports`, `log` |
| Foreign data in the blank part of the flash needs more than one note | The library repeats the search until a blank slot follows | `tamper` |
| Somebody sets an object back to the value before the newest change. This looks like an interrupted change | The anchor holds the number of the open change, section 4. Without an open change, the start records a deviation, and the machine stays stopped | `content`, `guard`, `power`, `random` |
| A key is overwritten, but what SHA-256 made of it is still on the stack | The part of the stack that the calculation has used is wiped, section 3 | `wipe` |
