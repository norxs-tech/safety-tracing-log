# Format, version 1

Everything a second implementation needs. `tools/stl_verify.py` is one: it is written in Python
and shares no code with the library.

All numbers are little-endian. `SHA(x)` is SHA-256, `MAC(k, x)` is HMAC-SHA-256, `‖` joins bytes.

## 1. Keys

```
derive(key, purpose) = MAC(key, "TL-KDF" ‖ 0x01 ‖ purpose)      purpose: one byte
```

| Purpose | Use |
|---|---|
| 1 | Seal of the record |
| 2 | Key of the next record |
| 3 | Seal of a statement |

`key[0]` is the device key, `key[n + 1] = derive(key[n], 2)`.

## 2. Record, 160 bytes

| Offset | Size | Field | Content |
|---:|---:|---|---|
| 0 | 2 | magic | "TL" |
| 2 | 1 | version | 1 |
| 3 | 1 | event | Section 5 |
| 4 | 1 | outcome | Section 6 |
| 5 | 1 | clock | 0 no clock, 1 seconds since start, 2 seconds since 1970-01-01 UTC from a trusted source |
| 6 | 2 | repeat | Number of equal events the record stands for |
| 8 | 4 | sequence | Number of the record, starts with 0 |
| 12 | 4 | change | Number of approved changes including this record |
| 16 | 8 | time | Seconds, 0 without a clock |
| 24 | 4 | actor | Person, 0 for the device |
| 28 | 4 | object | Object, `0xFFFFFFFF` for the log |
| 32 | 32 | before | Value before the event |
| 64 | 32 | after | Value after the event |
| 96 | 32 | previous | Digest of the previous record |
| 128 | 32 | tag | `MAC(derive(key[sequence], 1), bytes 0 to 127)` |

The digest of a record is `SHA` over all 160 bytes. The first record holds
`SHA("TL-START" ‖ device identity)` as the digest of its predecessor.

The number of approved changes grows by one with the events 2 and 10.

## 3. Position in flash

`slots per sector = sector size / 160`, rounded down. Slot *s* starts at
`(s / slots per sector) · sector size + (s mod slots per sector) · 160`. The rest of a sector
stays erased. After the last slot follows slot 0.

Records follow each other without a gap, except:

- **Torn writes.** The record after them has the event 9 and names the first unusable slot and
  their number. If the torn write was in the first slot of a sector, the sector was erased and
  no gap exists.
- **Released sectors.** They may be erased, partly or completely.

## 4. Order of a check

With the device key, the identity of the device and, if available, a statement:

1. Read all slots. A slot is a candidate if magic and version are right.
2. Start with the newest record. With a statement, that is the record with the number
   `count - 1` and the digest `head`.
3. Go back slot by slot. The next older record is the one whose digest is `previous`. The slots
   in between have to be named by the newer record, event 9.
4. Compare the tag of each record with the key of its number.
5. The chain has to end at the start of the log, at a release record that names the last
   released number and its digest, or at a record with the event 10.

## 5. Events

| Value | Name | before | after |
|---:|---|---|---|
| 1 | BASELINE | zero | First value |
| 2 | CHANGE | Old value | Approved value |
| 3 | CHANGE_FAILED | Old value | Value that could not be stored |
| 4 | CHANGE_FINISHED | Old value | Value applied at the start after an interruption |
| 5 | REJECTED | Present value | Requested value |
| 6 | MISMATCH | Approved value | Value that was found |
| 7 | CARRIED | Approved value | The same value |
| 8 | RELEASED | u32 first number, u32 last number, zero | Digest of the last released record |
| 9 | TORN | u32 first slot, u32 number of slots, zero | zero |
| 10 | DAMAGE_ACCEPTED | Digest in the anchor when it was accepted | zero |
| 64 to 255 | Application | Free | Free |

Values of numbers are a signed 32-bit number, two's complement, followed by 28 zero bytes.

## 6. Outcomes

| Value | Name |
|---:|---|
| 0 | DONE |
| 1 | UNKNOWN_OBJECT |
| 2 | NOT_APPROVED |
| 3 | OUT_OF_RANGE |
| 4 | UNSAFE_STATE |
| 5 | STORE_FAILED |

## 7. Statement, 136 bytes

| Offset | Size | Field | Content |
|---:|---:|---|---|
| 0 | 4 | magic | "TLST" |
| 4 | 1 | version | 1, then three zero bytes |
| 8 | 4 | count | Number of records written so far |
| 12 | 4 | first | Oldest record that has to be kept |
| 16 | 4 | base | First record that counts |
| 20 | 4 | change | Number of approved changes |
| 24 | 16 | device | Identity of the device |
| 40 | 32 | head | Digest of the newest record |
| 72 | 32 | nonce | From the reader |
| 104 | 32 | tag | `MAC(derive(key[count], 3), bytes 0 to 103)` |

## 8. Message of an approval, 104 bytes

| Offset | Size | Field | Content |
|---:|---:|---|---|
| 0 | 4 | magic | "TLCH" |
| 4 | 1 | version | 1, then three zero bytes |
| 8 | 16 | device | Identity of the device |
| 24 | 4 | change | Number of approved changes plus one |
| 28 | 4 | actor | Person who approves |
| 32 | 4 | object | Object, `0xFFFFFFFF` to accept a damaged log |
| 36 | 4 | | zero |
| 40 | 32 | before | Present value, or the digest in the anchor for a damaged log |
| 72 | 32 | after | New value, zero for a damaged log |

## 9. Anchor, 136 bytes

The anchor never leaves the device. Its layout is documented for production and repair.

| Offset | Size | Field | Content |
|---:|---:|---|---|
| 0 | 4 | magic | "TLAN" |
| 4 | 1 | version | 1, then three zero bytes |
| 8 | 4 | count | Number of the next record |
| 12 | 4 | next slot | |
| 16 | 4 | first sequence | Oldest record that has to be kept |
| 20 | 4 | first slot | Start of the oldest kept sector |
| 24 | 4 | base sequence | First record that counts |
| 28 | 4 | base slot | |
| 32 | 4 | change | Number of approved changes |
| 36 | 4 | open change | Number of the approved change that has not reached its object yet, or zero |
| 40 | 32 | key | `key[count]` |
| 72 | 32 | head | Digest of the newest record |
| 104 | 32 | checksum | `SHA` over the bytes 0 to 103 |

The checksum finds defects. It does not protect against somebody who writes the secure storage.
