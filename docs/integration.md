# Integration

What the device has to provide, in which order the functions are called, and what the
manufacturer has to keep.

## 1. Conditions

The requirements hold only if these conditions hold. A project that uses the library takes them
over into its own requirements.

| | Condition |
|---|---|
| STL-A01 | The secure storage replaces the anchor as a whole. After a power failure it holds the old or the new one |
| STL-A02 | Nobody outside the firmware can read or write the secure storage. The old anchor cannot be recovered after it was replaced, and `anchor_load()` and `anchor_store()` leave no copy in the memory |
| STL-A03 | `anchor_load()` returns `STL_E_NOT_FOUND` only if no anchor was ever stored. An unreadable anchor is `STL_E_PORT` |
| STL-A04 | The firmware that calls the library is authentic: secure boot, closed debug port |
| STL-A05 | The time has the quality `STL_CLOCK_SYNCED` only if it comes from an authenticated source |
| STL-A06 | `approval_valid()` checks a proof that only the named person or that person's token can make, and whether this person may change this object |
| STL-A07 | `object_write()` leaves the old or the new value after a power failure. For an image, that is a switch between two complete slots |
| STL-A08 | `object_read()` returns the value in use and not a copy that the library wrote before |
| STL-A09 | The machine runs only after `stl_guard_start()` has returned `STL_OK`, and stops when a function returns `STL_E_PORT` |
| STL-A10 | `change_permitted()` is true only while a changed value cannot endanger anybody |
| STL-A11 | All calls for one log come one after the other. The library has no lock |
| STL-A12 | Flash with ECC reports a cell that cannot be read reliably as an error |
| STL-A13 | The device key is random, different for each device, and kept by the manufacturer for as long as the log may have to be verified. No copy of it stays in the device, because all keys of the log can be derived from it |
| STL-A14 | The configuration of the log never changes in the field |

`stl_guard_start()` may apply a change that was approved and recorded before a power failure.
Call it before the drives get energy.

Compile the files in `src/` without link-time optimization, as the target `stl` of `CMakeLists.txt`
does. The library wipes the stack that a calculation with a key has used, and this relies on calls
between the files. The rest of the product can use link-time optimization. Run the suite `wipe` with
the compiler and the options of the product. If it finds a part of a key, the functions of this build
need more stack than the 320 bytes that are wiped on a 32-bit processor, or 640 bytes on a 64-bit
processor: define `STL_STACK_AREA` with a larger number.

## 2. Size of the log

```
slots = (sector size / 160) · sector count
```

At least 32 slots in two sectors are needed. The reserve is at least eight slots plus one for
each guarded object, and less than half of the log. Nothing can be released in the first five
years, so the log has to hold everything that is recorded in that time. Approved changes may use
all slots but the reserve, all other entries stop at three quarters of the slots.

Example: 16 sectors of 4 KB hold 400 records.

## 3. In production

1. Write the identity and a random device key. Store the key in the database of the manufacturer.
2. `stl_log_create()`. It erases the area and stores the first anchor. Wipe your copy of the key in the
   device afterwards.
3. `stl_log_open()`, `stl_guard_init()`.
4. `stl_guard_commission()` records the first value of each object.
5. `stl_guard_start()` has to return `STL_OK`.

## 4. At every start

```c
status = stl_log_open(&log, &port, &config);
if ((status == STL_OK) || (status == STL_E_TAMPERED))
{
    status = stl_guard_init(&guard, &log, &guard_port, objects, OBJECT_COUNT);
}
if (status == STL_OK)
{
    status = stl_guard_start(&guard);
}
/* The machine may run only if status is STL_OK now. */
```

| Result of `stl_guard_start()` | Meaning | What to do |
|---|---|---|
| `STL_OK` | All objects have their approved values | Run |
| `STL_E_MISMATCH` | An object was changed around the library, possibly back to an earlier value. It is recorded | Approved change of this object, then start again |
| `STL_E_NOT_COMMISSIONED` | An object has no approved value | Approved change, or commissioning in production |
| `STL_E_TAMPERED` | The log is damaged | Export the flash first. Then `stl_guard_accept_damage()` with an approval, and an approved change of each object |
| `STL_E_PORT` | Storage or flash reports an error | Service |

If `stl_log_open()` returns `STL_E_TAMPERED` and the anchor itself is damaged, the log stays
closed and `stl_guard_init()` returns `STL_E_ARGUMENT`. Such a device goes back to the
manufacturer.

## 5. A change

1. The service tool sends object and new value.
2. `stl_guard_message()` builds the message that the approval has to cover.
3. The person approves; the tool returns the proof.
4. `stl_guard_change()` checks, records and applies.

If anything changes in between, for example the present value, the proof does not fit any more
and has to be made again.

An approved change stores the anchor twice: when its record counts, and when the object has the new
value. Include both in the calculation of the endurance of the secure storage.

## 6. While the machine runs

- Call `stl_guard_release()` about once a month. `STL_E_NOT_DUE` is the normal result.
- Record a new setting of the clock with `stl_log_append()` and an event of your own.
- Events of your own start with `STL_EVENT_APPLICATION`.

## 7. Reading and verifying

Export the flash area as it is. Ask for a statement with a new random nonce, so that a missing
end is noticed:

```bash
python3 tools/stl_verify.py log.bin --sector-size 4096 --key @device.key --device-id @device.id \
    --statement statement.bin --nonce @nonce.txt
```

The exit code is 0 if nothing was found. The program needs the device key, so it belongs to the
manufacturer and not to the service technician. `--csv` and `--json` write the records and
the findings to a file.

## 8. Resources

`python3 tools/check_target.py` prints them for the compiler in use. The values for GCC 13 are in
the [test report](test-report.md). The run time grows with the number of records: a check reads
and hashes every one, 160 bytes each.
