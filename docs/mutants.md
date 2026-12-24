# Planted errors without an effect

`tools/mutate.py` changes one place of the library at a time and runs the tests. This page lists
the changes that no test can notice, because the library behaves the same with them. The program
reads the list and fails if a change survives that is not on it.

The first complete run found 134 surviving changes in 935. Most of them were gaps in the tests:
nobody had checked, for example, who is named in the record of a refused request, or that a log
with a single record is examined at opening. They were closed with the suite `content` and with
new cases in the others. Some changes showed statements and conditions that had no effect; that
code was removed.

## Wiping of keys in local memory

After these functions return, the memory belongs to the next function call. A test in C cannot
read it without undefined behaviour. The writes cannot be optimised away: `stl_bytes_wipe()` writes
through a volatile pointer. That each function calls it was checked by reading.

- stl_format.c, stl_format_put_statement(): `stl_bytes_wipe(key, STL_KEY_SIZE);` -> `;`
- stl_format.c, stl_format_seal(): `stl_bytes_wipe(seal_key, STL_KEY_SIZE);` -> `;`
- stl_format.c, stl_format_next_key(): `stl_bytes_wipe(next, STL_KEY_SIZE);` -> `;`
- stl_log.c, store_anchor(): `stl_bytes_wipe(raw, STL_ANCHOR_SIZE);` -> `;`
- stl_log.c, count_record(): `wipe_anchor(&next);` -> `;`
- stl_log.c, stl_log_close_change(): `wipe_anchor(&next);` -> `;`
- stl_log.c, stl_log_create(): `stl_bytes_wipe(raw, STL_ANCHOR_SIZE);` -> `;`
- stl_log.c, stl_log_open(): `stl_bytes_wipe(raw, STL_ANCHOR_SIZE);` -> `;`
- stl_sha256.c, stl_hmac_sha256(): `stl_bytes_wipe(pad, STL_SHA256_BLOCK_SIZE);` -> `;`
- stl_sha256.c, stl_hmac_sha256(): `stl_bytes_wipe(inner, STL_DIGEST_SIZE);` -> `;`

The wiping of keys that stay visible to the caller is tested: after `stl_log_close()`, after
`stl_log_create()`, and after the end of a hash calculation.

## First values that are always replaced

Every variable gets a value where it is declared. In these places a called function replaces it
before it is read, or it is read only if that function has succeeded.

- stl_guard.c, record_once(): `bool is_known = false;` -> `bool is_known = true;`
- stl_guard.c, stl_guard_release(): `uint32_t last = 0U;` -> `uint32_t last = 1U;`
- stl_log.c, prepare_sector(): `bool blank = false;` -> `bool blank = true;`
- stl_log.c, settle(): `uint32_t torn = 0U;` -> `uint32_t torn = 1U;`
- stl_log.c, stl_log_settle(): `uint32_t slot = 0U;` -> `uint32_t slot = 1U;`
- stl_log.c, stl_log_write(): `uint32_t slot = 0U;` -> `uint32_t slot = 1U;`
- stl_log.c, stl_log_find_last(): `uint32_t skipped = 0U;` -> `uint32_t skipped = 1U;`
- stl_log.c, stl_log_read(): `uint32_t skipped = 0U;` -> `uint32_t skipped = 1U;`
- stl_log.c, stl_log_check(): `uint32_t skipped = 0U;` -> `uint32_t skipped = 1U;`
- stl_log.c, stl_log_check(): `uint32_t gap_slot = 0U;` -> `uint32_t gap_slot = 1U;`
- stl_log.c, find_release(): `uint32_t skipped = 0U;` -> `uint32_t skipped = 1U;`
- stl_log.c, find_release(): `*newest = 0U;` -> `*newest = 1U;`
- stl_log.c, find_release(): `*newest = 0U;` -> `;`
- stl_log.c, find_release(): `release->last = 0U;` -> `release->last = 1U;`
- stl_log.c, find_release(): `release->last = 0U;` -> `;`
- stl_log.c, release_due(): `uint64_t newest = 0U;` -> `uint64_t newest = 1U;`
- stl_log.c, release_due(): `uint64_t now = 0U;` -> `uint64_t now = 1U;`

`gap_slot` is read only if `gap_size` is not zero, and both are set together. `*newest` is
compared with times that count since 1970, and it is used only after a record behind the oldest
sector has replaced it.

## Limits with the same result on both sides

At the limit itself, both branches give the same value.

- stl_guard.c, record_rejection(): `entry.repeat = (uint16_t)((guard->rejected < REPEAT_MAX) ? guard->rejected : REPEAT_MAX);` -> `entry.repeat = (uint16_t)((guard->rejected <= REPEAT_MAX) ? guard->rejected : REPEAT_MAX);`
- stl_log.c, required_free_slots(): `required = (quarter > reserve) ? (quarter + 1U) : (reserve + 1U);` -> `required = (quarter >= reserve) ? (quarter + 1U) : (reserve + 1U);`
- stl_log.c, find_release(): `else if (is_synced && (record.time > *newest))` -> `else if (is_synced && (record.time >= *newest))`

## A limit that matters for other compilers

For the number 2,147,483,647 the second branch casts 0x80000000 to `int32_t`. The result of that
cast is defined by the compiler. GCC and Clang return the right number; the library does not rely
on it.

- stl_guard.c, stl_value_to_number(): `if (bits <= (uint32_t)INT32_MAX)` -> `if (bits < (uint32_t)INT32_MAX)`
