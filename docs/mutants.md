# Planted errors without an effect

`tools/mutate.py` changes one place of the library at a time and runs the tests. This page lists
the changes that no test can notice, because the library behaves the same with them. The program
reads the list and fails if a change survives that is not on it.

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
