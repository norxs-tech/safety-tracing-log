/**
 * @file      test_wipe.c
 * @brief     Searches the stack for keys after the functions of the library have returned.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * Each operation runs in a thread whose stack is an array of this file. After the thread has
 * ended, the array is ordinary memory, and the test searches it. SHA-256 turns a key into other
 * values that are worth as much: the padded key of HMAC, the end of the message schedule, from
 * which the key can be calculated back, and the chaining values, which make a valid tag without
 * the key. The search looks for all of them, and for the rest of the calculation: the working
 * variables of the last round, and the inner digest of HMAC with the block that contains it.
 */

/* For the stack of a thread. */
#define _POSIX_C_SOURCE 200809L

#include <pthread.h>
#include <string.h>

#include "sim.h"
#include "stl/stl_sha256.h"
#include "stl_format.h"
#include "test.h"

#define STACK_SIZE   (262144U)
#define DISTANCE     (8192U)
#define FOUND_LENGTH (8U) /* consecutive bytes of a value that count as found */
#define ROUNDS       (64U)
#define BLOCK_WORDS  (16U)
#define SCHEDULE_END (ROUNDS - BLOCK_WORDS)

/* Positions and purposes from docs/format.md. */
#define ANCHOR_KEY        (40U)
#define ANCHOR_CHECKSUM   (104U)
#define PURPOSE_SEAL      (1U)
#define PURPOSE_NEXT      (2U)
#define PURPOSE_STATEMENT (3U)

/* For functions that use memory which belongs to no variable any more, or leave a value there. */
#if defined(__clang__)
#define UNCHECKED __attribute__((no_sanitize("address", "memory"), noinline))
#else
#define UNCHECKED __attribute__((no_sanitize_address, noinline))
#endif

/*
 * For functions that calculate with a key. A new thread begins with the registers of the old one,
 * and the registers of the caller hold nothing of the calculation in this way.
 */
#define SEPARATE __attribute__((noinline))

static rig_t rig;
static _Alignas(65536) unsigned char stack[STACK_SIZE];
static size_t searched; /* bytes of the stack below the function that starts the operation */

/* ------------------------------------------------------------------------------------- */
/* Operations and their stack                                                            */
/* ------------------------------------------------------------------------------------- */

typedef enum
{
    OP_CREATE,
    OP_OPEN,
    OP_NOTE,
    OP_CHANGE,
    OP_STATEMENT,
    OP_SEAL,
    OP_NEXT_KEY,
    OP_LEAVE
} operation_t;

static operation_t operation;
static stl_status_t result;
static uint8_t left_behind[STL_SHA256_BLOCK_SIZE];
static uint8_t record_key[STL_KEY_SIZE];
static uint8_t record[STL_RECORD_SIZE];

/* A function of its own: the array of the caller stays in one piece then. */
UNCHECKED static void fill(volatile uint8_t copy[STL_SHA256_BLOCK_SIZE])
{
    uint32_t i;

    for (i = 0U; i < STL_SHA256_BLOCK_SIZE; i++)
    {
        copy[i] = left_behind[i];
    }
}

/* Leaves a value in a local variable, as a function does that wipes nothing. */
UNCHECKED static stl_status_t leave(void)
{
    volatile uint8_t copy[STL_SHA256_BLOCK_SIZE];

    fill(copy);

    return (copy[0] == left_behind[0]) ? STL_OK : STL_E_ARGUMENT;
}

SEPARATE static void perform(void)
{
    static const uint8_t nonce[STL_NONCE_SIZE] = {1U, 2U, 3U};
    static uint8_t statement[STL_STATEMENT_SIZE];

    switch (operation)
    {
        case OP_CREATE:
            result = stl_log_create(&rig.log, &rig.port, &rig.config, sim_key);
            break;
        case OP_OPEN:
            result = stl_log_open(&rig.log, &rig.port, &rig.config);
            break;
        case OP_NOTE:
            result = rig_note(&rig, 1U);
            break;
        case OP_CHANGE:
            result = rig_change_number(&rig, SIM_SPEED_LIMIT, 800);
            break;
        case OP_STATEMENT:
            result = stl_log_statement(&rig.log, nonce, statement);
            break;
        case OP_SEAL:
            stl_format_seal(record_key, record, &record[STL_RECORD_TAG_OFFSET]);
            result = STL_OK;
            break;
        case OP_NEXT_KEY:
            stl_format_next_key(record_key);
            result = STL_OK;
            break;
        default:
            result = leave();
            break;
    }
}

/*
 * What the thread does at its start and at its end uses the stack too. The array keeps some distance
 * to it. Only the operation uses the stack below the array.
 */
UNCHECKED static void *run(void *unused)
{
    volatile uint8_t distance[DISTANCE];
    uint32_t i;

    for (i = 0U; i < DISTANCE; i++)
    {
        distance[i] = 0U;
    }
    searched = (size_t)((uintptr_t)distance - (uintptr_t)stack);
    perform();
    distance[0] = distance[DISTANCE - 1U];

    return unused;
}

SEPARATE static void keep_key(uint8_t copy[STL_KEY_SIZE], const uint8_t *key)
{
    memcpy(copy, key, STL_KEY_SIZE);
}

/* Runs an operation on the stack that is searched afterwards. */
static stl_status_t run_there(operation_t wanted)
{
    pthread_attr_t attributes;
    pthread_t thread;

    memset(stack, 0, sizeof(stack));
    operation = wanted;
    CHECK(pthread_attr_init(&attributes) == 0);
    CHECK(pthread_attr_setstack(&attributes, stack, sizeof(stack)) == 0);
    if (CHECK(pthread_create(&thread, &attributes, &run, NULL) == 0))
    {
        CHECK(pthread_join(thread, NULL) == 0);
    }
    (void)pthread_attr_destroy(&attributes);

    return result;
}

/* ------------------------------------------------------------------------------------- */
/* Search                                                                                */
/* ------------------------------------------------------------------------------------- */

/* True if eight consecutive bytes of the value are anywhere on the stack of the operation. */
UNCHECKED static bool is_there(const void *value, size_t length)
{
    const unsigned char *const wanted = value;
    const volatile unsigned char *const memory = stack;
    size_t at = 0U;
    size_t from;
    bool found = false;

    /* The stack grows downwards. The part that the thread has never used is still zero. */
    while ((at < searched) && (memory[at] == 0U))
    {
        at++;
    }
    for (; (!found) && ((at + FOUND_LENGTH) <= searched); at++)
    {
        for (from = 0U; (!found) && ((from + FOUND_LENGTH) <= length); from++)
        {
            size_t same = 0U;

            while ((same < FOUND_LENGTH) && (memory[at + same] == wanted[from + same]))
            {
                same++;
            }
            found = (same == FOUND_LENGTH);
        }
    }

    return found;
}

static uint32_t rotate(uint32_t value, uint32_t count)
{
    return (value >> count) | (value << (32U - count));
}

static uint32_t small0(uint32_t value)
{
    return rotate(value, 7U) ^ rotate(value, 18U) ^ (value >> 3U);
}

static uint32_t small1(uint32_t value)
{
    return rotate(value, 17U) ^ rotate(value, 19U) ^ (value >> 10U);
}

/* Message schedule of FIPS 180-4, 6.2.2, step 1. */
static void expand(const uint8_t block[STL_SHA256_BLOCK_SIZE], uint32_t schedule[ROUNDS])
{
    uint32_t i;

    for (i = 0U; i < BLOCK_WORDS; i++)
    {
        schedule[i] = ((uint32_t)block[4U * i] << 24U) | ((uint32_t)block[(4U * i) + 1U] << 16U) |
                      ((uint32_t)block[(4U * i) + 2U] << 8U) | (uint32_t)block[(4U * i) + 3U];
    }
    for (i = BLOCK_WORDS; i < ROUNDS; i++)
    {
        schedule[i] = small1(schedule[i - 2U]) + schedule[i - 7U] + small0(schedule[i - 15U]) +
                      schedule[i - 16U];
    }
}

/* The same step backwards: calculates the whole schedule from its last 16 words. */
static void expand_backwards(uint32_t schedule[ROUNDS])
{
    uint32_t i;

    for (i = ROUNDS - 1U; i >= BLOCK_WORDS; i--)
    {
        schedule[i - 16U] =
            schedule[i] - (small1(schedule[i - 2U]) + schedule[i - 7U] + small0(schedule[i - 15U]));
    }
}

/* Key of HMAC, extended to a block and combined with one of the two pads. */
static void pad_key(const uint8_t key[STL_KEY_SIZE], uint8_t pad,
                    uint8_t block[STL_SHA256_BLOCK_SIZE])
{
    uint32_t i;

    for (i = 0U; i < STL_SHA256_BLOCK_SIZE; i++)
    {
        block[i] = (uint8_t)(((i < STL_KEY_SIZE) ? key[i] : 0U) ^ pad);
    }
}

/* True if the stack holds the end of the message schedule of a block. */
static bool is_schedule_there(const uint8_t block[STL_SHA256_BLOCK_SIZE])
{
    uint32_t schedule[ROUNDS];

    expand(block, schedule);

    return is_there(&schedule[SCHEDULE_END], STL_SHA256_BLOCK_SIZE);
}

/* Hashes a block. The working variables of the last round are the difference of the two states. */
static void hash_block(stl_sha256_t *hash, const uint8_t block[STL_SHA256_BLOCK_SIZE],
                       uint32_t working[STL_SHA256_STATE_WORDS])
{
    uint32_t i;

    memcpy(working, hash->state, STL_DIGEST_SIZE);
    stl_sha256_update(hash, block, STL_SHA256_BLOCK_SIZE);
    for (i = 0U; i < STL_SHA256_STATE_WORDS; i++)
    {
        working[i] = hash->state[i] - working[i];
    }
}

/* True if the stack holds the key or anything that is worth as much. */
SEPARATE static bool is_key_there(const uint8_t key[STL_KEY_SIZE])
{
    static const uint8_t pads[] = {0x00U, 0x36U, 0x5CU};
    bool found = false;
    uint32_t i;

    for (i = 0U; i < sizeof(pads); i++)
    {
        uint8_t block[STL_SHA256_BLOCK_SIZE];
        uint32_t words[ROUNDS];
        uint32_t working[STL_SHA256_STATE_WORDS];
        stl_sha256_t hash;

        pad_key(key, pads[i], block);
        expand(block, words);
        stl_sha256_start(&hash);
        hash_block(&hash, block, working);
        found = found || is_there(block, STL_KEY_SIZE) || is_there(words, STL_KEY_SIZE) ||
                is_schedule_there(block) || is_there(hash.state, sizeof(hash.state)) ||
                is_there(working, sizeof(working));
    }

    return found;
}

/* True if the stack holds the digest of the inner hash of HMAC or a part of the outer hash. */
SEPARATE static bool is_hmac_there(const uint8_t key[STL_KEY_SIZE], const uint8_t *data,
                                   uint32_t length)
{
    uint8_t block[STL_SHA256_BLOCK_SIZE];
    uint8_t last[STL_SHA256_BLOCK_SIZE] = {0U};
    uint32_t working[STL_SHA256_STATE_WORDS];
    stl_sha256_t hash;

    pad_key(key, 0x36U, block);
    stl_sha256_start(&hash);
    stl_sha256_update(&hash, block, sizeof(block));
    stl_sha256_update(&hash, data, length);
    stl_sha256_finish(&hash, last);

    /* Last block of the outer hash: the inner digest, one bit, zeros and the length in bits. */
    last[STL_DIGEST_SIZE] = 0x80U;
    last[62] = (uint8_t)(((STL_SHA256_BLOCK_SIZE + STL_DIGEST_SIZE) * 8U) >> 8U);
    pad_key(key, 0x5CU, block);
    stl_sha256_start(&hash);
    stl_sha256_update(&hash, block, sizeof(block));
    hash_block(&hash, last, working);

    return is_there(last, STL_DIGEST_SIZE) || is_schedule_there(last) ||
           is_there(working, sizeof(working));
}

/* True if the stack holds a part of the calculation of the checksum of the anchor. */
SEPARATE static bool is_anchor_there(void)
{
    /* The bytes in front of the checksum fill one block and a part of the next one. */
    const size_t rest = ANCHOR_CHECKSUM - STL_SHA256_BLOCK_SIZE;
    uint8_t second[STL_SHA256_BLOCK_SIZE] = {0U};
    const uint8_t *const blocks[] = {rig.sim.anchor, second};
    stl_sha256_t hash;
    bool found = false;
    uint32_t i;

    memcpy(second, &rig.sim.anchor[STL_SHA256_BLOCK_SIZE], rest);
    second[rest] = 0x80U;
    second[62] = (uint8_t)((ANCHOR_CHECKSUM * 8U) >> 8U);
    second[63] = (uint8_t)((ANCHOR_CHECKSUM * 8U) & 0xFFU);

    stl_sha256_start(&hash);
    for (i = 0U; i < 2U; i++)
    {
        uint32_t working[STL_SHA256_STATE_WORDS];

        hash_block(&hash, blocks[i], working);
        found = found || is_schedule_there(blocks[i]) || is_there(working, sizeof(working));
    }

    return found;
}

/* ------------------------------------------------------------------------------------- */
/* Tests                                                                                 */
/* ------------------------------------------------------------------------------------- */

SEPARATE static void derive(const uint8_t key[STL_KEY_SIZE], uint32_t purpose,
                            uint8_t derived[STL_KEY_SIZE])
{
    const uint8_t label[] = {'T', 'L', '-', 'K', 'D', 'F', 1U, (uint8_t)purpose};

    CHECK(!is_hmac_there(key, label, sizeof(label)));
    stl_hmac_sha256(key, STL_KEY_SIZE, label, sizeof(label), derived);
}

/* Leaves a value on the stack and tells whether the search takes it for the key of the device. */
static bool is_recognized(const void *value, size_t length)
{
    memset(left_behind, 0, sizeof(left_behind));
    memcpy(left_behind, value, length);
    CHECK(run_there(OP_LEAVE) == STL_OK);

    return is_key_there(sim_key);
}

static void test_search(void)
{
    static const uint8_t other[STL_KEY_SIZE] = {0xA5U, 0x5AU, 0xC3U, 0x3CU,
                                                0x96U, 0x69U, 0x0FU, 1U};
    uint8_t block[STL_SHA256_BLOCK_SIZE];
    uint32_t schedule[ROUNDS];
    uint32_t backwards[ROUNDS] = {0U};
    uint32_t working[STL_SHA256_STATE_WORDS];
    stl_sha256_t hash;

    CASE("STL-R02", "the search of the stack finds a key and everything that is worth as much");
    CHECK(!is_recognized(other, sizeof(other)));
    CHECK(is_there(other, FOUND_LENGTH));
    CHECK(is_recognized(sim_key, sizeof(sim_key)));

    pad_key(sim_key, 0x5CU, block);
    expand(block, schedule);
    CHECK(is_recognized(block, sizeof(block)));
    CHECK(is_recognized(schedule, STL_SHA256_BLOCK_SIZE));

    /* The end of the schedule gives back the block and with it the key. */
    memcpy(&backwards[SCHEDULE_END], &schedule[SCHEDULE_END], STL_SHA256_BLOCK_SIZE);
    expand_backwards(backwards);
    CHECK(memcmp(backwards, schedule, sizeof(schedule)) == 0);
    CHECK(is_recognized(&schedule[SCHEDULE_END], STL_SHA256_BLOCK_SIZE));

    stl_sha256_start(&hash);
    hash_block(&hash, block, working);
    CHECK(is_recognized(hash.state, sizeof(hash.state)));
    CHECK(is_recognized(working, sizeof(working)));
}

/* Later calls overwrite what these functions leave behind, so each of them runs alone here. */
static void test_derivation(void)
{
    uint8_t key[STL_KEY_SIZE];
    uint8_t derived[STL_KEY_SIZE];

    CASE("STL-R02", "the functions that derive keys leave none of them on the stack");
    memcpy(record_key, sim_key, sizeof(record_key));
    memset(record, 0x5A, sizeof(record));
    CHECK(run_there(OP_SEAL) == STL_OK);
    derive(record_key, PURPOSE_SEAL, derived);
    CHECK(!is_key_there(record_key));
    CHECK(!is_key_there(derived));
    CHECK(!is_hmac_there(derived, record, STL_RECORD_TAG_OFFSET));

    keep_key(key, record_key);
    CHECK(run_there(OP_NEXT_KEY) == STL_OK);
    derive(key, PURPOSE_NEXT, derived);
    CHECK(memcmp(record_key, derived, sizeof(derived)) == 0);
    CHECK(!is_key_there(key));
    CHECK(!is_key_there(derived));
}

static void test_create_and_open(void)
{
    CASE("STL-R02", "creating and opening a log leaves no key on the stack");
    sim_reset(&rig.sim);
    CHECK(run_there(OP_CREATE) == STL_OK);
    CHECK(!is_key_there(sim_key));
    CHECK(!is_anchor_there());

    /* The device refuses a second log. It has read the anchor of the first one for that. */
    CHECK(run_there(OP_CREATE) == STL_E_DENIED);
    CHECK(!is_key_there(sim_key));
    CHECK(!is_anchor_there());

    CHECK(run_there(OP_OPEN) == STL_OK);
    CHECK(!is_key_there(sim_key));
    CHECK(!is_anchor_there());
}

/*
 * Runs an operation that writes or counts one record and searches for the keys of this record. The
 * test derives them after the operation, so that no copy of them exists before.
 */
static void check_record(operation_t wanted)
{
    uint8_t key[STL_KEY_SIZE];
    uint8_t seal[STL_KEY_SIZE];
    uint8_t next[STL_KEY_SIZE];

    keep_key(key, &rig.sim.anchor[ANCHOR_KEY]);
    CHECK(run_there(wanted) == STL_OK);
    derive(key, PURPOSE_SEAL, seal);
    derive(key, PURPOSE_NEXT, next);
    CHECK(memcmp(rig.log.anchor.key, next, sizeof(next)) == 0);
    CHECK(!is_key_there(key));
    CHECK(!is_key_there(seal));
    CHECK(!is_key_there(next));
    CHECK(!is_anchor_there());
}

static void test_records(void)
{
    CASE("STL-R02", "a new record leaves neither its key nor the next one on the stack");
    rig_commissioned(&rig);
    check_record(OP_NOTE);
    check_record(OP_CHANGE);

    /* A record that is complete but not counted: the next start checks its seal and counts it. */
    rig.sim.broken = 1U << SIM_ANCHOR_STORE;
    CHECK(rig_note(&rig, 0U) == STL_E_PORT);
    sim_power_on(&rig.sim);
    check_record(OP_OPEN);
}

static void test_statement(void)
{
    uint8_t key[STL_KEY_SIZE];

    CASE("STL-R02", "a statement leaves no key on the stack");
    CHECK(run_there(OP_STATEMENT) == STL_OK);
    derive(rig.log.anchor.key, PURPOSE_STATEMENT, key);
    CHECK(!is_key_there(key));
    CHECK(!is_key_there(rig.log.anchor.key));
}

void suite_wipe(void)
{
    /*
     * With the first call of a function of the standard library, the loader saves the registers
     * on the stack, and they can hold a part of a key. Each operation therefore runs once before.
     */
    rig_commissioned(&rig);
    (void)run_there(OP_NOTE);
    (void)run_there(OP_CHANGE);
    (void)run_there(OP_STATEMENT);
    (void)run_there(OP_OPEN);
    (void)run_there(OP_CREATE);

    test_search();
    test_derivation();
    test_create_and_open();
    test_records();
    test_statement();
}
