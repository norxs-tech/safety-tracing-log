/**
 * @file      test_content.c
 * @brief     Exact bytes of the format, and the content of the record of each event.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The other suites ask whether records are intact. This one asks whether they say the right
 * thing. The expected bytes come from tools/make_vectors.py, which follows docs/format.md.
 */

#include <string.h>

#include "format_vectors.h"
#include "sim.h"
#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "test.h"

static rig_t rig;

static const uint8_t zero[STL_VALUE_SIZE] = {0U};

/* Fills a field with a pattern that no other field has. Same as pattern() in make_vectors.py. */
static void pattern(uint8_t *data, uint32_t length, uint8_t first)
{
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        data[i] = (uint8_t)(first + i);
    }
}

static void example_record(stl_record_t *record)
{
    record->entry.event = 2U;
    record->entry.outcome = 5U;
    record->entry.repeat = 0x0102U;
    record->entry.actor = 0x13141516U;
    record->entry.object = 0x1718191AU;
    pattern(record->entry.before, STL_VALUE_SIZE, 0x20U);
    pattern(record->entry.after, STL_VALUE_SIZE, 0x60U);
    record->clock = 1U;
    record->sequence = 0x03040506U;
    record->change = 0x0708090AU;
    record->time = 0x0B0C0D0E0F101112U;
    pattern(record->previous, STL_DIGEST_SIZE, 0xA0U);
}

static void example_anchor(stl_anchor_t *anchor)
{
    anchor->count = 0x01020304U;
    anchor->next_slot = 0x05060708U;
    anchor->first_sequence = 0x090A0B0CU;
    anchor->first_slot = 0x0D0E0F10U;
    anchor->base_sequence = 0x11121314U;
    anchor->base_slot = 0x15161718U;
    anchor->change = 0x191A1B1CU;
    anchor->open_change = 0x1D1E1F20U;
    pattern(anchor->key, STL_KEY_SIZE, 0x40U);
    pattern(anchor->head, STL_DIGEST_SIZE, 0x80U);
}

static void test_bytes_of_the_format(void)
{
    stl_record_t record;
    stl_record_t back;
    stl_anchor_t anchor;
    stl_anchor_t loaded;
    uint8_t raw[STL_RECORD_SIZE];
    uint8_t raw_anchor[STL_ANCHOR_SIZE];
    uint8_t statement[STL_STATEMENT_SIZE];
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t value[STL_VALUE_SIZE];
    uint8_t nonce[STL_NONCE_SIZE];
    uint8_t key[STL_KEY_SIZE];
    uint8_t digest[STL_DIGEST_SIZE];

    CASE("STL-R19", "a record has the documented bytes, and every field is read back");
    example_record(&record);
    pattern(key, STL_KEY_SIZE, 0x40U);
    memset(raw, 0xEE, sizeof(raw));
    stl_format_put_record(&record, raw);
    stl_format_seal(key, raw, &raw[STL_RECORD_TAG_OFFSET]);
    CHECK(memcmp(raw, vector_record, sizeof(raw)) == 0);
    memset(&back, 0, sizeof(back));
    CHECK(stl_format_get_record(vector_record, &back));
    CHECK(back.entry.event == record.entry.event);
    CHECK(back.entry.outcome == record.entry.outcome);
    CHECK(back.entry.repeat == record.entry.repeat);
    CHECK(back.entry.actor == record.entry.actor);
    CHECK(back.entry.object == record.entry.object);
    CHECK(memcmp(back.entry.before, record.entry.before, STL_VALUE_SIZE) == 0);
    CHECK(memcmp(back.entry.after, record.entry.after, STL_VALUE_SIZE) == 0);
    CHECK(back.clock == record.clock);
    CHECK(back.sequence == record.sequence);
    CHECK(back.change == record.change);
    CHECK(back.time == record.time);
    CHECK(memcmp(back.previous, record.previous, STL_DIGEST_SIZE) == 0);

    CASE("STL-R19", "keys and the start of the chain have the documented values");
    stl_format_next_key(key);
    CHECK(memcmp(key, vector_next_key, sizeof(key)) == 0);
    stl_format_genesis(sim_config.device_id, digest);
    CHECK(memcmp(digest, vector_genesis, sizeof(digest)) == 0);

    CASE("STL-R19", "an anchor has the documented bytes, and every field is read back");
    example_anchor(&anchor);
    memset(raw_anchor, 0xEE, sizeof(raw_anchor));
    stl_format_put_anchor(&anchor, raw_anchor);
    CHECK(memcmp(raw_anchor, vector_anchor, sizeof(raw_anchor)) == 0);
    memset(&loaded, 0, sizeof(loaded));
    CHECK(stl_format_get_anchor(vector_anchor, &loaded));
    CHECK(loaded.count == anchor.count);
    CHECK(loaded.next_slot == anchor.next_slot);
    CHECK(loaded.first_sequence == anchor.first_sequence);
    CHECK(loaded.first_slot == anchor.first_slot);
    CHECK(loaded.base_sequence == anchor.base_sequence);
    CHECK(loaded.base_slot == anchor.base_slot);
    CHECK(loaded.change == anchor.change);
    CHECK(loaded.open_change == anchor.open_change);
    CHECK(memcmp(loaded.key, anchor.key, STL_KEY_SIZE) == 0);
    CHECK(memcmp(loaded.head, anchor.head, STL_DIGEST_SIZE) == 0);

    CASE("STL-R14", "a statement has the documented bytes");
    pattern(nonce, STL_NONCE_SIZE, 0xC0U);
    memset(statement, 0xEE, sizeof(statement));
    stl_format_put_statement(&anchor, sim_config.device_id, nonce, statement);
    CHECK(memcmp(statement, vector_statement, sizeof(statement)) == 0);

    CASE("STL-R08", "the message of an approval has the documented bytes");
    rig_commissioned(&rig);
    stl_value_from_number(800, value);
    memset(message, 0xEE, sizeof(message));
    CHECK(stl_guard_message(&rig.guard, SIM_ENGINEER, SIM_SPEED_LIMIT, value, message) == STL_OK);
    CHECK(memcmp(message, vector_message, sizeof(message)) == 0);
}

/* What a record has to say. */
typedef struct
{
    uint8_t event;
    uint8_t outcome;
    uint16_t repeat;
    uint32_t actor;
    uint32_t object;
    const uint8_t *before;
    const uint8_t *after;
} expected_t;

static void check_record(uint32_t age, const expected_t *expected)
{
    stl_record_t record;

    CHECK(stl_log_read(&rig.log, age, &record) == STL_OK);
    CHECK(record.entry.event == expected->event);
    CHECK(record.entry.outcome == expected->outcome);
    CHECK(record.entry.repeat == expected->repeat);
    CHECK(record.entry.actor == expected->actor);
    CHECK(record.entry.object == expected->object);
    CHECK(memcmp(record.entry.before, expected->before, STL_VALUE_SIZE) == 0);
    CHECK(memcmp(record.entry.after, expected->after, STL_VALUE_SIZE) == 0);
}

static void test_records_of_a_change(void)
{
    uint8_t old[STL_VALUE_SIZE];
    uint8_t new[STL_VALUE_SIZE];
    expected_t expected = {
        STL_EVENT_BASELINE, STL_OUTCOME_DONE, 1U, SIM_ENGINEER, SIM_SPEED_LIMIT, zero, old};
    uint32_t count;

    stl_value_from_number(1500, old);
    stl_value_from_number(800, new);

    CASE("STL-R07", "the record of a first value names person, object and value");
    rig_commissioned(&rig);
    check_record(SIM_OBJECTS - 1U, &expected);

    CASE("STL-R07", "the record of a change names person, object and both values");
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    expected.event = STL_EVENT_CHANGE;
    expected.before = old;
    expected.after = new;
    check_record(0U, &expected);

    CASE("STL-R07", "a value that cannot be stored is recorded, also if the driver says nothing");
    for (count = 0U; count < 2U; count++)
    {
        rig_commissioned(&rig);
        rig.sim.broken = 1U << SIM_OBJECT_WRITE;
        rig.sim.fail_silently = (count == 1U);
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_PORT);
        CHECK(rig.guard.state == STL_GUARD_STOPPED);
        expected.event = STL_EVENT_CHANGE_FAILED;
        expected.outcome = STL_OUTCOME_STORE_FAILED;
        expected.actor = 0U;
        check_record(0U, &expected);
        CHECK(rig_restart(&rig) == STL_E_PORT);
    }

    CASE("STL-R07", "a change that the start has finished is recorded with its person");
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(memcmp(rig.sim.objects[0], new, STL_VALUE_SIZE) == 0);
    expected.event = STL_EVENT_CHANGE_FINISHED;
    expected.outcome = STL_OUTCOME_DONE;
    expected.actor = SIM_ENGINEER;
    check_record(0U, &expected);

    CASE("STL-R11",
         "the record of a deviation holds the approved value and the one that was found");
    rig_commissioned(&rig);
    memcpy(rig.sim.objects[0], new, STL_VALUE_SIZE);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    expected.event = STL_EVENT_MISMATCH;
    expected.actor = 0U;
    check_record(0U, &expected);
}

static void test_records_of_refusals(void)
{
    uint8_t present[STL_VALUE_SIZE];
    uint8_t wanted[STL_VALUE_SIZE];
    uint8_t head[STL_DIGEST_SIZE];
    uint8_t proof[STL_DIGEST_SIZE] = {1U};
    stl_request_t request;
    expected_t expected = {
        STL_EVENT_REJECTED, STL_OUTCOME_NOT_APPROVED, 1U, 99U, SIM_SPEED_LIMIT, present, wanted};

    stl_value_from_number(1500, present);
    stl_value_from_number(800, wanted);
    memcpy(request.value, wanted, STL_VALUE_SIZE);
    request.proof = proof;
    request.proof_length = sizeof(proof);
    request.actor = 99U;

    CASE("STL-R10", "the record of a refusal names person, object, present and requested value");
    rig_commissioned(&rig);
    request.object = SIM_SPEED_LIMIT;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    check_record(0U, &expected);

    CASE("STL-R10", "an unknown object has no present value, its record says zero");
    rig_commissioned(&rig);
    request.object = 0x9999U;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_NOT_FOUND);
    expected.outcome = STL_OUTCOME_UNKNOWN_OBJECT;
    expected.object = 0x9999U;
    expected.before = zero;
    check_record(0U, &expected);

    CASE("STL-R12", "the refusal to accept a damage names person and damaged log");
    rig_commissioned(&rig);
    rig.sim.flash[40] ^= 1U;
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    memcpy(head, rig.log.anchor.head, sizeof(head));
    CHECK(stl_guard_accept_damage(&rig.guard, 99U, proof, sizeof(proof)) == STL_E_DENIED);
    expected.outcome = STL_OUTCOME_NOT_APPROVED;
    expected.object = STL_OBJECT_LOG;
    expected.before = head;
    expected.after = zero;
    check_record(0U, &expected);
}

static void test_record_of_an_accepted_damage(void)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];
    uint8_t head[STL_DIGEST_SIZE];
    const expected_t expected = {
        STL_EVENT_DAMAGE_ACCEPTED, STL_OUTCOME_DONE, 1U, SIM_ENGINEER, STL_OBJECT_LOG, head, zero};

    CASE("STL-R12", "the record of an accepted damage holds the end of the damaged log");
    rig_commissioned(&rig);
    rig.sim.flash[40] ^= 1U;
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    memcpy(head, rig.log.anchor.head, sizeof(head));
    CHECK(stl_guard_message(&rig.guard, SIM_ENGINEER, STL_OBJECT_LOG, NULL, message) == STL_OK);
    CHECK(memcmp(&message[40], head, sizeof(head)) == 0);
    CHECK(memcmp(&message[72], zero, sizeof(zero)) == 0);
    sim_approve(SIM_ENGINEER, message, proof);
    CHECK(stl_guard_accept_damage(&rig.guard, SIM_ENGINEER, proof, sizeof(proof)) == STL_OK);
    check_record(0U, &expected);
}

static void test_records_of_a_release(void)
{
    uint8_t value[STL_VALUE_SIZE];
    uint8_t range[STL_VALUE_SIZE] = {0U};
    uint8_t digest[STL_DIGEST_SIZE];
    uint32_t first;
    uint32_t round;
    expected_t expected;

    CASE("STL-R13", "a repeated value and a release have their content, and the device as actor");
    rig_commissioned(&rig);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    rig.sim.time += STL_RETENTION_FIVE_YEARS;
    for (round = 0U; round < 2U; round++)
    {
        first = rig.log.anchor.first_sequence;
        CHECK(first == (round * SIM_PER_SECTOR));
        stl_sha256(
            &rig.sim.flash[(round * SIM_SECTOR_SIZE) + ((SIM_PER_SECTOR - 1U) * STL_RECORD_SIZE)],
            STL_RECORD_SIZE, digest);
        CHECK(stl_guard_release(&rig.guard) == STL_OK);

        stl_bytes_put_u32(&range[0], first);
        stl_bytes_put_u32(&range[4], (first + SIM_PER_SECTOR) - 1U);
        expected = (expected_t){STL_EVENT_RELEASED, STL_OUTCOME_DONE, 1U, 0U, 0U, range, digest};
        check_record(0U, &expected);
        if (round == 0U)
        {
            /* The first values of all objects were in the first sector. */
            stl_value_from_number(1500, value);
            expected = (expected_t){
                STL_EVENT_CARRIED, STL_OUTCOME_DONE, 1U, 0U, SIM_SPEED_LIMIT, value, value};
            check_record(3U, &expected);
        }
    }
}

static void test_record_of_a_torn_write(void)
{
    uint8_t gap[STL_VALUE_SIZE] = {0U};
    const expected_t expected = {STL_EVENT_TORN, STL_OUTCOME_DONE, 1U, 0U, 0U, gap, zero};

    CASE("STL-R04", "the note about lost slots names the first one and their number");
    rig_commissioned(&rig);
    CHECK(rig.log.anchor.next_slot == 3U);
    rig.sim.flash[(3U * STL_RECORD_SIZE) + 7U] = 0x12U;
    rig.sim.flash[(4U * STL_RECORD_SIZE) + 159U] = 0x34U;
    CHECK(rig_restart(&rig) == STL_OK);
    stl_bytes_put_u32(&gap[0], 3U);
    stl_bytes_put_u32(&gap[4], 2U);
    check_record(0U, &expected);
}

void suite_content(void)
{
    test_bytes_of_the_format();
    test_records_of_a_change();
    test_records_of_refusals();
    test_record_of_an_accepted_damage();
    test_records_of_a_release();
    test_record_of_a_torn_write();
}
