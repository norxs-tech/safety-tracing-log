/**
 * @file      test_guard.c
 * @brief     Approval, limits, refused requests, start and restart of a damaged log.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "sim.h"
#include "stl_bytes.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;

/* A request for the speed limit with a valid approval, ready to be spoiled. */
static void make_request(stl_request_t *request, uint8_t proof[STL_DIGEST_SIZE], int32_t number)
{
    uint8_t message[STL_MESSAGE_SIZE];

    request->actor = SIM_ENGINEER;
    request->object = SIM_SPEED_LIMIT;
    stl_value_from_number(number, request->value);
    CHECK(stl_guard_message(&rig.guard, request->actor, request->object, request->value, message) ==
          STL_OK);
    sim_approve(SIM_ENGINEER, message, proof);
    request->proof = proof;
    request->proof_length = STL_DIGEST_SIZE;
}

static int32_t speed_limit(void)
{
    int32_t number = -1;

    CHECK(stl_value_to_number(rig.sim.objects[0], &number));

    return number;
}

static void test_arguments(void)
{
    stl_object_t objects[SIM_OBJECTS];
    stl_guard_port_t port;
    stl_guard_t guard;
    stl_request_t request;
    uint8_t proof[STL_DIGEST_SIZE] = {0U};
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t value[STL_VALUE_SIZE] = {0U};

    CASE("STL-R17", "invalid arguments, ports and tables are refused");
    rig_commissioned(&rig);
    memcpy(objects, sim_objects, sizeof(objects));
    port = rig.guard_port;
    CHECK(stl_guard_init(NULL, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, NULL, &port, objects, 3U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, NULL, objects, 3U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, &port, NULL, 3U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 0U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_OK);

    port.object_read = NULL;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    port = rig.guard_port;
    port.object_write = NULL;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    port = rig.guard_port;
    port.change_permitted = NULL;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    port = rig.guard_port;
    port.approval_valid = NULL;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    port = rig.guard_port;

    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 1U) == STL_OK);
    objects[2].id = objects[0].id;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    objects[2].id = objects[1].id;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    objects[2].id = STL_OBJECT_LOG;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    objects[2] = sim_objects[2];
    objects[1].minimum = objects[1].maximum + 1;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    objects[1] = sim_objects[1];
    rig.log.config.reserved_slots = STL_RESERVED_SLOTS_MIN + 2U; /* room for two objects */
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 2U) == STL_OK);
    rig.log.config.reserved_slots = SIM_RESERVED;
    objects[0].kind = (stl_kind_t)7;
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    objects[0] = sim_objects[0];
    CHECK(stl_guard_message(&guard, 1U, SIM_SPEED_LIMIT, value, message) == STL_E_ARGUMENT);

    make_request(&request, proof, 1);
    CHECK(stl_guard_change(NULL, &request) == STL_E_ARGUMENT);
    CHECK(stl_guard_change(&rig.guard, NULL) == STL_E_ARGUMENT);
    request.proof = NULL;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_ARGUMENT);
    CHECK(stl_guard_message(NULL, 1U, SIM_SPEED_LIMIT, value, message) == STL_E_ARGUMENT);
    CHECK(stl_guard_message(&rig.guard, 1U, SIM_SPEED_LIMIT, NULL, message) == STL_E_ARGUMENT);
    CHECK(stl_guard_message(&rig.guard, 1U, SIM_SPEED_LIMIT, value, NULL) == STL_E_ARGUMENT);
    CHECK(stl_guard_message(&rig.guard, 1U, 0x9999U, value, message) == STL_E_NOT_FOUND);
    CHECK(stl_guard_accept_damage(&rig.guard, 1U, NULL, 0U) == STL_E_ARGUMENT);
    CHECK(stl_guard_accept_damage(NULL, 1U, proof, 1U) == STL_E_ARGUMENT);
    CHECK(stl_guard_start(NULL) == STL_E_ARGUMENT);
    CHECK(stl_guard_commission(NULL, 1U) == STL_E_ARGUMENT);
    CHECK(stl_guard_release(NULL) == STL_E_ARGUMENT);

    CASE("STL-R17", "a guard accepts no change before it was started or after its log was closed");
    make_request(&request, proof, 1);
    CHECK(stl_guard_init(&rig.guard, &rig.log, &rig.guard_port, sim_objects, SIM_OBJECTS) ==
          STL_OK);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_ARGUMENT);
    CHECK(stl_guard_release(&rig.guard) == STL_E_ARGUMENT);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    stl_log_close(&rig.log);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_ARGUMENT);
    CHECK(stl_guard_start(&rig.guard) == STL_E_ARGUMENT);
    CHECK(stl_guard_init(&guard, &rig.log, &port, objects, 3U) == STL_E_ARGUMENT);
    CHECK(speed_limit() == 1500);
}

/* Every error has to stop a guard that was ready before. Only a new start helps. */
static void test_stopping(void)
{
    const uint32_t broken[] = {1U << SIM_OBJECT_READ, 1U << SIM_FLASH_PROGRAM,
                               1U << SIM_ANCHOR_STORE};
    stl_request_t request;
    uint8_t proof[STL_DIGEST_SIZE];
    uint32_t i;

    CASE("STL-R15", "a refused request that cannot be recorded stops the guard, as does any error");
    for (i = 0U; i < (sizeof(broken) / sizeof(broken[0])); i++)
    {
        rig_commissioned(&rig);
        make_request(&request, proof, 800);
        proof[0] ^= 1U;
        rig.sim.broken = broken[i];
        CHECK(stl_guard_change(&rig.guard, &request) == STL_E_PORT);
        CHECK(rig.guard.state == STL_GUARD_STOPPED);
        sim_power_on(&rig.sim);
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_ARGUMENT);
        CHECK(stl_guard_start(&rig.guard) == STL_OK);
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    }

    CASE("STL-R15", "a start that fails takes back the release of the start before");
    rig_commissioned(&rig);
    rig.sim.broken = 1U << SIM_FLASH_READ;
    CHECK(stl_guard_start(&rig.guard) == STL_E_PORT);
    CHECK(rig.guard.state == STL_GUARD_STOPPED);
    sim_power_on(&rig.sim);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_ARGUMENT);
    rig.sim.flash[40] ^= 1U;
    CHECK(stl_guard_start(&rig.guard) == STL_E_TAMPERED);
    CHECK(rig.guard.state == STL_GUARD_STOPPED);
}

static void test_numbers(void)
{
    const int32_t numbers[] = {0, 1, -1, 255, -256, 65536, INT32_MAX, INT32_MIN, INT32_MIN + 1};
    uint8_t value[STL_VALUE_SIZE];
    int32_t back;
    uint32_t i;

    CASE("STL-R09", "numbers are converted in both directions, up to the limits of 32 bits");
    for (i = 0U; i < (sizeof(numbers) / sizeof(numbers[0])); i++)
    {
        back = 12345;
        stl_value_from_number(numbers[i], value);
        CHECK(stl_value_to_number(value, &back));
        CHECK(back == numbers[i]);
    }
    for (i = 4U; i < STL_VALUE_SIZE; i++)
    {
        stl_value_from_number(5, value);
        value[i] = 1U;
        CHECK(!stl_value_to_number(value, &back));
    }
}

static void test_commissioning(void)
{
    stl_request_t request;
    uint8_t proof[STL_DIGEST_SIZE];
    stl_record_t record;
    uint32_t i;

    CASE("STL-R11", "a device without approved values does not start");
    rig_new(&rig);
    CHECK(stl_guard_start(&rig.guard) == STL_E_NOT_COMMISSIONED);
    CHECK(rig.guard.state == STL_GUARD_REPAIR);

    CASE("STL-R11", "commissioning records each object once");
    CHECK(stl_guard_commission(&rig.guard, 42U) == STL_OK);
    CHECK(rig.log.anchor.count == SIM_OBJECTS);
    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        CHECK(stl_log_read(&rig.log, (SIM_OBJECTS - 1U) - i, &record) == STL_OK);
        CHECK(record.entry.event == STL_EVENT_BASELINE);
        CHECK(record.entry.actor == 42U);
        CHECK(record.entry.object == sim_objects[i].id);
        CHECK(memcmp(record.entry.after, rig.sim.objects[i], STL_VALUE_SIZE) == 0);
    }
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    stl_value_from_number(9, rig.sim.objects[0]);
    CHECK(stl_guard_commission(&rig.guard, 42U) == STL_OK); /* does not adopt the new value */
    CHECK(rig.log.anchor.count == SIM_OBJECTS);
    CHECK(stl_guard_start(&rig.guard) == STL_E_MISMATCH);

    CASE("STL-R11", "a refused request before commissioning is not taken for a first value");
    rig_new(&rig);
    CHECK(stl_guard_start(&rig.guard) == STL_E_NOT_COMMISSIONED);
    make_request(&request, proof, 800);
    proof[0] ^= 1U;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    CHECK(rig.log.anchor.count == 1U);
    CHECK(stl_guard_commission(&rig.guard, 42U) == STL_OK);
    CHECK(rig.log.anchor.count == (1U + SIM_OBJECTS));
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
}

static void test_change(void)
{
    stl_record_t record;
    uint8_t digest[STL_VALUE_SIZE];

    CASE("STL-R07", "an approved change is recorded with both values and applied");
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(speed_limit() == 800);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_CHANGE);
    CHECK(record.entry.outcome == STL_OUTCOME_DONE);
    CHECK(record.entry.actor == SIM_ENGINEER);
    CHECK(record.entry.object == SIM_SPEED_LIMIT);
    CHECK(stl_bytes_get_u32(record.entry.before) == 1500U);
    CHECK(stl_bytes_get_u32(record.entry.after) == 800U);
    CHECK(record.change == 1U);

    memset(digest, 0x77, sizeof(digest));
    CHECK(rig_change(&rig, SIM_FIRMWARE, digest) == STL_OK);
    CHECK(memcmp(rig.sim.objects[2], digest, sizeof(digest)) == 0);
    CHECK(rig.log.anchor.change == 2U);
    CHECK(rig_restart(&rig) == STL_OK);
}

static void test_approval(void)
{
    stl_request_t request;
    stl_request_t spoiled;
    uint8_t proof[STL_DIGEST_SIZE];
    uint8_t message[STL_MESSAGE_SIZE];
    uint32_t bit;

    CASE("STL-R08", "an approval works once");
    rig_commissioned(&rig);
    make_request(&request, proof, 800);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_OK);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1500) == STL_OK);
    /* Same object, same values as at the first time, but another number of the change. */
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    CHECK(speed_limit() == 1500);

    CASE("STL-R08", "an approval is valid for its person, object, value and device only");
    make_request(&request, proof, 800);
    spoiled = request;
    spoiled.actor = SIM_ENGINEER + 1U;
    CHECK(stl_guard_change(&rig.guard, &spoiled) == STL_E_DENIED);
    spoiled = request;
    spoiled.object = SIM_STOP_TIME;
    CHECK(stl_guard_change(&rig.guard, &spoiled) == STL_E_DENIED);
    spoiled = request;
    stl_value_from_number(801, spoiled.value);
    CHECK(stl_guard_change(&rig.guard, &spoiled) == STL_E_DENIED);
    spoiled = request;
    spoiled.proof_length = STL_DIGEST_SIZE - 1U;
    CHECK(stl_guard_change(&rig.guard, &spoiled) == STL_E_DENIED);
    rig.log.config.device_id[0] ^= 1U;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    rig.log.config.device_id[0] ^= 1U;
    /* The present value has changed since the approval was given. */
    stl_value_from_number(1499, rig.sim.objects[0]);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    stl_value_from_number(1500, rig.sim.objects[0]);

    CASE("STL-R08", "every single flipped bit of a proof is refused");
    for (bit = 0U; bit < (8U * STL_DIGEST_SIZE); bit++)
    {
        proof[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
        CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
        proof[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
    }
    CHECK(speed_limit() == 1500);
    CHECK(stl_guard_change(&rig.guard, &request) == STL_OK); /* the unspoiled one still works */
    CHECK(speed_limit() == 800);

    CASE("STL-R08", "the message names device, number, person, object and both values");
    CHECK(stl_guard_message(&rig.guard, 0x11223344U, SIM_SPEED_LIMIT, request.value, message) ==
          STL_OK);
    CHECK(memcmp(message, "TLCH", 4U) == 0);
    CHECK(memcmp(&message[8], sim_config.device_id, STL_DEVICE_ID_SIZE) == 0);
    CHECK(stl_bytes_get_u32(&message[24]) == (rig.log.anchor.change + 1U));
    CHECK(stl_bytes_get_u32(&message[28]) == 0x11223344U);
    CHECK(stl_bytes_get_u32(&message[32]) == SIM_SPEED_LIMIT);
    CHECK(memcmp(&message[40], rig.sim.objects[0], STL_VALUE_SIZE) == 0);
    CHECK(memcmp(&message[72], request.value, STL_VALUE_SIZE) == 0);
}

static void test_rules(void)
{
    uint8_t value[STL_VALUE_SIZE];
    stl_record_t record;
    uint32_t count;

    CASE("STL-R09", "limits hold on both sides, and a digest has none");
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 9) == STL_E_RANGE);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_REJECTED);
    CHECK(record.entry.outcome == STL_OUTCOME_OUT_OF_RANGE);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 501) == STL_E_RANGE);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, -10) == STL_E_RANGE);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 10) == STL_OK);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 500) == STL_OK);
    stl_value_from_number(100, value);
    value[31] = 1U; /* not a number */
    CHECK(rig_change(&rig, SIM_STOP_TIME, value) == STL_E_RANGE);
    CHECK(rig_change(&rig, SIM_FIRMWARE, value) == STL_OK);

    CASE("STL-R09", "no change while the machine may be dangerous");
    rig_commissioned(&rig);
    rig.sim.standstill = false;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_UNSAFE_STATE);
    CHECK(speed_limit() == 1500);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.outcome == STL_OUTCOME_UNSAFE_STATE);
    rig.sim.standstill = true;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);

    CASE("STL-R10", "a request for an unknown object is refused and recorded");
    rig_commissioned(&rig);
    count = rig.log.anchor.count;
    {
        uint8_t proof[STL_DIGEST_SIZE];
        stl_request_t request;

        make_request(&request, proof, 800);
        request.object = 0x9999U;
        CHECK(stl_guard_change(&rig.guard, &request) == STL_E_NOT_FOUND);
    }
    CHECK(rig.log.anchor.count == (count + 1U));
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.outcome == STL_OUTCOME_UNKNOWN_OBJECT);
    CHECK(record.entry.object == 0x9999U);
}

static void test_flooding(void)
{
    stl_request_t request;
    uint8_t proof[STL_DIGEST_SIZE];
    stl_record_t record;
    uint32_t i;
    const uint32_t requests = 100000U;

    CASE("STL-R10", "100,000 refused requests leave 17 records with their count");
    rig_commissioned(&rig);
    make_request(&request, proof, 800);
    proof[0] ^= 1U;
    for (i = 0U; i < requests; i++)
    {
        CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    }
    CHECK(rig.log.anchor.count == (SIM_OBJECTS + 17U));
    for (i = 0U; i < 17U; i++)
    {
        const uint32_t expected = 1U << (16U - i);

        CHECK(stl_log_read(&rig.log, i, &record) == STL_OK);
        CHECK(record.entry.event == STL_EVENT_REJECTED);
        CHECK(record.entry.outcome == STL_OUTCOME_NOT_APPROVED);
        CHECK(record.entry.repeat == ((expected < 0xFFFFU) ? expected : 0xFFFFU));
    }

    CASE("STL-R10", "the counter of refused requests stops at its end");
    rig.guard.rejected = UINT32_MAX;
    CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
    CHECK(rig.guard.rejected == UINT32_MAX);

    CASE("STL-R10", "refused requests with a restart after each cannot block an approved change");
    rig_commissioned(&rig);
    for (i = 0U; i < 500U; i++)
    {
        make_request(&request, proof, 800);
        proof[0] ^= 1U;
        CHECK(stl_guard_change(&rig.guard, &request) == STL_E_DENIED);
        CHECK(rig_restart(&rig) == STL_OK);
    }
    CHECK(stl_log_free_slots(&rig.log) == (SIM_SLOTS / 4U));
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(speed_limit() == 800);
}

/* Somebody sets the speed limit back from 800 to the value before the newest change. */
static void check_set_back(const uint8_t old[STL_VALUE_SIZE])
{
    stl_record_t record;
    uint32_t count;

    memcpy(rig.sim.objects[0], old, STL_VALUE_SIZE);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.guard.state == STL_GUARD_REPAIR);
    CHECK(speed_limit() == 1500);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_MISMATCH);
    CHECK(record.entry.actor == 0U);
    CHECK(stl_bytes_get_u32(record.entry.before) == 800U);
    CHECK(stl_bytes_get_u32(record.entry.after) == 1500U);

    count = rig.log.anchor.count;
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.log.anchor.count == count);

    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
}

static void test_mismatch(void)
{
    stl_record_t record;
    uint32_t count;
    uint32_t i;
    uint8_t old[STL_VALUE_SIZE];

    CASE("STL-R11",
         "a value changed behind the guard is found at the next start and recorded once");
    rig_commissioned(&rig);
    stl_value_from_number(3000, rig.sim.objects[0]);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.guard.state == STL_GUARD_REPAIR);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_MISMATCH);
    CHECK(record.entry.object == SIM_SPEED_LIMIT);
    CHECK(stl_bytes_get_u32(record.entry.before) == 1500U);
    CHECK(stl_bytes_get_u32(record.entry.after) == 3000U);
    count = rig.log.anchor.count;
    for (i = 0U; i < 20U; i++)
    {
        CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    }
    CHECK(rig.log.anchor.count == count);

    /* Another wrong value is another event. */
    stl_value_from_number(2999, rig.sim.objects[0]);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.log.anchor.count == (count + 1U));

    CASE("STL-R11", "an approved change repairs the value, and only a start releases the machine");
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1500) == STL_OK);
    CHECK(rig.guard.state == STL_GUARD_REPAIR);
    CHECK(stl_guard_release(&rig.guard) == STL_E_ARGUMENT);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    CHECK(rig.guard.state == STL_GUARD_READY);

    CASE("STL-R11", "all altered objects are named, not only the first");
    rig_commissioned(&rig);
    count = rig.log.anchor.count;
    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        rig.sim.objects[i][0] ^= 1U;
    }
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.log.anchor.count == (count + SIM_OBJECTS));

    CASE("STL-R11", "an altered object stops the machine even if the log has no room to say so");
    rig_commissioned(&rig);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    count = rig.log.anchor.count;
    rig.sim.objects[1][0] ^= 1U;
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.log.anchor.count == count);

    CASE("STL-R11", "a value that was approved in the past does not pass");
    rig_commissioned(&rig);
    memcpy(old, rig.sim.objects[0], sizeof(old));
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 100) == STL_OK);
    memcpy(rig.sim.objects[0], old, sizeof(old));
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);

    CASE("STL-R11", "the value before the newest change does not pass either");
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(rig.log.anchor.open_change == 0U);
    check_set_back(old);

    CASE("STL-R11", "nor does it after the start has finished that change");
    rig_commissioned(&rig);
    rig.sim.broken = 1U << SIM_OBJECT_WRITE;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_PORT);
    CHECK(rig.log.anchor.open_change == 1U);
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(speed_limit() == 800);
    CHECK(rig.log.anchor.open_change == 0U);
    check_set_back(old);

    CASE("STL-R11", "an open change ends with the start that finds another value");
    rig_commissioned(&rig);
    rig.sim.broken = 1U << SIM_OBJECT_WRITE;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_E_PORT);
    sim_power_on(&rig.sim);
    stl_value_from_number(3000, rig.sim.objects[0]);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig.log.anchor.open_change == 0U);
    check_set_back(old);

    CASE("STL-R11", "a value of zero after commissioning is not taken for an interrupted change");
    rig_commissioned(&rig);
    memset(rig.sim.objects[0], 0, STL_VALUE_SIZE);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
}

/* Asks for the restart of the damaged log. The proof can be spoiled. */
static stl_status_t accept_damage(uint8_t spoil)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];

    CHECK(stl_guard_message(&rig.guard, SIM_ENGINEER, STL_OBJECT_LOG, NULL, message) == STL_OK);
    sim_approve(SIM_ENGINEER, message, proof);
    proof[0] ^= spoil;

    return stl_guard_accept_damage(&rig.guard, SIM_ENGINEER, proof, sizeof(proof));
}

static void test_damage(void)
{
    stl_record_t record;

    CASE("STL-R12", "an intact log cannot be restarted");
    rig_commissioned(&rig);
    CHECK(accept_damage(0U) == STL_E_ARGUMENT);
    CHECK(rig.guard.state == STL_GUARD_STOPPED);
    CHECK(rig_restart(&rig) == STL_OK);

    CASE("STL-R12", "a damaged log is restarted with an approval only");
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    rig.sim.flash[40] ^= 4U;
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(accept_damage(1U) == STL_E_DENIED);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(accept_damage(0U) == STL_OK);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_DAMAGE_ACCEPTED);
    CHECK(record.entry.actor == SIM_ENGINEER);

    CASE("STL-R12", "a damaged log cannot be commissioned again");
    rig_commissioned(&rig);
    rig.sim.flash[40] ^= 4U;
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_E_TAMPERED);
    CHECK(accept_damage(0U) == STL_OK);

    CASE("STL-R12", "after that every object needs an approved change, commissioning is refused");
    CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_E_DENIED);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 200) == STL_OK);
    CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
    CHECK(rig_change(&rig, SIM_FIRMWARE, rig.sim.objects[2]) == STL_OK);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK((rig.sim.flash[40] ^ 4U) == 0U); /* the damaged record is still there */
}

static void test_damage_of_the_first_record(void)
{
    CASE("STL-R12", "commissioning is refused also if the only record of the log was damaged");
    rig_new(&rig);
    CHECK(stl_guard_init(&rig.guard, &rig.log, &rig.guard_port, sim_objects, 1U) == STL_OK);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_OK);
    CHECK(rig.log.anchor.count == 1U);
    rig.sim.flash[40] ^= 1U;
    CHECK(stl_guard_start(&rig.guard) == STL_E_TAMPERED);
    CHECK(accept_damage(0U) == STL_OK);
    CHECK(rig.log.anchor.base_sequence == 1U);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_E_DENIED);
}

static void test_damage_and_retention(void)
{
    uint32_t last = 0U;
    uint32_t slot;
    const uint64_t start = 1800000000U;
    const uint64_t accepted = start + 1000000U;

    CASE("STL-R06", "a damaged part is kept for five years after its acceptance");
    rig_commissioned(&rig);
    while (rig.log.anchor.count < (2U * SIM_PER_SECTOR))
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    /* Old times in the damaged records must not matter: somebody may have written them. */
    for (slot = 0U; slot < SIM_PER_SECTOR; slot++)
    {
        memset(&rig.sim.flash[(slot * STL_RECORD_SIZE) + 16U], 0, 8U);
        memset(&rig.sim.flash[(slot * STL_RECORD_SIZE) + 8U], 0xFF, 4U);
    }
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    rig.sim.time = accepted;
    CHECK(accept_damage(0U) == STL_OK);
    CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1500) == STL_OK);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 200) == STL_OK);
    CHECK(rig_change(&rig, SIM_FIRMWARE, rig.sim.objects[2]) == STL_OK);
    CHECK(rig_restart(&rig) == STL_OK);

    rig.sim.time = (accepted + STL_RETENTION_FIVE_YEARS) - 1U;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    rig.sim.time++;
    CHECK(stl_guard_release(&rig.guard) == STL_OK);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(rig.log.anchor.first_slot == SIM_PER_SECTOR);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    rig.sim.time += STL_RETENTION_FIVE_YEARS;
    for (slot = 0U; slot < 3U; slot++)
    {
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
        CHECK(rig_restart(&rig) == STL_OK);
    }
    CHECK(rig.log.anchor.base_sequence == rig.log.anchor.first_sequence);

    CASE("STL-R06", "a log that was damaged while running is not released");
    rig_commissioned(&rig);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    rig.sim.time += STL_RETENTION_FIVE_YEARS;
    rig.sim.flash[0] ^= 1U;
    CHECK(stl_guard_release(&rig.guard) == STL_E_TAMPERED);
    CHECK(rig.log.anchor.first_sequence == 0U);
}

void suite_guard(void)
{
    test_arguments();
    test_stopping();
    test_numbers();
    test_commissioning();
    test_change();
    test_approval();
    test_rules();
    test_flooding();
    test_mismatch();
    test_damage();
    test_damage_of_the_first_record();
    test_damage_and_retention();
}
