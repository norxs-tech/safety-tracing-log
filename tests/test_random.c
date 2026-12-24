/**
 * @file      test_random.c
 * @brief     Random operation over many years with power failures, errors and interventions.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * A model keeps the values that a correct device must have. It is compared with the device
 * after every round. The same seed gives the same sequence.
 */

#include <stdio.h>
#include <string.h>

#include "sim.h"
#include "stl_bytes.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;
static uint32_t dice;

/* Values that were approved. "pending" is the value of a change whose result is open. */
static uint8_t approved[SIM_OBJECTS][STL_VALUE_SIZE];
static uint8_t former[SIM_OBJECTS][STL_VALUE_SIZE]; /* before the newest approved value */
static uint8_t pending[STL_VALUE_SIZE];
static uint32_t pending_object;
static bool has_pending;

static struct
{
    unsigned long changes;
    unsigned long refusals;
    unsigned long releases;
    unsigned long power_failures;
    unsigned long port_errors;
    unsigned long mismatches;
    unsigned long set_back;
    unsigned long damages;
} counted;

static uint32_t draw(uint32_t limit)
{
    return sim_random(&dice) % limit;
}

/* A permitted value for an object. */
static void draw_value(uint32_t index, uint8_t value[STL_VALUE_SIZE])
{
    uint32_t i;

    if (sim_objects[index].kind == STL_KIND_NUMBER)
    {
        const uint32_t span =
            (uint32_t)(sim_objects[index].maximum - sim_objects[index].minimum) + 1U;

        stl_value_from_number(sim_objects[index].minimum + (int32_t)draw(span), value);
    }
    else
    {
        for (i = 0U; i < STL_VALUE_SIZE; i++)
        {
            value[i] = (uint8_t)draw(256U);
        }
    }
}

/* Notes that an object has a new approved value. */
static void approve(uint32_t index, const uint8_t value[STL_VALUE_SIZE])
{
    memcpy(former[index], approved[index], STL_VALUE_SIZE);
    memcpy(approved[index], value, STL_VALUE_SIZE);
}

static void change(void)
{
    pending_object = draw(SIM_OBJECTS);
    draw_value(pending_object, pending);
    has_pending = true;
    if (rig_change(&rig, sim_objects[pending_object].id, pending) == STL_OK)
    {
        approve(pending_object, pending);
        has_pending = false;
        counted.changes++;
    }
}

static void refuse(void)
{
    uint8_t proof[STL_DIGEST_SIZE] = {0U};
    stl_request_t request;
    const uint32_t kind = draw(3U);
    stl_status_t status;

    if (kind == 0U)
    {
        request.actor = draw(10U);
        request.object = sim_objects[draw(SIM_OBJECTS)].id;
        draw_value(2U, request.value);
        request.proof = proof;
        request.proof_length = sizeof(proof);
        status = stl_guard_change(&rig.guard, &request);
    }
    else if (kind == 1U)
    {
        status = rig_change_number(&rig, SIM_SPEED_LIMIT, 3001 + (int32_t)draw(1000U));
    }
    else
    {
        rig.sim.standstill = false;
        status = rig_change_number(&rig, SIM_SPEED_LIMIT, 5);
        rig.sim.standstill = true;
    }
    CHECK(status != STL_OK);
    counted.refusals++;
}

static void release(void)
{
    if (stl_guard_release(&rig.guard) == STL_OK)
    {
        counted.releases++;
    }
}

static void note(void)
{
    (void)rig_note(&rig, draw(65536U));
}

static void restart(void)
{
    (void)rig_restart(&rig);
}

static void any_operation(void)
{
    static void (*const operations[])(void) = {&change,  &change, &refuse,
                                               &release, &note,   &restart};

    operations[draw(sizeof(operations) / sizeof(operations[0]))]();
}

/* A change whose end nobody has seen has either happened or not. */
static void resolve_pending(void)
{
    if (has_pending)
    {
        if (memcmp(rig.sim.objects[pending_object], pending, STL_VALUE_SIZE) == 0)
        {
            approve(pending_object, pending);
        }
        has_pending = false;
    }
}

/* Device and model agree. */
static void compare(void)
{
    stl_record_t record;
    uint32_t i;

    CHECK(rig.guard.state == STL_GUARD_READY);
    CHECK(stl_log_check(&rig.log) == STL_OK);
    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        CHECK(memcmp(rig.sim.objects[i], approved[i], STL_VALUE_SIZE) == 0);
        CHECK(stl_log_find_last(&rig.log, sim_objects[i].id, true, &record) == STL_OK);
        CHECK(memcmp(record.entry.after, approved[i], STL_VALUE_SIZE) == 0);
    }
}

static void lose_power(void)
{
    uint32_t times = 1U + draw(3U);

    if (setjmp(rig.sim.power_off) == 0)
    {
        rig.sim.steps_left = draw(60U);
        any_operation();
    }
    counted.power_failures++;
    rig.sim.standstill = true; /* without power, the machine has come to rest */
    while (times > 0U)
    {
        /* The supply may fail again during the start. */
        if (setjmp(rig.sim.power_off) == 0)
        {
            rig.sim.steps_left = draw(40U);
            restart();
        }
        times--;
    }
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);
    resolve_pending();
}

static void fail_port(void)
{
    sim_power_on(&rig.sim);
    rig.sim.fail_call = draw(120U);
    rig.sim.fail_after = (draw(2U) == 0U);
    any_operation();
    counted.port_errors++;
    sim_power_on(&rig.sim);
    if (rig.log.is_open && (draw(2U) == 0U))
    {
        CHECK(stl_guard_start(&rig.guard) == STL_OK);
    }
    else
    {
        CHECK(rig_restart(&rig) == STL_OK);
    }
    resolve_pending();
}

static void make_room(void)
{
    /* Without room, repairs cannot be recorded. Time passes until the log has some again. */
    bool released = true;

    while (released && (stl_log_free_slots(&rig.log) < ((2U * SIM_RESERVED) + SIM_OBJECTS)))
    {
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        released = CHECK(stl_guard_release(&rig.guard) == STL_OK);
        counted.releases++;
    }
}

static void alter_object(void)
{
    const uint32_t index = draw(SIM_OBJECTS);

    make_room();
    if ((draw(2U) == 0U) && (memcmp(former[index], approved[index], STL_VALUE_SIZE) != 0))
    {
        /* The most likely intervention: somebody wants the old value back. */
        memcpy(rig.sim.objects[index], former[index], STL_VALUE_SIZE);
        counted.set_back++;
    }
    else
    {
        rig.sim.objects[index][draw(STL_VALUE_SIZE)] ^= (uint8_t)(1U << draw(8U));
    }
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    CHECK(rig_change(&rig, sim_objects[index].id, approved[index]) == STL_OK);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    counted.mismatches++;
}

static void damage_log(void)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];
    uint32_t slot;
    uint32_t used;
    uint32_t i;

    make_room();
    used = ((rig.log.anchor.next_slot + SIM_SLOTS) - rig.log.anchor.base_slot) % SIM_SLOTS;
    CHECK(used > 0U);
    slot = (rig.log.anchor.base_slot + draw(used)) % SIM_SLOTS;
    rig.sim.flash[((slot / SIM_PER_SECTOR) * SIM_SECTOR_SIZE) +
                  ((slot % SIM_PER_SECTOR) * STL_RECORD_SIZE) + draw(STL_RECORD_SIZE)] ^=
        (uint8_t)(1U << draw(8U));
    if (rig_restart(&rig) == STL_OK)
    {
        /* The bit lies in a slot that a power failure has made unusable before. */
        return;
    }
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(stl_guard_message(&rig.guard, SIM_ENGINEER, STL_OBJECT_LOG, NULL, message) == STL_OK);
    sim_approve(SIM_ENGINEER, message, proof);
    CHECK(stl_guard_accept_damage(&rig.guard, SIM_ENGINEER, proof, sizeof(proof)) == STL_OK);
    CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        CHECK(rig_change(&rig, sim_objects[i].id, approved[i]) == STL_OK);
    }
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    counted.damages++;
}

void suite_random(uint32_t seed, uint32_t rounds)
{
    uint32_t round;
    uint32_t i;

    CASE("STL-R04", "random operation with failures and interventions agrees with a model");
    memset(&counted, 0, sizeof(counted));
    dice = (seed != 0U) ? seed : 1U;
    has_pending = false;
    rig_commissioned(&rig);
    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        memcpy(approved[i], rig.sim.objects[i], STL_VALUE_SIZE);
        memcpy(former[i], approved[i], STL_VALUE_SIZE);
    }

    for (round = 0U; round < rounds; round++)
    {
        const uint32_t kind = draw(100U);

        rig.sim.time += draw(5000000U);
        if (kind < 60U)
        {
            any_operation();
            if (has_pending)
            {
                /* Refused because the log is full. */
                has_pending = false;
                make_room();
            }
        }
        else if (kind < 85U)
        {
            lose_power();
        }
        else if (kind < 95U)
        {
            fail_port();
        }
        else if (kind < 99U)
        {
            alter_object();
        }
        else
        {
            damage_log();
        }
        compare();
    }
    CHECK(rig.sim.double_programs == 0U);

    test_figure("random rounds", rounds);
    test_figure("approved changes", counted.changes);
    test_figure("refused requests", counted.refusals);
    test_figure("released sectors", counted.releases);
    test_figure("power failures", counted.power_failures);
    test_figure("errors of the port", counted.port_errors);
    test_figure("altered objects", counted.mismatches);
    test_figure("of these, set back to the value before the newest change", counted.set_back);
    test_figure("damaged and restarted logs", counted.damages);
    test_figure("records written", rig.log.anchor.count);
}
