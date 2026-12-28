/**
 * @file      test_ports.c
 * @brief     An error at every single call of the port.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * Each operation is repeated from the same state while call 0, 1, 2 and so on of the port
 * fails. A failing call either does nothing or does its work and reports an error all the
 * same. The status it returns varies as well, because drivers do not always keep to a contract.
 */

#include <string.h>

#include "sim.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;
static sim_t snapshot;
static unsigned long injected;

static void check_objects(void)
{
    stl_record_t record;
    uint32_t i;

    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        CHECK(stl_log_find_last(&rig.log, sim_objects[i].id, true, &record) == STL_OK);
        CHECK(memcmp(record.entry.after, rig.sim.objects[i], STL_VALUE_SIZE) == 0);
    }
}

static stl_status_t write_note(void)
{
    return rig_note(&rig, 3U);
}

/* The start already erases the next sector. The operation therefore includes it. */
static stl_status_t write_note_after_restart(void)
{
    stl_status_t status;

    memset(&rig.sim.flash[SIM_SECTOR_SIZE], 0x55, SIM_SECTOR_SIZE);
    status = rig_note(&rig, 3U);

    return status;
}

static stl_status_t change_speed(void)
{
    return rig_change_number(&rig, SIM_SPEED_LIMIT, 800);
}

static stl_status_t release(void)
{
    return stl_guard_release(&rig.guard);
}

static stl_status_t start(void)
{
    return stl_guard_start(&rig.guard);
}

static stl_status_t restart(void)
{
    return rig_restart(&rig);
}

static stl_status_t check_log(void)
{
    return stl_log_check(&rig.log);
}

static stl_status_t refuse(void)
{
    /* Out of range: the refusal is recorded. */
    const stl_status_t status = rig_change_number(&rig, SIM_STOP_TIME, 1);

    return (status == STL_E_RANGE) ? STL_OK : status;
}

/* Fails each call of an operation once. The operation succeeds without a failure. */
static void fail_everywhere(stl_status_t (*operation)(void), stl_status_t returned, bool after,
                            bool silently)
{
    uint32_t calls;
    uint32_t call;

    rig.sim = snapshot;
    CHECK(rig_restart(&rig) == STL_OK);
    sim_power_on(&rig.sim);
    CHECK(operation() == STL_OK);
    calls = rig.sim.calls;
    CHECK(calls > 0U);

    for (call = 0U; call < calls; call++)
    {
        stl_status_t status;

        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_OK);
        sim_power_on(&rig.sim);
        rig.sim.fail_call = call;
        rig.sim.fail_status = returned;
        rig.sim.fail_after = after;
        rig.sim.fail_silently = silently;
        status = operation();
        injected++;

        /* The statuses of the port never reach the caller unfiltered. A release is not due
         * without a clock. */
        CHECK((status == STL_OK) || (status == STL_E_PORT) || (status == STL_E_NOT_DUE));

        /* Without a restart: the guard finds back to a consistent state. */
        sim_power_on(&rig.sim);
        if (rig.log.is_open)
        {
            CHECK(stl_guard_start(&rig.guard) == STL_OK);
            CHECK(stl_log_check(&rig.log) == STL_OK);
            check_objects();
            CHECK(rig_change_number(&rig, SIM_STOP_TIME, 99) == STL_OK);
        }

        /* With a restart. */
        CHECK(rig_restart(&rig) == STL_OK);
        CHECK(stl_log_check(&rig.log) == STL_OK);
        check_objects();
        CHECK(rig_change_number(&rig, SIM_STOP_TIME, 98) == STL_OK);
    }
}

/* All combinations of status and moment. */
static void fail_in_all_ways(stl_status_t (*operation)(void))
{
    const stl_status_t statuses[] = {STL_E_PORT, STL_E_FULL, STL_E_TAMPERED, STL_E_ARGUMENT};
    uint32_t i;

    for (i = 0U; i < (sizeof(statuses) / sizeof(statuses[0])); i++)
    {
        fail_everywhere(operation, statuses[i], false, false);
        fail_everywhere(operation, statuses[i], true, false);
    }
    fail_everywhere(operation, STL_OK, false, true);
}

static void test_errors_of_the_port(void)
{
    uint32_t count;

    CASE("STL-R15", "an error at any call while an entry is written");
    for (count = SIM_PER_SECTOR - 1U; count <= (SIM_PER_SECTOR + 1U); count++)
    {
        rig_commissioned(&rig);
        while (rig.log.anchor.count < count)
        {
            CHECK(rig_note(&rig, 0U) == STL_OK);
        }
        snapshot = rig.sim;
        fail_in_all_ways(&write_note);
    }

    CASE("STL-R15", "an error at any call while a used sector is erased for an entry");
    rig_commissioned(&rig);
    while (rig.log.anchor.count < SIM_PER_SECTOR)
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    memset(&rig.sim.flash[SIM_SECTOR_SIZE], 0x55, SIM_SECTOR_SIZE);
    snapshot = rig.sim;
    fail_in_all_ways(&write_note_after_restart);

    CASE("STL-R15", "an error at any call during a change or its refusal");
    rig_commissioned(&rig);
    snapshot = rig.sim;
    fail_in_all_ways(&change_speed);
    fail_in_all_ways(&refuse);

    CASE("STL-R15", "an error at any call during start, check and release");
    rig_commissioned(&rig);
    while (rig.log.anchor.count < (3U * SIM_PER_SECTOR))
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    rig.sim.time += STL_RETENTION_FIVE_YEARS;
    snapshot = rig.sim;
    fail_in_all_ways(&start);
    fail_in_all_ways(&restart);
    fail_in_all_ways(&check_log);
    fail_in_all_ways(&release);
    test_figure("errors injected into calls of the port", injected);
}

static void test_store_that_never_works(void)
{
    stl_record_t record;
    uint32_t count;
    uint32_t i;

    CASE("STL-R15", "an object that cannot be written keeps the machine stopped");
    rig_commissioned(&rig);
    /* Calls of a change: object read twice (message, request), then the log, then the write. */
    snapshot = rig.sim;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    for (i = 0U; i < 200U; i++)
    {
        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_OK);
        sim_power_on(&rig.sim);
        rig.sim.fail_call = i;
        (void)rig_change_number(&rig, SIM_SPEED_LIMIT, 800);
        if ((rig.sim.kinds[SIM_OBJECT_WRITE] == 1U) && (rig.guard.state == STL_GUARD_STOPPED))
        {
            break;
        }
    }
    CHECK(i < 200U);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_CHANGE_FAILED);
    CHECK(record.entry.outcome == STL_OUTCOME_STORE_FAILED);

    /* The write fails at each start again. That is recorded once, not at each start. */
    count = rig.log.anchor.count;
    for (i = 0U; i < 10U; i++)
    {
        uint32_t call;
        const sim_t before = rig.sim;

        for (call = 0U; call < 500U; call++)
        {
            rig.sim = before;
            sim_power_on(&rig.sim);
            rig.sim.fail_call = call;
            if ((rig_restart(&rig) == STL_E_PORT) && (rig.sim.kinds[SIM_OBJECT_WRITE] == 1U))
            {
                break;
            }
        }
        CHECK(call < 500U);
        CHECK(rig.guard.state == STL_GUARD_STOPPED);
        CHECK(rig.log.anchor.count == count);
    }

    /* Once the store works again, the start finishes the change. */
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);
    check_objects();
}

static void accept_damage(uint8_t spoil)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];

    if (stl_guard_message(&rig.guard, SIM_ENGINEER, STL_OBJECT_LOG, NULL, message) == STL_OK)
    {
        sim_approve(SIM_ENGINEER, message, proof);
        proof[0] ^= spoil;
        (void)stl_guard_accept_damage(&rig.guard, SIM_ENGINEER, proof, sizeof(proof));
    }
}

static void test_errors_during_acceptance(void)
{
    uint32_t call;
    uint32_t calls;

    CASE("STL-R15", "an error at any call while a damage is accepted");
    rig_commissioned(&rig);
    rig.sim.flash[40] ^= 1U;
    snapshot = rig.sim;
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    sim_power_on(&rig.sim);
    accept_damage(0U);
    calls = rig.sim.calls;
    for (call = 0U; call < calls; call++)
    {
        stl_status_t status;

        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_E_TAMPERED);
        sim_power_on(&rig.sim);
        rig.sim.fail_call = call;
        accept_damage(1U); /* the proof is wrong: the refusal is recorded */
        CHECK(rig.log.anchor.base_sequence == 0U);

        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_E_TAMPERED);
        sim_power_on(&rig.sim);
        rig.sim.fail_call = call;
        accept_damage(0U);
        sim_power_on(&rig.sim);
        status = rig_restart(&rig);
        if (status == STL_E_TAMPERED)
        {
            accept_damage(0U);
            status = rig_restart(&rig);
        }
        CHECK(status == STL_E_NOT_COMMISSIONED);
        injected++;
    }
}

static void test_errors_with_altered_object(void)
{
    uint32_t call;
    uint32_t calls;

    CASE("STL-R15", "an error at any call never releases a machine with an altered object");
    rig_commissioned(&rig);
    rig.sim.objects[1][0] ^= 1U;
    snapshot = rig.sim;
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_E_MISMATCH);
    calls = rig.sim.calls;
    for (call = 0U; call < calls; call++)
    {
        rig.sim = snapshot;
        sim_power_on(&rig.sim);
        rig.sim.fail_call = call;
        CHECK(rig_restart(&rig) != STL_OK);
        sim_power_on(&rig.sim);
        CHECK(rig_restart(&rig) == STL_E_MISMATCH);
        CHECK(stl_log_check(&rig.log) == STL_OK);
        injected++;
    }
}

static void test_errors_during_commissioning(void)
{
    uint32_t call;
    uint32_t calls;

    CASE("STL-R15", "an error at any call during commissioning");
    rig_new(&rig);
    snapshot = rig.sim;
    CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
    sim_power_on(&rig.sim);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_OK);
    calls = rig.sim.calls;
    for (call = 0U; call < calls; call++)
    {
        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
        sim_power_on(&rig.sim);
        rig.sim.fail_call = call;
        (void)stl_guard_commission(&rig.guard, SIM_ENGINEER);
        sim_power_on(&rig.sim);
        CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_OK);
        CHECK(rig_restart(&rig) == STL_OK);
        check_objects();
        injected++;
    }
}

void suite_ports(void)
{
    injected = 0U;
    test_errors_during_commissioning();
    test_errors_with_altered_object();
    test_errors_during_acceptance();
    test_errors_of_the_port();
    test_store_that_never_works();
}
