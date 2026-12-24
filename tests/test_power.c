/**
 * @file      test_power.c
 * @brief     Power failure at every single step of every operation that writes.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * A step is the programming of eight bytes, a third of an erasure, or one side of the exchange
 * of the anchor or of an object. Each operation runs once without a failure to count its
 * steps. It is then repeated from the same state with a failure at step 0, 1, 2 and so on.
 * After each failure the device is started again, and that start is interrupted at each of its
 * own steps as well.
 */

#include <string.h>

#include "sim.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;
static sim_t snapshot;

static unsigned long first_failures;
static unsigned long second_failures;

/* Records that existed before the operation. */
static uint8_t kept[SIM_SLOTS][STL_RECORD_SIZE];
static uint32_t kept_first;
static uint32_t kept_count;

/* Reads the bytes of a record by its number. False if it is not in the log. */
static bool raw_record(uint32_t sequence, uint8_t raw[STL_RECORD_SIZE])
{
    uint32_t slot;
    stl_record_t record;

    for (slot = 0U; slot < SIM_SLOTS; slot++)
    {
        const uint32_t address = ((slot / SIM_PER_SECTOR) * SIM_SECTOR_SIZE) +
                                 ((slot % SIM_PER_SECTOR) * STL_RECORD_SIZE);

        memcpy(raw, &rig.sim.flash[address], STL_RECORD_SIZE);
        if (stl_format_get_record(raw, &record) && (record.sequence == sequence))
        {
            return true;
        }
    }

    return false;
}

/* Remembers the state before the operation. */
static void remember(void)
{
    uint32_t i;

    snapshot = rig.sim;
    kept_first = rig.log.anchor.first_sequence;
    kept_count = rig.log.anchor.count;
    for (i = kept_first; i < kept_count; i++)
    {
        CHECK(raw_record(i, kept[i - kept_first]));
    }
}

/* Every record that was counted before is still there, bit by bit, unless it was released. */
static void check_kept(void)
{
    uint8_t raw[STL_RECORD_SIZE];
    uint32_t i;

    CHECK(rig.log.anchor.count >= kept_count);
    for (i = rig.log.anchor.first_sequence; i < kept_count; i++)
    {
        CHECK(raw_record(i, raw));
        CHECK(memcmp(raw, kept[i - kept_first], STL_RECORD_SIZE) == 0);
    }
}

/* The value of each object is the last approved one. */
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

/* The device goes on as if nothing had happened. */
static void check_usable(void)
{
    const uint32_t count = rig.log.anchor.count;

    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 77) == STL_OK);
    CHECK(rig.log.anchor.count == (count + 1U));
    CHECK(stl_log_check(&rig.log) == STL_OK);
    CHECK(rig_restart(&rig) == STL_OK);
    check_objects();
}

typedef void (*operation_t)(void);

/* Runs an operation with a power failure at a given step. True if the power has failed. */
static bool run_with_failure(operation_t operation, uint32_t at)
{
    sim_power_on(&rig.sim);
    if (setjmp(rig.sim.power_off) != 0)
    {
        sim_power_on(&rig.sim);
        return true;
    }
    rig.sim.steps_left = at;
    operation();
    sim_power_on(&rig.sim);

    return false;
}

static void restart_only(void)
{
    (void)rig_restart(&rig);
}

/* Interrupts an operation at each step, and the start afterwards at each of its steps. */
static void interrupt_everywhere(operation_t operation, void (*check)(void))
{
    uint32_t at = 0U;
    bool failed = true;

    remember();
    while (failed)
    {
        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_OK);
        rig.sim.noise += at;
        failed = run_with_failure(operation, at);
        if (failed)
        {
            const sim_t interrupted = rig.sim;
            uint32_t again = 0U;
            bool failed_again = true;

            first_failures++;
            while (failed_again)
            {
                rig.sim = interrupted;
                failed_again = run_with_failure(&restart_only, again);
                if (failed_again)
                {
                    second_failures++;
                }
                check();
                again++;
            }
        }
        at++;
    }
    CHECK(at > 1U);
}

static void check_running_device(void)
{
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(stl_log_check(&rig.log) == STL_OK);
    check_kept();
    check_objects();
    check_usable();
}

/* --- Entries of the application ---------------------------------------------------- */

static void write_note(void)
{
    (void)rig_note(&rig, 0x1234U);
}

static void go_to_count(uint32_t count)
{
    while (rig.log.anchor.count < count)
    {
        CHECK(rig_note(&rig, rig.log.anchor.count) == STL_OK);
    }
}

static void test_note(void)
{
    uint32_t count;

    CASE("STL-R04", "power failure at each step of an entry, for each position in a sector");
    for (count = SIM_OBJECTS; count <= ((2U * SIM_PER_SECTOR) + 1U); count++)
    {
        rig_commissioned(&rig);
        go_to_count(count);
        interrupt_everywhere(&write_note, &check_running_device);
    }
}

/* Leaves a log whose next sector holds released records. */
static void go_to_old_sector(uint32_t position)
{
    uint32_t sector;
    uint32_t i;
    bool is_blank = true;

    rig_commissioned(&rig);
    while (rig.log.anchor.count <= (2U * SIM_SLOTS))
    {
        while (rig_note(&rig, 0U) == STL_OK)
        {
        }
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
    }
    while (stl_guard_release(&rig.guard) == STL_OK)
    {
    }
    while ((rig.log.anchor.next_slot % SIM_PER_SECTOR) != position)
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }

    sector = ((rig.log.anchor.next_slot + (SIM_PER_SECTOR - 1U)) / SIM_PER_SECTOR) % SIM_SECTORS;
    CHECK(sector != (rig.log.anchor.first_slot / SIM_PER_SECTOR));
    for (i = 0U; i < SIM_SECTOR_SIZE; i++)
    {
        if (rig.sim.flash[(sector * SIM_SECTOR_SIZE) + i] != 0xFFU)
        {
            is_blank = false;
        }
    }
    CHECK(!is_blank);
}

static void test_note_in_old_sector(void)
{
    CASE("STL-R04", "power failure at each step while a released sector is erased and reused");
    go_to_old_sector(0U);
    interrupt_everywhere(&write_note, &check_running_device);
    go_to_old_sector(SIM_PER_SECTOR - 1U);
    interrupt_everywhere(&write_note, &check_running_device);
}

/* --- Changes ----------------------------------------------------------------------- */

static void change_speed(void)
{
    (void)rig_change_number(&rig, SIM_SPEED_LIMIT, 800);
}

static void check_change(void)
{
    int32_t number = 0;

    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(stl_value_to_number(rig.sim.objects[0], &number));
    CHECK((number == 1500) || (number == 800));
    CHECK(rig.log.anchor.open_change == 0U);
    if (number == 800)
    {
        /* The change is done, however often the power has failed. Its old value is a deviation. */
        const sim_t running = rig.sim;

        stl_value_from_number(1500, rig.sim.objects[0]);
        CHECK(rig_restart(&rig) == STL_E_MISMATCH);
        rig.sim = running;
    }
    check_running_device();
}

static void test_change(void)
{
    uint32_t count;

    CASE("STL-R07", "power failure at each step of a change: old value or new value, never else");
    for (count = SIM_OBJECTS; count <= (SIM_PER_SECTOR + 1U); count++)
    {
        rig_commissioned(&rig);
        go_to_count(count);
        interrupt_everywhere(&change_speed, &check_change);
    }
}

/* --- Release ----------------------------------------------------------------------- */

static void release(void)
{
    (void)stl_guard_release(&rig.guard);
}

static void test_release(void)
{
    uint32_t i;

    CASE("STL-R13", "power failure at each step of a release: no approved value is lost");
    for (i = 0U; i < SIM_PER_SECTOR; i++)
    {
        rig_commissioned(&rig);
        go_to_count((3U * SIM_PER_SECTOR) + i);
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        interrupt_everywhere(&release, &check_running_device);
    }
}

/* --- Production -------------------------------------------------------------------- */

static void create(void)
{
    (void)stl_log_create(&rig.log, &rig.port, &sim_config, sim_key);
}

static void commission(void)
{
    if (stl_log_open(&rig.log, &rig.port, &sim_config) == STL_OK)
    {
        CHECK(stl_guard_init(&rig.guard, &rig.log, &rig.guard_port, sim_objects, SIM_OBJECTS) ==
              STL_OK);
        (void)stl_guard_commission(&rig.guard, SIM_ENGINEER);
    }
}

static void test_production(void)
{
    uint32_t at = 0U;
    bool failed = true;

    CASE("STL-R04", "power failure at each step of creation: the step can be repeated");
    while (failed)
    {
        sim_reset(&rig.sim);
        sim_ports(&rig.sim, &rig.port, &rig.guard_port);
        memset(rig.sim.flash, 0x3C, sizeof(rig.sim.flash));
        failed = run_with_failure(&create, at);
        if (failed)
        {
            const bool exists = rig.sim.has_anchor;

            first_failures++;
            CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, sim_key) ==
                  (exists ? STL_E_DENIED : STL_OK));
        }
        commission();
        CHECK(rig_restart(&rig) == STL_OK);
        at++;
    }

    CASE("STL-R04", "power failure at each step of commissioning: the step can be repeated");
    at = 0U;
    failed = true;
    while (failed)
    {
        rig_new(&rig);
        failed = run_with_failure(&commission, at);
        if (failed)
        {
            first_failures++;
            commission();
        }
        CHECK(rig_restart(&rig) == STL_OK);
        check_objects();
        check_usable();
        at++;
    }
}

/* --- Damage ------------------------------------------------------------------------ */

static void accept_damage(void)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];

    if (stl_guard_message(&rig.guard, SIM_ENGINEER, STL_OBJECT_LOG, NULL, message) == STL_OK)
    {
        sim_approve(SIM_ENGINEER, message, proof);
        (void)stl_guard_accept_damage(&rig.guard, SIM_ENGINEER, proof, sizeof(proof));
    }
}

static void test_damage(void)
{
    uint32_t at = 0U;
    bool failed = true;

    CASE("STL-R12", "power failure at each step of accepting a damage: it can be repeated");
    rig_commissioned(&rig);
    go_to_count(9U);
    rig.sim.flash[100] ^= 1U;
    snapshot = rig.sim;
    while (failed)
    {
        stl_status_t status;

        rig.sim = snapshot;
        CHECK(rig_restart(&rig) == STL_E_TAMPERED);
        failed = run_with_failure(&accept_damage, at);
        if (failed)
        {
            first_failures++;
        }
        status = rig_restart(&rig);
        CHECK((status == STL_E_TAMPERED) || (status == STL_E_NOT_COMMISSIONED));
        if (status == STL_E_TAMPERED)
        {
            accept_damage();
            CHECK(rig_restart(&rig) == STL_E_NOT_COMMISSIONED);
        }
        CHECK(rig.guard.state == STL_GUARD_REPAIR);
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1500) == STL_OK);
        CHECK(rig_change_number(&rig, SIM_STOP_TIME, 200) == STL_OK);
        CHECK(rig_change(&rig, SIM_FIRMWARE, rig.sim.objects[2]) == STL_OK);
        CHECK(rig_restart(&rig) == STL_OK);
        at++;
    }
}

/* --- Many failures in a row -------------------------------------------------------- */

static void test_repeated_failures(void)
{
    uint32_t i;
    const uint32_t failures = 8U;

    CASE("STL-R04", "power failures in a row within the same entry leave an explained gap");
    rig_commissioned(&rig);
    for (i = 0U; i < failures; i++)
    {
        if ((rig.log.anchor.next_slot % SIM_PER_SECTOR) == 0U)
        {
            /* A torn write in the first slot leaves no gap. That case is covered above. */
            CHECK(rig_note(&rig, 0U) == STL_OK);
        }
        /* The fifth unit of the record is torn each time, also in the record that explains
         * the gap. */
        CHECK(run_with_failure(&write_note, 5U));
        CHECK(run_with_failure(&restart_only, 5U));
        CHECK(rig_restart(&rig) == STL_OK);
        CHECK(stl_log_check(&rig.log) == STL_OK);
    }
    check_objects();
    check_usable();
}

void suite_power(void)
{
    first_failures = 0U;
    second_failures = 0U;
    test_note();
    test_note_in_old_sector();
    test_change();
    test_release();
    test_production();
    test_damage();
    test_repeated_failures();
    test_figure("power failures during an operation", first_failures);
    test_figure("power failures during the start after it", second_failures);
}
