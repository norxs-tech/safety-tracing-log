/**
 * @file      test_log.c
 * @brief     Creation, writing, reading, retention and statement of the log.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "sim.h"
#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;

static void test_arguments(void)
{
    stl_config_t config;
    stl_port_t port;
    stl_log_t log;
    stl_record_t record;
    stl_entry_t entry;
    uint8_t buffer[STL_STATEMENT_SIZE] = {0U};
    uint8_t blank_key[STL_KEY_SIZE];
    uint32_t last = 0U;

    CASE("STL-R17", "invalid arguments and layouts are refused");
    sim_reset(&rig.sim);
    sim_ports(&rig.sim, &rig.port, &rig.guard_port);

    CHECK(stl_log_create(NULL, &rig.port, &sim_config, sim_key) == STL_E_ARGUMENT);
    CHECK(stl_log_create(&log, NULL, &sim_config, sim_key) == STL_E_ARGUMENT);
    CHECK(stl_log_create(&log, &rig.port, NULL, sim_key) == STL_E_ARGUMENT);
    CHECK(stl_log_create(&log, &rig.port, &sim_config, NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_open(NULL, &rig.port, &sim_config) == STL_E_ARGUMENT);
    CHECK(stl_log_open(&log, NULL, &sim_config) == STL_E_ARGUMENT);
    CHECK(stl_log_open(&log, &rig.port, NULL) == STL_E_ARGUMENT);

    /* A key memory that was never written reads as equal bytes. */
    memset(blank_key, 0xFF, sizeof(blank_key));
    CHECK(stl_log_create(&log, &rig.port, &sim_config, blank_key) == STL_E_ARGUMENT);
    memset(blank_key, 0x00, sizeof(blank_key));
    CHECK(stl_log_create(&log, &rig.port, &sim_config, blank_key) == STL_E_ARGUMENT);
    CHECK(!rig.sim.has_anchor);

    port = rig.port;
    port.flash_read = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);
    port = rig.port;
    port.flash_program = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);
    port = rig.port;
    port.flash_erase = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);
    port = rig.port;
    port.anchor_load = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);
    port = rig.port;
    port.anchor_store = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);
    port = rig.port;
    port.clock_read = NULL;
    CHECK(stl_log_open(&log, &port, &sim_config) == STL_E_ARGUMENT);

    config = sim_config;
    config.sector_size = STL_RECORD_SIZE - 1U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
    config = sim_config;
    config.sector_count = 1U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
    config = sim_config;
    config.reserved_slots = STL_RESERVED_SLOTS_MIN - 1U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
    config = sim_config;
    config.reserved_slots = SIM_SLOTS / 2U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
    config = sim_config;
    config.sector_count = 5U; /* 30 slots, 32 are needed */
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
    config = sim_config;
    config.sector_size = 0x10000U;
    config.sector_count = 0x10000U; /* the last address would not fit into 32 bits */
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);

    /* Nothing works on a log that is not open. */
    CHECK(stl_log_open(&log, &rig.port, &sim_config) == STL_E_NOT_FOUND);
    CHECK(!log.is_open);
    memset(&entry, 0, sizeof(entry));
    entry.event = STL_EVENT_APPLICATION;
    CHECK(stl_log_append(&log, &entry) == STL_E_ARGUMENT);
    CHECK(stl_log_check(&log) == STL_E_ARGUMENT);
    CHECK(stl_log_read(&log, 0U, &record) == STL_E_ARGUMENT);
    CHECK(stl_log_release_due(&log, &last) == STL_E_ARGUMENT);
    CHECK(stl_log_statement(&log, buffer, buffer) == STL_E_ARGUMENT);
    CHECK(stl_log_free_slots(&log) == 0U);
    stl_log_close(NULL);

    rig_new(&rig);
    CHECK(stl_log_append(NULL, &entry) == STL_E_ARGUMENT);
    CHECK(stl_log_append(&rig.log, NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_check(NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_read(NULL, 0U, &record) == STL_E_ARGUMENT);
    CHECK(stl_log_read(&rig.log, 0U, NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_release_due(NULL, &last) == STL_E_ARGUMENT);
    CHECK(stl_log_release_due(&rig.log, NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_statement(NULL, buffer, buffer) == STL_E_ARGUMENT);
    CHECK(stl_log_statement(&rig.log, NULL, buffer) == STL_E_ARGUMENT);
    CHECK(stl_log_statement(&rig.log, buffer, NULL) == STL_E_ARGUMENT);
    CHECK(stl_log_free_slots(NULL) == 0U);

    CASE("STL-R17", "an application cannot write the events of the library");
    for (entry.event = 0U; entry.event < STL_EVENT_APPLICATION; entry.event++)
    {
        CHECK(stl_log_append(&rig.log, &entry) == STL_E_ARGUMENT);
    }
    CHECK(rig.log.anchor.count == 0U);
    CHECK(stl_log_append(&rig.log, &entry) == STL_OK);
    CHECK(rig.log.anchor.count == 1U);
}

/* Layouts at the edge of what is permitted. Only the check of the layout is of interest: a valid
 * one gets as far as the secure storage, which is empty. */
static void test_smallest_and_largest_layouts(void)
{
    stl_config_t config = sim_config;
    stl_log_t log;

    CASE("STL-R17", "the smallest and the largest layout are accepted");
    sim_reset(&rig.sim);
    config.reserved_slots = STL_RESERVED_SLOTS_MIN;
    config.sector_size = STL_RECORD_SIZE;
    config.sector_count = STL_SLOT_COUNT_MIN;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_NOT_FOUND);
    config.sector_count = STL_SLOT_COUNT_MIN - 1U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);

    config.sector_count = 2U;
    config.sector_size = (STL_SLOT_COUNT_MIN / 2U) * STL_RECORD_SIZE;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_NOT_FOUND);

    config.sector_size = 65535U;
    config.sector_count = 65537U; /* together 2^32 - 1 bytes */
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_NOT_FOUND);
    config.sector_count = 65538U;
    CHECK(stl_log_open(&log, &rig.port, &config) == STL_E_ARGUMENT);
}

/* Sectors that records fill to the last byte. The other tests leave 64 bytes free. */
static void test_layout_without_rest(void)
{
    stl_config_t config = sim_config;
    uint32_t release;
    uint32_t i;

    CASE("STL-R06", "a log whose sectors have no free rest runs through the flash as well");
    config.sector_size = 5U * STL_RECORD_SIZE;
    config.sector_count = 10U;
    rig_new_with(&rig, &config);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_OK);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    for (release = 0U; release < 25U; release++)
    {
        while (rig_note(&rig, release) == STL_OK)
        {
        }
        CHECK(stl_log_check(&rig.log) == STL_OK);
        if (release == 0U)
        {
            /* A blank sector is used as it is. Erasing it again would only wear it out. */
            for (i = 0U; i < config.sector_count; i++)
            {
                CHECK(rig.sim.erases[i] == 1U);
            }
        }
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
        CHECK(rig_restart(&rig) == STL_OK);
    }
    CHECK(rig.sim.double_programs == 0U);
}

static void test_create(void)
{
    sim_t before;
    stl_anchor_t anchor;
    uint32_t i;

    CASE("STL-R05", "an existing log cannot be replaced by an empty one");
    rig_commissioned(&rig);
    before = rig.sim;
    CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, sim_key) == STL_E_DENIED);
    CHECK(memcmp(before.flash, rig.sim.flash, sizeof(before.flash)) == 0);
    CHECK(memcmp(before.anchor, rig.sim.anchor, sizeof(before.anchor)) == 0);
    CHECK(!rig.log.is_open);

    /* An unreadable anchor is not the same as no anchor. */
    sim_power_on(&rig.sim);
    rig.sim.fail_call = 0U;
    CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, sim_key) == STL_E_PORT);
    CHECK(memcmp(before.flash, rig.sim.flash, sizeof(before.flash)) == 0);
    rig.sim.calls = 0U;
    rig.sim.fail_status = STL_E_FULL; /* a driver with a status of its own */
    CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, sim_key) == STL_E_PORT);
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);

    CASE("STL-R05", "creation erases all sectors, and its key does not stay in memory");
    sim_reset(&rig.sim);
    memset(rig.sim.flash, 0x5A, sizeof(rig.sim.flash));
    memset(&rig.log.anchor, 0xA5, sizeof(rig.log.anchor));
    CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, sim_key) == STL_OK);
    CHECK(stl_format_get_anchor(rig.sim.anchor, &anchor));
    CHECK(anchor.count == 0U);
    CHECK(anchor.change == 0U);
    CHECK(anchor.open_change == 0U);
    CHECK(stl_bytes_are(rig.sim.flash, 0xFFU, sizeof(rig.sim.flash)));
    CHECK(stl_bytes_are(rig.log.anchor.key, 0U, STL_KEY_SIZE));
    for (i = 0U; i < SIM_SECTORS; i++)
    {
        CHECK(rig.sim.erases[i] == 1U);
    }
}

static void test_open(void)
{
    stl_record_t record;
    uint32_t count;

    CASE("STL-R01", "opening finds a damaged newest record, also if it is the only one");
    for (count = 1U; count <= 3U; count++)
    {
        rig_new(&rig);
        while (rig.log.anchor.count < count)
        {
            CHECK(rig_note(&rig, 0U) == STL_OK);
        }
        rig.sim.flash[((count - 1U) * STL_RECORD_SIZE) + 40U] ^= 1U;
        CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_E_TAMPERED);
        CHECK(rig.log.is_open);
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }

    CASE("STL-R04", "a complete record that the anchor does not count yet is counted at opening");
    rig_commissioned(&rig);
    count = rig.log.anchor.count;
    rig.sim.broken = 1U << SIM_ANCHOR_STORE;
    CHECK(rig_note(&rig, 0x77U) == STL_E_PORT);
    CHECK(rig.log.anchor.count == count);
    CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_E_PORT);
    CHECK(!rig.log.is_open);
    sim_power_on(&rig.sim);
    CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_OK);
    CHECK(rig.log.anchor.count == (count + 1U));
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_APPLICATION); /* the record itself, not a note about it */
    CHECK(record.entry.actor == 0x77U);
    CHECK(stl_log_check(&rig.log) == STL_OK);
}

static void test_write_and_read(void)
{
    stl_record_t record;
    uint8_t genesis[STL_DIGEST_SIZE];
    uint32_t i;
    const uint32_t notes = 20U;

    CASE("STL-R01", "records are read back with their content, number, time and link");
    rig_new(&rig);
    stl_format_genesis(sim_config.device_id, genesis);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_E_NOT_FOUND);
    CHECK(stl_log_check(&rig.log) == STL_OK);
    for (i = 0U; i < notes; i++)
    {
        rig.sim.time = 1800000000U + i;
        CHECK(stl_log_free_slots(&rig.log) == (SIM_SLOTS - i));
        CHECK(rig_note(&rig, i) == STL_OK);
        CHECK(stl_log_check(&rig.log) == STL_OK);
    }
    CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_OK);
    for (i = 0U; i < notes; i++)
    {
        CHECK(stl_log_read(&rig.log, (notes - 1U) - i, &record) == STL_OK);
        CHECK(record.sequence == i);
        CHECK(record.time == (1800000000U + i));
        CHECK(record.clock == STL_CLOCK_SYNCED);
        CHECK(record.change == 0U);
        CHECK(record.entry.event == STL_EVENT_APPLICATION);
        CHECK(record.entry.actor == i);
        CHECK(record.entry.object == 0xA000U);
        CHECK(record.entry.repeat == 1U);
        CHECK(stl_bytes_are(record.entry.before, (uint8_t)i, STL_VALUE_SIZE));
        if (i == 0U)
        {
            CHECK(memcmp(record.previous, genesis, sizeof(genesis)) == 0);
        }
    }
    CHECK(stl_log_read(&rig.log, notes, &record) == STL_E_NOT_FOUND);
    CHECK(stl_log_read(&rig.log, UINT32_MAX, &record) == STL_E_NOT_FOUND);
    CHECK(rig.sim.double_programs == 0U);

    CASE("STL-R02", "closing the log wipes the key from memory");
    stl_log_close(&rig.log);
    CHECK(stl_bytes_are(rig.log.anchor.key, 0U, STL_KEY_SIZE));
    CHECK(rig_note(&rig, 0U) == STL_E_ARGUMENT);
}

static void test_clock(void)
{
    stl_record_t record;

    CASE("STL-R15", "a missing or broken clock does not stop the recording");
    rig_new(&rig);
    rig.sim.clock = STL_CLOCK_UPTIME;
    rig.sim.time = 55U;
    CHECK(rig_note(&rig, 0U) == STL_OK);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK((record.clock == STL_CLOCK_UPTIME) && (record.time == 55U));

    rig.sim.clock = 77U; /* not a quality */
    CHECK(rig_note(&rig, 1U) == STL_OK);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK((record.clock == STL_CLOCK_NONE) && (record.time == 0U));
    CHECK(stl_log_check(&rig.log) == STL_OK);
}

static void test_full(void)
{
    uint32_t written = 0U;
    uint32_t i;
    const uint32_t quarter = SIM_SLOTS / 4U;
    uint8_t flash[SIM_FLASH_SIZE];

    CASE("STL-R06", "a full log refuses entries and overwrites nothing");
    rig_commissioned(&rig);
    while (rig_note(&rig, written) == STL_OK)
    {
        written++;
    }
    CHECK(written == ((SIM_SLOTS - SIM_OBJECTS) - quarter));
    CHECK(rig_note(&rig, 0U) == STL_E_FULL);
    CHECK(stl_log_free_slots(&rig.log) == quarter);

    /* The last quarter is for approved changes, down to the reserve. */
    for (i = 0U; i < (quarter - SIM_RESERVED); i++)
    {
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, (int32_t)(100U + i)) == STL_OK);
    }
    memcpy(flash, rig.sim.flash, sizeof(flash));
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1) == STL_E_FULL);
    CHECK(rig.guard.state == STL_GUARD_READY);
    CHECK(stl_log_free_slots(&rig.log) == SIM_RESERVED);
    CHECK(memcmp(flash, rig.sim.flash, sizeof(flash)) == 0);
    CHECK(rig_restart(&rig) == STL_OK);
    CHECK(memcmp(flash, rig.sim.flash, sizeof(flash)) == 0);
}

static void test_large_reserve(void)
{
    stl_config_t config = sim_config;
    uint32_t written = 0U;

    CASE("STL-R06", "a reserve above one quarter is kept from entries of the application as well");
    config.reserved_slots = (SIM_SLOTS / 2U) - 1U;
    sim_reset(&rig.sim);
    sim_ports(&rig.sim, &rig.port, &rig.guard_port);
    CHECK(stl_log_create(&rig.log, &rig.port, &config, sim_key) == STL_OK);
    CHECK(stl_log_open(&rig.log, &rig.port, &config) == STL_OK);
    while (rig_note(&rig, written) == STL_OK)
    {
        written++;
    }
    CHECK(stl_log_free_slots(&rig.log) == config.reserved_slots);
}

static void test_dirty_sector(void)
{
    stl_config_t config = sim_config;
    uint32_t byte;

    CASE("STL-R04",
         "a sector is erased if any of its bytes was written, the first and the last too");
    for (byte = 0U; byte < (SIM_PER_SECTOR * STL_RECORD_SIZE); byte++)
    {
        rig_new(&rig);
        while (rig.log.anchor.count < SIM_PER_SECTOR)
        {
            CHECK(rig_note(&rig, 0U) == STL_OK);
        }
        rig.sim.flash[SIM_SECTOR_SIZE + byte] = 0x00U;
        CHECK(rig_note(&rig, 0U) == STL_OK);
        CHECK(rig.sim.erases[1] == 2U);
        CHECK(rig.sim.double_programs == 0U);
    }

    CASE("STL-R15", "nothing is programmed into a sector that the driver has not erased");
    rig_new(&rig);
    while (rig.log.anchor.count < SIM_PER_SECTOR)
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    rig.sim.flash[SIM_SECTOR_SIZE] = 0x00U;
    sim_power_on(&rig.sim);
    rig.sim.broken = 1U << SIM_FLASH_ERASE;
    rig.sim.fail_silently = true;
    CHECK(rig_note(&rig, 0U) == STL_E_PORT);
    CHECK(rig.sim.kinds[SIM_FLASH_PROGRAM] == 0U);

    CASE("STL-R06", "a retention time of zero releases a sector at once");
    config.retention = 0U;
    rig_new_with(&rig, &config);
    CHECK(stl_guard_commission(&rig.guard, SIM_ENGINEER) == STL_OK);
    CHECK(stl_guard_start(&rig.guard) == STL_OK);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    CHECK(stl_guard_release(&rig.guard) == STL_OK);
}

static void test_counter_limits(void)
{
    CASE("STL-R06", "the log refuses entries when a counter has reached its end");
    rig_commissioned(&rig);
    rig.log.anchor.count = UINT32_MAX;
    CHECK(rig_note(&rig, 0U) == STL_E_FULL);

    rig_commissioned(&rig);
    rig.log.anchor.change = UINT32_MAX;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1) == STL_E_FULL);
}

/* Fills the log with entries of the application until it refuses. */
static void fill(void)
{
    uint32_t i = 0U;

    while (rig_note(&rig, i) == STL_OK)
    {
        i++;
    }
}

static void test_retention(void)
{
    uint32_t last = 0U;
    uint64_t newest;

    CASE("STL-R06", "the sector in use is never released, no matter how old it is");
    rig_commissioned(&rig);
    rig.sim.time += 10U * STL_RETENTION_FIVE_YEARS;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    CHECK(stl_guard_release(&rig.guard) == STL_E_NOT_DUE);

    CASE("STL-R06", "records are released after five years and not one second earlier");
    rig_commissioned(&rig);
    CHECK(stl_guard_release(&rig.guard) == STL_E_NOT_DUE); /* one sector is not even complete */
    fill();
    newest = rig.sim.time;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    rig.sim.time = (newest + STL_RETENTION_FIVE_YEARS) - 1U;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    CHECK(stl_guard_release(&rig.guard) == STL_E_NOT_DUE);
    CHECK(rig.log.anchor.first_sequence == 0U);
    rig.sim.time = newest + STL_RETENTION_FIVE_YEARS;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_OK);
    CHECK(last == (SIM_PER_SECTOR - 1U));

    CASE("STL-R06", "without a trusted time nothing is released");
    rig.sim.clock = STL_CLOCK_UPTIME;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    rig.sim.clock = STL_CLOCK_SYNCED;
    rig.sim.time = newest - 1U; /* the clock was set back */
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);

    CASE("STL-R06", "records without a trusted time count as new as the next one that has it");
    rig_commissioned(&rig);
    rig.sim.clock = STL_CLOCK_UPTIME;
    rig.sim.time = 5U;
    while (rig.log.anchor.count < (3U * SIM_PER_SECTOR))
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    rig.sim.clock = STL_CLOCK_SYNCED;
    rig.sim.time = 1900000000U;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE); /* nothing dates them */
    CHECK(rig_note(&rig, 0U) == STL_OK);
    rig.sim.time = (1900000000U + STL_RETENTION_FIVE_YEARS) - 1U;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    rig.sim.time++;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_OK);

    CASE("STL-R06", "a clock that was set back in between does not bring a release forward");
    rig_commissioned(&rig);
    rig.sim.time = 1900000000U;
    while (rig.log.anchor.count < SIM_PER_SECTOR)
    {
        CHECK(rig_note(&rig, 0U) == STL_OK);
    }
    rig.sim.time = 1000000000U;
    fill();
    rig.sim.time = (1900000000U + STL_RETENTION_FIVE_YEARS) - 1U;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_E_NOT_DUE);
    rig.sim.time++;
    CHECK(stl_log_release_due(&rig.log, &last) == STL_OK);
}

static void test_ring(void)
{
    stl_record_t record;
    uint32_t round;
    uint32_t releases = 0U;
    const uint32_t rounds = 60U;

    CASE("STL-R13", "the log runs through the flash many times and keeps the approved values");
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 123) == STL_OK);
    for (round = 0U; round < rounds; round++)
    {
        fill();
        CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, (int32_t)round) == STL_OK);
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
        releases++;
        CHECK(stl_log_check(&rig.log) == STL_OK);
        CHECK(rig_restart(&rig) == STL_OK);

        CHECK(stl_log_find_last(&rig.log, SIM_STOP_TIME, true, &record) == STL_OK);
        CHECK(stl_bytes_get_u32(record.entry.after) == 123U);
        CHECK(stl_log_find_last(&rig.log, SIM_SPEED_LIMIT, true, &record) == STL_OK);
        CHECK(stl_bytes_get_u32(record.entry.after) == round);
        CHECK(stl_log_find_last(&rig.log, SIM_FIRMWARE, true, &record) == STL_OK);
        CHECK(record.entry.after[0] == 0xA5U);
    }
    CHECK(rig.log.anchor.first_sequence > (3U * SIM_SLOTS));
    CHECK(rig.sim.double_programs == 0U);
    test_figure("sectors released in the ring test", releases);
    test_figure("records written in the ring test", rig.log.anchor.count);
}

static void test_statement(void)
{
    uint8_t nonce[STL_NONCE_SIZE];
    uint8_t statement[STL_STATEMENT_SIZE];
    uint8_t other[STL_STATEMENT_SIZE];

    CASE("STL-R14", "a statement names the end of the log and depends on the nonce");
    rig_commissioned(&rig);
    memset(nonce, 0x11, sizeof(nonce));
    CHECK(stl_log_statement(&rig.log, nonce, statement) == STL_OK);
    CHECK(stl_bytes_get_u32(&statement[8]) == rig.log.anchor.count);
    CHECK(memcmp(&statement[24], sim_config.device_id, STL_DEVICE_ID_SIZE) == 0);
    CHECK(memcmp(&statement[40], rig.log.anchor.head, STL_DIGEST_SIZE) == 0);
    CHECK(memcmp(&statement[72], nonce, STL_NONCE_SIZE) == 0);

    CHECK(stl_log_statement(&rig.log, nonce, other) == STL_OK);
    CHECK(memcmp(statement, other, sizeof(statement)) == 0);
    nonce[0] ^= 1U;
    CHECK(stl_log_statement(&rig.log, nonce, other) == STL_OK);
    CHECK(memcmp(&statement[104], &other[104], STL_DIGEST_SIZE) != 0);
}

void suite_log(void)
{
    test_arguments();
    test_smallest_and_largest_layouts();
    test_create();
    test_open();
    test_write_and_read();
    test_clock();
    test_full();
    test_large_reserve();
    test_dirty_sector();
    test_layout_without_rest();
    test_counter_limits();
    test_retention();
    test_ring();
    test_statement();
}
