/**
 * @file      test_forged.c
 * @brief     Logs with valid seals and wrong content, as a software defect would write them.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The library never writes such logs. The checks behind them are the last barrier if a defect
 * or somebody with the key of the secure storage does.
 */

#include <string.h>

#include "sim.h"
#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "stl_log_internal.h"
#include "test.h"

static rig_t rig;

/* Stores an anchor with a valid checksum. */
static void put_anchor(const stl_anchor_t *anchor)
{
    stl_format_put_anchor(anchor, rig.sim.anchor);
}

static stl_anchor_t get_anchor(void)
{
    stl_anchor_t anchor;

    CHECK(stl_format_get_anchor(rig.sim.anchor, &anchor));

    return anchor;
}

/* Writes a sealed record into any slot and counts it. */
static void forge_record(uint32_t slot, uint32_t sequence, uint8_t event, uint32_t gap_slot,
                         uint32_t gap_size)
{
    stl_anchor_t anchor = get_anchor();
    stl_record_t record;
    uint8_t *const raw = &rig.sim.flash[((slot / SIM_PER_SECTOR) * SIM_SECTOR_SIZE) +
                                        ((slot % SIM_PER_SECTOR) * STL_RECORD_SIZE)];

    memset(&record, 0, sizeof(record));
    record.entry.event = event;
    stl_bytes_put_u32(&record.entry.before[0], gap_slot);
    stl_bytes_put_u32(&record.entry.before[4], gap_size);
    record.sequence = sequence;
    record.change = anchor.change;
    memcpy(record.previous, anchor.head, STL_DIGEST_SIZE);
    stl_format_put_record(&record, raw);
    stl_format_seal(anchor.key, raw, &raw[STL_RECORD_TAG_OFFSET]);

    anchor.count++;
    anchor.next_slot = (slot + 1U) % SIM_SLOTS;
    stl_format_next_key(anchor.key);
    stl_sha256(raw, STL_RECORD_SIZE, anchor.head);
    put_anchor(&anchor);
}

static void test_gap_notes(void)
{
    CASE("STL-R04", "a gap has to be named by its first slot and its size");
    rig_commissioned(&rig); /* slots 0 to 2 */
    rig.sim.flash[3U * STL_RECORD_SIZE] = 0U;
    forge_record(4U, 3U, STL_EVENT_TORN, 3U, 1U);
    CHECK(rig_restart(&rig) == STL_OK);

    rig_commissioned(&rig);
    rig.sim.flash[3U * STL_RECORD_SIZE] = 0U;
    forge_record(4U, 3U, STL_EVENT_TORN, 2U, 1U); /* wrong slot */
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);

    rig_commissioned(&rig);
    rig.sim.flash[3U * STL_RECORD_SIZE] = 0U;
    forge_record(4U, 3U, STL_EVENT_TORN, 3U, 2U); /* wrong size */
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);

    rig_commissioned(&rig);
    forge_record(3U, 3U, STL_EVENT_TORN, 3U, 1U); /* no gap */
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);

    rig_commissioned(&rig);
    rig.sim.flash[3U * STL_RECORD_SIZE] = 0U;
    forge_record(4U, 3U, STL_EVENT_APPLICATION, 0U, 0U); /* no note */
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
}

static void test_numbers(void)
{
    stl_anchor_t anchor;

    CASE("STL-R01", "a wrong number in a sealed record is found");
    rig_commissioned(&rig);
    forge_record(3U, 4U, STL_EVENT_APPLICATION, 0U, 0U);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);

    CASE("STL-R03", "an anchor that names the wrong oldest record is found");
    rig_commissioned(&rig);
    anchor = get_anchor();
    anchor.base_sequence = 1U;
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(rig.log.is_open);

    CASE("STL-R03", "a log that starts with the identity of another device is found");
    rig_commissioned(&rig);
    rig.log.config.device_id[3] ^= 1U;
    CHECK(stl_log_check(&rig.log) == STL_E_TAMPERED);
}

static void test_format_versions(void)
{
    uint8_t good[STL_ANCHOR_SIZE];
    uint8_t raw[STL_RECORD_SIZE];
    stl_anchor_t anchor;
    stl_record_t record;
    uint32_t offset;

    CASE("STL-R19", "an anchor of another kind or version is refused despite a valid checksum");
    rig_commissioned(&rig);
    memcpy(good, rig.sim.anchor, sizeof(good));
    for (offset = 0U; offset < 5U; offset++)
    {
        memcpy(rig.sim.anchor, good, sizeof(good));
        rig.sim.anchor[offset] ^= 1U;
        stl_sha256(rig.sim.anchor, STL_ANCHOR_SIZE - STL_DIGEST_SIZE,
                   &rig.sim.anchor[STL_ANCHOR_SIZE - STL_DIGEST_SIZE]);
        CHECK(!stl_format_get_anchor(rig.sim.anchor, &anchor));
        CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_E_TAMPERED);
        CHECK(!rig.log.is_open);
    }

    CASE("STL-R19", "a record of another kind or version is not read");
    memcpy(raw, rig.sim.flash, sizeof(raw));
    CHECK(stl_format_get_record(raw, &record));
    for (offset = 0U; offset < 3U; offset++)
    {
        memcpy(raw, rig.sim.flash, sizeof(raw));
        raw[offset] ^= 1U;
        CHECK(!stl_format_get_record(raw, &record));
    }
}

static void test_implausible_anchors(void)
{
    stl_anchor_t good;
    stl_anchor_t anchor;

    CASE("STL-R17", "an anchor with impossible positions is refused before it is used");
    rig_commissioned(&rig);
    good = get_anchor();

    anchor = good;
    anchor.next_slot = SIM_SLOTS;
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);
    anchor = good;
    anchor.first_slot = SIM_SLOTS;
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);
    anchor = good;
    anchor.base_slot = SIM_SLOTS;
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);
    anchor = good;
    anchor.first_slot = 1U; /* not at the start of a sector */
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);
    anchor = good;
    anchor.first_sequence = 1U; /* behind the base */
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);
    anchor = good;
    anchor.base_sequence = good.count + 1U;
    put_anchor(&anchor);
    CHECK(rig_restart(&rig) == STL_E_TAMPERED);
    CHECK(!rig.log.is_open);

    put_anchor(&good);
    CHECK(rig_restart(&rig) == STL_OK);
}

static void test_closed_ring(void)
{
    stl_entry_t entry;
    stl_record_t record;
    uint8_t flash[SIM_FLASH_SIZE];

    CASE("STL-R06", "even the reserve never runs into the oldest record");
    rig_commissioned(&rig);
    memset(&entry, 0, sizeof(entry));
    entry.event = STL_EVENT_CARRIED; /* may use the reserve */
    entry.object = SIM_SPEED_LIMIT;
    memcpy(entry.after, rig.sim.objects[0], STL_VALUE_SIZE);
    while (rig.log.anchor.count < SIM_SLOTS)
    {
        CHECK(stl_log_write(&rig.log, &entry) == STL_OK);
    }
    CHECK(rig.log.anchor.next_slot == rig.log.anchor.first_slot);
    CHECK(stl_log_free_slots(&rig.log) == 0U);
    memcpy(flash, rig.sim.flash, sizeof(flash));
    CHECK(stl_log_write(&rig.log, &entry) == STL_E_FULL);
    CHECK(memcmp(flash, rig.sim.flash, sizeof(flash)) == 0);
    CHECK(stl_log_check(&rig.log) == STL_OK);
    CHECK(stl_log_read(&rig.log, SIM_SLOTS - 1U, &record) == STL_OK);
    CHECK(record.sequence == 0U);
    CHECK(rig_restart(&rig) == STL_OK);

    /* There is no room for the note of the release either, so nothing is released. */
    rig.sim.time += STL_RETENTION_FIVE_YEARS;
    CHECK(stl_guard_release(&rig.guard) == STL_E_FULL);
    CHECK(memcmp(flash, rig.sim.flash, sizeof(flash)) == 0);
}

void suite_forged(void)
{
    test_gap_notes();
    test_numbers();
    test_format_versions();
    test_implausible_anchors();
    test_closed_ring();
}
