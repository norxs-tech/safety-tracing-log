/**
 * @file      test_tamper.c
 * @brief     Interventions in flash and secure storage.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "sim.h"
#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "test.h"

static rig_t rig;
static sim_t intact;

#define TAMPER_RECORDS (14U)

static uint32_t address_of(uint32_t slot)
{
    return ((slot / SIM_PER_SECTOR) * SIM_SECTOR_SIZE) +
           ((slot % SIM_PER_SECTOR) * STL_RECORD_SIZE);
}

/* A device with 14 records in three sectors. */
static void prepare(void)
{
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 900) == STL_OK);
    while (rig.log.anchor.count < TAMPER_RECORDS)
    {
        CHECK(rig_note(&rig, rig.log.anchor.count) == STL_OK);
    }
    intact = rig.sim;
}

/* The device does not start, and the caller learns why. */
static bool is_found(void)
{
    const stl_status_t status = rig_restart(&rig);

    return (status == STL_E_TAMPERED) && (rig.guard.state == STL_GUARD_STOPPED);
}

static void test_every_bit(void)
{
    uint32_t bit;
    uint32_t slot;
    unsigned long found = 0U;

    CASE("STL-R01", "every single flipped bit of every record is found");
    prepare();
    for (slot = 0U; slot < TAMPER_RECORDS; slot++)
    {
        for (bit = 0U; bit < (8U * STL_RECORD_SIZE); bit++)
        {
            const uint32_t address = address_of(slot) + (bit / 8U);

            rig.sim = intact;
            rig.sim.flash[address] ^= (uint8_t)(1U << (bit % 8U));
            if (CHECK(is_found()))
            {
                found++;
            }
        }
    }
    test_figure("flipped bits in records, all found", found);

    CASE("STL-R03", "every single flipped bit of the anchor is found");
    found = 0U;
    for (bit = 0U; bit < (8U * STL_ANCHOR_SIZE); bit++)
    {
        rig.sim = intact;
        rig.sim.anchor[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
        if (CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_E_TAMPERED))
        {
            found++;
        }
        CHECK(!rig.log.is_open);
        CHECK(stl_bytes_are(rig.log.anchor.key, 0U, STL_KEY_SIZE));
    }
    test_figure("flipped bits in the anchor, all found", found);
}

static void test_exchange(void)
{
    uint8_t first[STL_RECORD_SIZE];
    uint32_t left;
    uint32_t right;

    CASE("STL-R01", "exchanged, repeated and erased records are found");
    prepare();
    for (left = 0U; left < TAMPER_RECORDS; left++)
    {
        for (right = 0U; right < TAMPER_RECORDS; right++)
        {
            if (left != right)
            {
                /* The record of one slot takes the place of another one. */
                rig.sim = intact;
                memcpy(&rig.sim.flash[address_of(right)], &intact.flash[address_of(left)],
                       STL_RECORD_SIZE);
                CHECK(is_found());

                /* Two records change places. */
                memcpy(first, &intact.flash[address_of(right)], STL_RECORD_SIZE);
                memcpy(&rig.sim.flash[address_of(left)], first, STL_RECORD_SIZE);
                CHECK(is_found());
            }
        }
        rig.sim = intact;
        memset(&rig.sim.flash[address_of(left)], 0xFF, STL_RECORD_SIZE);
        CHECK(is_found());
        rig.sim = intact;
        memset(&rig.sim.flash[address_of(left)], 0x00, STL_RECORD_SIZE);
        CHECK(is_found());
    }
}

static void test_old_copies(void)
{
    sim_t old;
    uint32_t cut;

    CASE("STL-R03", "a log that was cut off at the end is found");
    prepare();
    for (cut = 1U; cut <= TAMPER_RECORDS; cut++)
    {
        uint32_t slot;

        rig.sim = intact;
        for (slot = TAMPER_RECORDS - cut; slot < TAMPER_RECORDS; slot++)
        {
            memset(&rig.sim.flash[address_of(slot)], 0xFF, STL_RECORD_SIZE);
        }
        CHECK(is_found());
    }

    CASE("STL-R03", "an older copy of the flash is found");
    prepare();
    old = rig.sim;
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1000) == STL_OK);
    memcpy(rig.sim.flash, old.flash, sizeof(old.flash));
    CHECK(is_found());

    CASE("STL-R03", "the records of another device are not taken over");
    {
        uint8_t other_key[STL_KEY_SIZE];

        prepare();
        old = rig.sim;
        memcpy(other_key, sim_key, sizeof(other_key));
        other_key[0] ^= 1U;
        sim_reset(&rig.sim);
        CHECK(stl_log_create(&rig.log, &rig.port, &sim_config, other_key) == STL_OK);
        memcpy(rig.sim.flash, old.flash, sizeof(old.flash));
        /* The empty log erases the foreign sector before its first record. */
        CHECK(stl_log_open(&rig.log, &rig.port, &sim_config) == STL_OK);
        CHECK(rig.log.anchor.count == 0U);
        CHECK(rig_note(&rig, 0U) == STL_OK);
        CHECK(stl_log_check(&rig.log) == STL_OK);
        CHECK(rig.log.anchor.count == 1U);
    }
}

/* An attacker who has read the present anchor tries to write history. */
static void test_stolen_key(void)
{
    stl_anchor_t stolen;
    stl_record_t record;
    uint8_t raw[STL_RECORD_SIZE];
    uint8_t tag[STL_DIGEST_SIZE];
    uint32_t slot;

    CASE("STL-R02", "the key found on a device does not seal any record that exists");
    prepare();
    CHECK(stl_format_get_anchor(intact.anchor, &stolen));
    for (slot = 0U; slot < TAMPER_RECORDS; slot++)
    {
        memcpy(raw, &intact.flash[address_of(slot)], STL_RECORD_SIZE);
        stl_format_seal(stolen.key, raw, tag);
        CHECK(memcmp(tag, &raw[STL_RECORD_TAG_OFFSET], STL_DIGEST_SIZE) != 0);

        /* Resealing an altered record with this key does not help either. */
        CHECK(stl_format_get_record(raw, &record));
        record.entry.actor ^= 1U;
        stl_format_put_record(&record, raw);
        stl_format_seal(stolen.key, raw, &raw[STL_RECORD_TAG_OFFSET]);
        rig.sim = intact;
        memcpy(&rig.sim.flash[address_of(slot)], raw, STL_RECORD_SIZE);
        CHECK(is_found());
    }

    CASE("STL-R02", "each record has a key of its own");
    {
        uint8_t key[STL_KEY_SIZE];
        uint32_t i;

        memcpy(key, sim_key, sizeof(key));
        for (i = 0U; i < TAMPER_RECORDS; i++)
        {
            uint32_t other;

            for (other = 0U; other < TAMPER_RECORDS; other++)
            {
                memcpy(raw, &intact.flash[address_of(other)], STL_RECORD_SIZE);
                stl_format_seal(key, raw, tag);
                CHECK((memcmp(tag, &raw[STL_RECORD_TAG_OFFSET], STL_DIGEST_SIZE) == 0) ==
                      (other == i));
            }
            stl_format_next_key(key);
        }
        CHECK(memcmp(key, stolen.key, sizeof(key)) == 0);
    }
}

static void test_foreign_data_in_blank_flash(void)
{
    stl_record_t record;
    uint32_t slot;

    CASE("STL-R01", "data written into the blank part of the flash is named in the log");
    prepare();
    for (slot = TAMPER_RECORDS; slot < SIM_SLOTS; slot++)
    {
        if ((slot % 3U) != 0U)
        {
            rig.sim.flash[address_of(slot) + 17U] = 0x00U;
        }
    }
    CHECK(rig_restart(&rig) == STL_OK);
    /* Slot 14 is spoiled, 15 is blank and takes the note; 16 and 17 are spoiled. */
    CHECK(stl_log_read(&rig.log, 1U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_TORN);
    CHECK(stl_bytes_get_u32(&record.entry.before[0]) == TAMPER_RECORDS);
    CHECK(stl_bytes_get_u32(&record.entry.before[4]) == 1U);
    CHECK(stl_log_read(&rig.log, 0U, &record) == STL_OK);
    CHECK(record.entry.event == STL_EVENT_TORN);
    CHECK(stl_bytes_get_u32(&record.entry.before[0]) == (TAMPER_RECORDS + 2U));
    CHECK(stl_bytes_get_u32(&record.entry.before[4]) == 2U);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1) == STL_OK);
    while (rig_note(&rig, 1U) == STL_OK)
    {
        CHECK(stl_log_check(&rig.log) == STL_OK);
    }
    CHECK(rig_restart(&rig) == STL_OK);

    CASE("STL-R01", "a gap note without a gap and a gap without a note are found");
    prepare();
    /* Removing one more record next to an explained gap does not stay hidden. */
    rig.sim.flash[address_of(TAMPER_RECORDS) + 1U] = 0x00U;
    CHECK(rig_restart(&rig) == STL_OK);
    intact = rig.sim;
    memset(&rig.sim.flash[address_of(TAMPER_RECORDS - 1U)], 0x00, STL_RECORD_SIZE);
    CHECK(is_found());
    /* The content of the gap itself carries no information and may change. */
    rig.sim = intact;
    memset(&rig.sim.flash[address_of(TAMPER_RECORDS)], 0x00, STL_RECORD_SIZE);
    CHECK(rig_restart(&rig) == STL_OK);
}

static void test_recording_goes_on(void)
{
    stl_record_t record;
    const uint32_t count = TAMPER_RECORDS;

    CASE("STL-R12", "a damaged log still records what happens next");
    prepare();
    rig.sim.flash[address_of(2U)] ^= 1U;
    CHECK(is_found());
    CHECK(rig.log.is_open);
    CHECK(stl_log_read(&rig.log, count - 4U, &record) == STL_OK);
    CHECK(record.sequence == 3U);
    CHECK(stl_log_read(&rig.log, count - 3U, &record) == STL_E_TAMPERED);
    CHECK(rig_note(&rig, 1U) == STL_OK);
    CHECK(rig.log.anchor.count == (count + 1U));
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 1) == STL_E_ARGUMENT); /* the guard is stopped */
}

static void test_layout_change(void)
{
    stl_config_t config = sim_config;

    CASE("STL-R17", "a layout that does not fit the anchor is refused");
    rig_commissioned(&rig);
    while (rig_note(&rig, 0U) == STL_OK)
    {
    }
    config.sector_count = 6U;
    CHECK(stl_log_open(&rig.log, &rig.port, &config) != STL_OK);
}

void suite_tamper(void)
{
    test_every_bit();
    test_exchange();
    test_old_copies();
    test_stolen_key();
    test_foreign_data_in_blank_flash();
    test_recording_goes_on();
    test_layout_change();
}
