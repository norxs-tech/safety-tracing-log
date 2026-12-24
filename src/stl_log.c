/**
 * @file      stl_log.c
 * @brief     Tracing log in flash whose records cannot be altered without a trace.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The flash area is a ring of slots, one record each. The anchor in the secure storage says
 * where the ring starts, where the next record goes and which digest the newest record has.
 *
 * A record becomes valid with the anchor that counts it. A power failure can therefore leave
 * three situations at the next slot, and settle() handles all of them:
 *
 *   - the slot is blank: nothing was written;
 *   - the slot holds a complete record that the anchor does not count: it is counted now;
 *   - the slot holds something else: the write was torn. The slot is skipped, and the next
 *     record says so.
 */

#include "stl/stl_log.h"

#include <stddef.h>

#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "stl_format.h"
#include "stl_log_internal.h"

/* Content of an erased byte. */
#define ERASED ((uint8_t)0xFFU)

/* Bytes per read when a sector is checked for blankness. */
#define SCAN_SIZE (32U)

/* End of the oldest sector. */
typedef struct
{
    uint32_t last;                 /* Number of the last record of the oldest sector. */
    uint8_t link[STL_DIGEST_SIZE]; /* Digest of that record. */
} release_t;

/* ------------------------------------------------------------------------------------- */
/* Slots                                                                                 */
/* ------------------------------------------------------------------------------------- */

/** @brief Offset of a slot in the flash area. */
static uint32_t slot_address(const stl_log_t *log, uint32_t slot)
{
    const uint32_t sector = slot / log->slots_per_sector;
    const uint32_t index = slot % log->slots_per_sector;

    return (sector * log->config.sector_size) + (index * STL_RECORD_SIZE);
}

/** @brief Slot that follows in the ring. */
static uint32_t slot_after(const stl_log_t *log, uint32_t slot)
{
    return (slot + 1U) % log->slot_count;
}

/** @brief Slot that precedes in the ring. */
static uint32_t slot_before(const stl_log_t *log, uint32_t slot)
{
    return ((slot + log->slot_count) - 1U) % log->slot_count;
}

/** @brief Number of slots from a slot up to the newest record. */
static uint32_t slots_since(const stl_log_t *log, uint32_t slot)
{
    uint32_t slots;

    if (log->anchor.count == 0U)
    {
        slots = 0U;
    }
    else
    {
        slots = ((log->anchor.next_slot + log->slot_count) - slot) % log->slot_count;
        if (slots == 0U)
        {
            /* The ring has closed: every slot is in use. */
            slots = log->slot_count;
        }
    }

    return slots;
}

/** @brief First slot of the sector that follows the oldest one. */
static uint32_t second_sector_slot(const stl_log_t *log)
{
    return (log->anchor.first_slot + log->slots_per_sector) % log->slot_count;
}

/* ------------------------------------------------------------------------------------- */
/* Flash                                                                                 */
/* ------------------------------------------------------------------------------------- */

/*
 * Every error of the port becomes STL_E_PORT here. A driver that returns another status by
 * mistake cannot make the log believe that it is full or that a record was altered.
 */

/** @brief Reads from the flash area. */
static stl_status_t read_flash(const stl_log_t *log, uint32_t address, uint8_t *data,
                               uint32_t length)
{
    const stl_status_t status = log->port->flash_read(log->port->context, address, data, length);

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/** @brief Erases one sector. */
static stl_status_t erase_sector(const stl_port_t *port, uint32_t sector)
{
    const stl_status_t status = port->flash_erase(port->context, sector);

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/** @brief Reads the bytes of a slot. */
static stl_status_t read_slot(const stl_log_t *log, uint32_t slot, uint8_t raw[STL_RECORD_SIZE])
{
    return read_flash(log, slot_address(log, slot), raw, STL_RECORD_SIZE);
}

/** @brief Programs a blank slot and compares the result. */
static stl_status_t program_slot(const stl_log_t *log, uint32_t slot,
                                 const uint8_t raw[STL_RECORD_SIZE])
{
    uint8_t copy[STL_RECORD_SIZE];
    stl_status_t status;

    status =
        log->port->flash_program(log->port->context, slot_address(log, slot), raw, STL_RECORD_SIZE);
    if (status == STL_OK)
    {
        status = read_slot(log, slot, copy);
    }
    if (status == STL_OK)
    {
        if (!stl_bytes_equal(raw, copy, STL_RECORD_SIZE))
        {
            status = STL_E_PORT;
        }
    }

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/**
 * @brief Reads the clock.
 *
 * Without a usable time the record gets the quality STL_CLOCK_NONE and the time zero.
 */
static void read_clock(const stl_log_t *log, uint64_t *seconds, uint8_t *quality)
{
    const stl_status_t status = log->port->clock_read(log->port->context, seconds, quality);

    if ((status != STL_OK) || ((*quality != STL_CLOCK_UPTIME) && (*quality != STL_CLOCK_SYNCED)))
    {
        *seconds = 0U;
        *quality = STL_CLOCK_NONE;
    }
}

/* ------------------------------------------------------------------------------------- */
/* Anchor                                                                                */
/* ------------------------------------------------------------------------------------- */

/** @brief Stores an anchor and wipes the copy that contained the key. */
static stl_status_t store_anchor(const stl_port_t *port, const stl_anchor_t *anchor)
{
    uint8_t raw[STL_ANCHOR_SIZE];
    stl_status_t status;

    stl_format_put_anchor(anchor, raw);
    status = port->anchor_store(port->context, raw, STL_ANCHOR_SIZE);
    stl_bytes_wipe(raw, STL_ANCHOR_SIZE);

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/** @brief Wipes the key of an anchor. */
static void wipe_anchor(stl_anchor_t *anchor)
{
    stl_bytes_wipe(anchor->key, STL_KEY_SIZE);
}

/**
 * @brief Counts the record in a slot as the newest one.
 *
 * Release and restart of the log take effect here, together with their record. There is no
 * moment at which the log contains the record but the effect is missing. An approved change is
 * open from here on until stl_log_close_change() says that it has reached its object.
 *
 * @param log   Open log.
 * @param raw   Complete record with the number that the anchor expects.
 * @param slot  Slot that holds it.
 */
static stl_status_t count_record(stl_log_t *log, const uint8_t raw[STL_RECORD_SIZE], uint32_t slot)
{
    stl_anchor_t next = log->anchor;
    stl_record_t record;
    stl_status_t status;

    /* The caller has checked these bytes or has just written them. They are a record. */
    (void)stl_format_get_record(raw, &record);

    if (record.entry.event == STL_EVENT_RELEASED)
    {
        next.first_sequence = stl_bytes_get_u32(&record.entry.before[4]) + 1U;
        next.first_slot = second_sector_slot(log);
        if (next.base_sequence < next.first_sequence)
        {
            next.base_sequence = next.first_sequence;
            next.base_slot = next.first_slot;
        }
    }
    else if (record.entry.event == STL_EVENT_DAMAGE_ACCEPTED)
    {
        next.base_sequence = record.sequence;
        next.base_slot = slot;
    }
    else if (record.entry.event == STL_EVENT_CHANGE)
    {
        next.open_change = record.change;
    }
    else
    {
        /* All other events leave the kept range and the open change as they are. */
    }

    next.count = log->anchor.count + 1U;
    next.next_slot = slot_after(log, slot);
    next.change = record.change;
    stl_format_next_key(next.key);
    stl_sha256(raw, STL_RECORD_SIZE, next.head);

    status = store_anchor(log->port, &next);
    if (status == STL_OK)
    {
        log->anchor = next;
    }
    wipe_anchor(&next);

    return status;
}

stl_status_t stl_log_close_change(stl_log_t *log)
{
    stl_anchor_t next = log->anchor;
    stl_status_t status = STL_OK;

    if (next.open_change != 0U)
    {
        next.open_change = 0U;
        status = store_anchor(log->port, &next);
        if (status == STL_OK)
        {
            log->anchor.open_change = 0U;
        }
    }
    wipe_anchor(&next);

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Writing                                                                               */
/* ------------------------------------------------------------------------------------- */

/**
 * @brief True if the bytes are the record that would be written next, complete and sealed.
 *
 * The seal covers the number and the link, and its key exists for this one record only. A record
 * with a valid seal therefore continues the log. No further comparison is needed.
 */
static bool is_uncounted_record(const stl_log_t *log, const uint8_t raw[STL_RECORD_SIZE])
{
    stl_record_t record;
    uint8_t tag[STL_DIGEST_SIZE];
    bool match = false;

    if (stl_format_get_record(raw, &record))
    {
        stl_format_seal(log->anchor.key, raw, tag);
        match = stl_bytes_equal(tag, &raw[STL_RECORD_TAG_OFFSET], STL_DIGEST_SIZE);
    }

    return match;
}

/** @brief Reads a whole sector and tells whether it is erased. */
static stl_status_t is_sector_blank(const stl_log_t *log, uint32_t sector, bool *blank)
{
    uint8_t part[SCAN_SIZE];
    const uint32_t used = log->slots_per_sector * STL_RECORD_SIZE;
    const uint32_t start = sector * log->config.sector_size;
    uint32_t offset = 0U;
    stl_status_t status = STL_OK;

    /* A record is 160 bytes, so the used part of a sector is a multiple of SCAN_SIZE. */
    *blank = true;
    while ((status == STL_OK) && (*blank) && (offset < used))
    {
        status = read_flash(log, start + offset, part, SCAN_SIZE);
        if (status == STL_OK)
        {
            *blank = stl_bytes_are(part, ERASED, SCAN_SIZE);
        }
        offset += SCAN_SIZE;
    }

    return status;
}

/**
 * @brief Makes a sector ready for its first record.
 * @return STL_E_FULL if the sector holds records that have to be kept.
 */
static stl_status_t prepare_sector(const stl_log_t *log, uint32_t sector)
{
    const bool kept = (log->anchor.count > log->anchor.first_sequence) &&
                      (sector == (log->anchor.first_slot / log->slots_per_sector));
    stl_status_t status = STL_E_FULL;
    bool blank = false;

    if (!kept)
    {
        status = is_sector_blank(log, sector, &blank);
        if ((status == STL_OK) && (!blank))
        {
            status = erase_sector(log->port, sector);
            if (status == STL_OK)
            {
                status = is_sector_blank(log, sector, &blank);
            }
            if ((status == STL_OK) && (!blank))
            {
                /* The driver reports success, but the sector is not erased. */
                status = STL_E_PORT;
            }
        }
    }

    return status;
}

/**
 * @brief Finds the slot for the next record and counts records that a power failure left over.
 * @param log   Open log.
 * @param slot  Receives a blank slot.
 * @param torn  Receives the number of unusable slots before it.
 */
static stl_status_t find_blank_slot(stl_log_t *log, uint32_t *slot, uint32_t *torn)
{
    uint8_t raw[STL_RECORD_SIZE];
    stl_status_t status = STL_OK;
    bool found = false;

    *slot = log->anchor.next_slot;
    *torn = 0U;

    while ((status == STL_OK) && (!found))
    {
        status = read_slot(log, *slot, raw);
        if (status != STL_OK)
        {
            /* The loop ends. */
        }
        else if (is_uncounted_record(log, raw))
        {
            status = count_record(log, raw, *slot);
            *slot = log->anchor.next_slot;
            *torn = 0U;
        }
        else if ((*slot % log->slots_per_sector) == 0U)
        {
            /* A torn write in the first slot of a sector leaves no gap: the sector is erased. */
            status = prepare_sector(log, *slot / log->slots_per_sector);
            found = (status == STL_OK);
        }
        else if (stl_bytes_are(raw, ERASED, STL_RECORD_SIZE))
        {
            found = true;
        }
        else
        {
            *slot = slot_after(log, *slot);
            *torn += 1U;
        }
    }

    return status;
}

/**
 * @brief Writes one record into a blank slot and counts it.
 * @param log    Open log.
 * @param slot   Blank slot.
 * @param entry  Content.
 */
static stl_status_t write_slot(stl_log_t *log, uint32_t slot, const stl_entry_t *entry)
{
    stl_record_t record;
    uint8_t raw[STL_RECORD_SIZE];
    stl_status_t status;

    record.entry = *entry;
    record.sequence = log->anchor.count;
    record.change = log->anchor.change;
    if ((entry->event == STL_EVENT_CHANGE) || (entry->event == STL_EVENT_DAMAGE_ACCEPTED))
    {
        /* Both need an approval, and the number keeps that approval from working twice. */
        record.change += 1U;
    }
    stl_bytes_copy(record.previous, log->anchor.head, STL_DIGEST_SIZE);

    read_clock(log, &record.time, &record.clock);

    stl_format_put_record(&record, raw);
    stl_format_seal(log->anchor.key, raw, &raw[STL_RECORD_TAG_OFFSET]);

    status = program_slot(log, slot, raw);
    if (status == STL_OK)
    {
        status = count_record(log, raw, slot);
    }

    return status;
}

/**
 * @brief Completes what a power failure has left behind and finds a blank slot.
 * @param log   Open log.
 * @param slot  Receives the blank slot.
 */
static stl_status_t settle(stl_log_t *log, uint32_t *slot)
{
    stl_entry_t entry;
    uint32_t torn = 0U;
    stl_status_t status = find_blank_slot(log, slot, &torn);

    /* One pass is enough after a power failure. More are needed only if somebody has written
     * into the blank part of the flash. */
    while ((status == STL_OK) && (torn > 0U))
    {
        entry.event = STL_EVENT_TORN;
        entry.outcome = STL_OUTCOME_DONE;
        entry.repeat = 1U;
        entry.actor = 0U;
        entry.object = 0U;
        stl_bytes_fill(entry.before, 0U, STL_VALUE_SIZE);
        stl_bytes_fill(entry.after, 0U, STL_VALUE_SIZE);
        stl_bytes_put_u32(&entry.before[0], log->anchor.next_slot);
        stl_bytes_put_u32(&entry.before[4], torn);

        status = write_slot(log, *slot, &entry);
        if (status == STL_OK)
        {
            status = find_blank_slot(log, slot, &torn);
        }
    }

    return status;
}

stl_status_t stl_log_settle(stl_log_t *log)
{
    uint32_t slot = 0U;
    const stl_status_t status = settle(log, &slot);

    /* A full log can still be read and released. Only the next entry has no room. */
    return (status == STL_E_FULL) ? STL_OK : status;
}

/**
 * @brief Free slots that have to remain for an event to be recorded.
 *
 * Records the library writes about its own work may use the reserve. Approved changes may
 * not. Everything that somebody can cause without an approval stops at the last quarter, so
 * that it cannot block approved changes. The note of a torn write does not come here, see
 * settle().
 */
static uint32_t required_free_slots(const stl_log_t *log, uint8_t event)
{
    const uint32_t quarter = log->slot_count / 4U;
    const uint32_t reserve = log->config.reserved_slots;
    uint32_t required;

    switch (event)
    {
        case STL_EVENT_CHANGE_FAILED:
        case STL_EVENT_CHANGE_FINISHED:
        case STL_EVENT_CARRIED:
        case STL_EVENT_RELEASED:
        case STL_EVENT_DAMAGE_ACCEPTED:
            required = 1U;
            break;
        case STL_EVENT_BASELINE:
        case STL_EVENT_CHANGE:
            required = reserve + 1U;
            break;
        default:
            required = (quarter > reserve) ? (quarter + 1U) : (reserve + 1U);
            break;
    }

    return required;
}

stl_status_t stl_log_write(stl_log_t *log, const stl_entry_t *entry)
{
    uint32_t slot = 0U;
    stl_status_t status = settle(log, &slot);

    if (status == STL_OK)
    {
        if ((stl_log_free_slots(log) < required_free_slots(log, entry->event)) ||
            (log->anchor.count == UINT32_MAX) || (log->anchor.change == UINT32_MAX))
        {
            status = STL_E_FULL;
        }
        else
        {
            status = write_slot(log, slot, entry);
        }
    }

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Reading                                                                               */
/* ------------------------------------------------------------------------------------- */

/*
 * All functions that read records walk from the newest one back to the base. The anchor holds
 * the digest of the newest record, and every record holds the digest of the one before it. A
 * slot counts only if its digest is the expected one. The number or the mark in a slot proves
 * nothing: a torn write can leave the first half of a record in perfect order.
 */

/* Position of a walk. */
typedef struct
{
    uint32_t slot;                     /* Slot of the record that was found last. */
    uint32_t left;                     /* Slots between that one and the start of the walk. */
    uint8_t expected[STL_DIGEST_SIZE]; /* Digest of the next older record. */
} walk_t;

/** @brief Starts a walk at the newest record. */
static void walk_start(const stl_log_t *log, walk_t *walk)
{
    walk->slot = log->anchor.next_slot;
    walk->left = slots_since(log, log->anchor.base_slot);
    stl_bytes_copy(walk->expected, log->anchor.head, STL_DIGEST_SIZE);
}

/**
 * @brief Finds the next older record.
 * @param log      Open log.
 * @param walk     Position, updated.
 * @param record   Receives the record.
 * @param skipped  Receives the number of slots after the record that are not part of the chain.
 * @return STL_OK, STL_E_PORT, or STL_E_NOT_FOUND if no slot up to the base has the digest.
 */
static stl_status_t walk_back(const stl_log_t *log, walk_t *walk, stl_record_t *record,
                              uint32_t *skipped)
{
    uint8_t raw[STL_RECORD_SIZE];
    uint8_t digest[STL_DIGEST_SIZE];
    stl_status_t status = STL_OK;
    bool found = false;

    *skipped = 0U;
    while ((status == STL_OK) && (!found) && (walk->left > 0U))
    {
        walk->slot = slot_before(log, walk->slot);
        walk->left--;
        status = read_slot(log, walk->slot, raw);
        if (status == STL_OK)
        {
            stl_sha256(raw, STL_RECORD_SIZE, digest);
            if (stl_bytes_equal(digest, walk->expected, STL_DIGEST_SIZE))
            {
                found = stl_format_get_record(raw, record);
                stl_bytes_copy(walk->expected, record->previous, STL_DIGEST_SIZE);
            }
            else
            {
                *skipped += 1U;
            }
        }
    }

    if ((status == STL_OK) && (!found))
    {
        status = STL_E_NOT_FOUND;
    }

    return status;
}

/** @brief True if the record holds a value that was approved for the object. */
static bool holds_approved_value(const stl_record_t *record)
{
    return (record->entry.event == STL_EVENT_BASELINE) ||
           (record->entry.event == STL_EVENT_CHANGE) || (record->entry.event == STL_EVENT_CARRIED);
}

stl_status_t stl_log_find_last(const stl_log_t *log, uint32_t object, bool approved,
                               stl_record_t *record)
{
    walk_t walk;
    uint32_t skipped = 0U;
    stl_status_t status = STL_OK;
    bool found = false;

    walk_start(log, &walk);
    while ((status == STL_OK) && (!found))
    {
        status = walk_back(log, &walk, record, &skipped);
        if (status == STL_OK)
        {
            found =
                (record->entry.object == object) && ((!approved) || holds_approved_value(record));
        }
    }

    return status;
}

stl_status_t stl_log_read(const stl_log_t *log, uint32_t age, stl_record_t *record)
{
    walk_t walk;
    uint32_t skipped = 0U;
    uint32_t steps = 0U;
    stl_status_t status = STL_E_ARGUMENT;

    if ((log != NULL) && (record != NULL))
    {
        if (log->is_open)
        {
            status = STL_E_NOT_FOUND;
            if (age < (log->anchor.count - log->anchor.base_sequence))
            {
                status = STL_OK;
                walk_start(log, &walk);
                while ((status == STL_OK) && (steps <= age))
                {
                    status = walk_back(log, &walk, record, &skipped);
                    steps++;
                }
                if (status == STL_E_NOT_FOUND)
                {
                    /* The anchor counts this record, but the chain does not reach it. */
                    status = STL_E_TAMPERED;
                }
            }
        }
    }

    return status;
}

stl_status_t stl_log_check(const stl_log_t *log)
{
    walk_t walk;
    stl_record_t record;
    uint8_t genesis[STL_DIGEST_SIZE];
    stl_status_t status = STL_E_ARGUMENT;
    uint32_t sequence;
    uint32_t skipped = 0U;
    uint32_t gap_slot = 0U;
    uint32_t gap_size = 0U;

    if (log != NULL)
    {
        if (log->is_open)
        {
            status = STL_OK;
            sequence = log->anchor.count;
            walk_start(log, &walk);

            while ((status == STL_OK) && (walk.left > 0U))
            {
                status = walk_back(log, &walk, &record, &skipped);
                if (status == STL_OK)
                {
                    /* Slots without a record need the note of the record that follows them. */
                    const bool explained =
                        (skipped == gap_size) &&
                        ((gap_size == 0U) || (gap_slot == slot_after(log, walk.slot)));

                    sequence--;
                    if ((!explained) || (record.sequence != sequence))
                    {
                        status = STL_E_TAMPERED;
                    }

                    gap_size = 0U;
                    if (record.entry.event == STL_EVENT_TORN)
                    {
                        gap_slot = stl_bytes_get_u32(&record.entry.before[0]);
                        gap_size = stl_bytes_get_u32(&record.entry.before[4]);
                    }
                }
                else if (status == STL_E_NOT_FOUND)
                {
                    status = STL_E_TAMPERED;
                }
                else
                {
                    /* The flash cannot be read. */
                }
            }

            if (status == STL_OK)
            {
                if (sequence != log->anchor.base_sequence)
                {
                    status = STL_E_TAMPERED;
                }
                else if (sequence == 0U)
                {
                    /* The chain of a complete log ends at the identity of the device. */
                    stl_format_genesis(log->config.device_id, genesis);
                    if (!stl_bytes_equal(walk.expected, genesis, STL_DIGEST_SIZE))
                    {
                        status = STL_E_TAMPERED;
                    }
                }
                else
                {
                    /* The records before the base are released or known to be damaged. */
                }
            }
        }
    }

    return status;
}

uint32_t stl_log_free_slots(const stl_log_t *log)
{
    uint32_t slots = 0U;

    if (log != NULL)
    {
        if (log->is_open)
        {
            slots = log->slot_count - slots_since(log, log->anchor.first_slot);
        }
    }

    return slots;
}

/* ------------------------------------------------------------------------------------- */
/* Release                                                                               */
/* ------------------------------------------------------------------------------------- */

/**
 * @brief Finds the end of the oldest sector and the newest time that its records can have.
 *
 * What counts is the first record behind the oldest sector that has a trusted time, and every
 * trusted time before it. The highest of them is the result. A clock that was set back in
 * between can thus delay a release, but not bring it forward.
 *
 * After stl_guard_accept_damage(), the records before the base prove nothing and are not
 * looked at. The damaged part is kept as if it were as new as the base.
 *
 * @param log      Open log.
 * @param release  Receives the end of the sector.
 * @param newest   Receives the time.
 * @return STL_OK, STL_E_NOT_DUE if no such record exists, or STL_E_PORT.
 */
static stl_status_t find_release(const stl_log_t *log, release_t *release, uint64_t *newest)
{
    walk_t walk;
    stl_record_t record;
    uint32_t skipped = 0U;
    stl_status_t status = STL_OK;
    bool has_time = false;

    *newest = 0U;
    release->last = 0U;
    walk_start(log, &walk);
    while (status == STL_OK)
    {
        status = walk_back(log, &walk, &record, &skipped);
        if (status == STL_OK)
        {
            const uint32_t distance =
                ((walk.slot + log->slot_count) - log->anchor.first_slot) % log->slot_count;
            const bool is_synced = (record.clock == STL_CLOCK_SYNCED);

            if (distance >= log->slots_per_sector)
            {
                /* Each older record replaces the newer one. The last one stays. */
                release->last = record.sequence - 1U;
                stl_bytes_copy(release->link, record.previous, STL_DIGEST_SIZE);
                if (is_synced)
                {
                    *newest = record.time;
                    has_time = true;
                }
            }
            else if (is_synced && (record.time > *newest))
            {
                *newest = record.time;
            }
            else
            {
                /* The record is older than the time that is already known. */
            }
        }
    }

    if (status == STL_E_NOT_FOUND)
    {
        /* A time was found behind the oldest sector, so the end of that sector is known too. */
        status = has_time ? STL_OK : STL_E_NOT_DUE;
    }

    return status;
}

/** @brief Same as stl_log_release_due(), with the digest that the release record needs. */
static stl_status_t release_due(const stl_log_t *log, release_t *release)
{
    uint64_t newest = 0U;
    uint64_t now = 0U;
    uint8_t clock = STL_CLOCK_NONE;
    stl_status_t status = find_release(log, release, &newest);

    if (status == STL_OK)
    {
        read_clock(log, &now, &clock);
        if ((clock != STL_CLOCK_SYNCED) || (now < newest))
        {
            status = STL_E_NOT_DUE;
        }
        else if ((now - newest) < log->config.retention)
        {
            status = STL_E_NOT_DUE;
        }
        else
        {
            /* All records of the oldest sector have been kept long enough. */
        }
    }

    return status;
}

stl_status_t stl_log_release_due(const stl_log_t *log, uint32_t *last)
{
    release_t release;
    stl_status_t status = STL_E_ARGUMENT;

    if ((log != NULL) && (last != NULL))
    {
        if (log->is_open)
        {
            status = release_due(log, &release);
            if (status == STL_OK)
            {
                *last = release.last;
            }
        }
    }

    return status;
}

stl_status_t stl_log_release(stl_log_t *log)
{
    stl_entry_t entry;
    release_t release;
    stl_status_t status = release_due(log, &release);

    if (status == STL_OK)
    {
        entry.event = STL_EVENT_RELEASED;
        entry.outcome = STL_OUTCOME_DONE;
        entry.repeat = 1U;
        entry.actor = 0U;
        entry.object = 0U;
        stl_bytes_fill(entry.before, 0U, STL_VALUE_SIZE);
        stl_bytes_put_u32(&entry.before[0], log->anchor.first_sequence);
        stl_bytes_put_u32(&entry.before[4], release.last);
        stl_bytes_copy(entry.after, release.link, STL_DIGEST_SIZE);
        status = stl_log_write(log, &entry);
    }

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Opening and closing                                                                   */
/* ------------------------------------------------------------------------------------- */

/** @brief True if all functions of the port are present. */
static bool is_port_complete(const stl_port_t *port)
{
    return (port->flash_read != NULL) && (port->flash_program != NULL) &&
           (port->flash_erase != NULL) && (port->anchor_load != NULL) &&
           (port->anchor_store != NULL) && (port->clock_read != NULL);
}

/** @brief True if the layout holds a log and all addresses fit into 32 bits. */
static bool is_config_valid(const stl_config_t *config)
{
    bool valid = false;

    if ((config->sector_size >= STL_RECORD_SIZE) && (config->sector_count >= 2U) &&
        (config->reserved_slots >= STL_RESERVED_SLOTS_MIN))
    {
        if (config->sector_count <= (UINT32_MAX / config->sector_size))
        {
            const uint32_t slots = (config->sector_size / STL_RECORD_SIZE) * config->sector_count;

            valid = (slots >= STL_SLOT_COUNT_MIN) && (config->reserved_slots < (slots / 2U));
        }
    }

    return valid;
}

/**
 * @brief Checks the arguments of stl_log_create() and stl_log_open() and fills in the layout.
 * @return True if the log can be used with these arguments.
 */
static bool prepare_log(stl_log_t *log, const stl_port_t *port, const stl_config_t *config)
{
    bool valid = false;

    if (log != NULL)
    {
        /* The structure may come from the stack with arbitrary content. */
        log->is_open = false;
    }

    if ((log != NULL) && (port != NULL) && (config != NULL))
    {
        if (is_port_complete(port) && is_config_valid(config))
        {
            log->port = port;
            log->config = *config;
            log->slots_per_sector = config->sector_size / STL_RECORD_SIZE;
            log->slot_count = log->slots_per_sector * config->sector_count;
            valid = true;
        }
    }

    return valid;
}

/** @brief True if the positions in the anchor are possible for this layout. */
static bool is_anchor_plausible(const stl_log_t *log)
{
    const stl_anchor_t *const anchor = &log->anchor;

    return (anchor->next_slot < log->slot_count) && (anchor->first_slot < log->slot_count) &&
           (anchor->base_slot < log->slot_count) &&
           ((anchor->first_slot % log->slots_per_sector) == 0U) &&
           (anchor->first_sequence <= anchor->base_sequence) &&
           (anchor->base_sequence <= anchor->count);
}

/** @brief Compares the newest record with the digest in the anchor. */
static stl_status_t check_newest(const stl_log_t *log)
{
    uint8_t raw[STL_RECORD_SIZE];
    uint8_t digest[STL_DIGEST_SIZE];
    stl_status_t status = STL_OK;

    if (log->anchor.count > 0U)
    {
        status = read_slot(log, slot_before(log, log->anchor.next_slot), raw);
        if (status == STL_OK)
        {
            stl_sha256(raw, STL_RECORD_SIZE, digest);
            if (!stl_bytes_equal(digest, log->anchor.head, STL_DIGEST_SIZE))
            {
                status = STL_E_TAMPERED;
            }
        }
    }

    return status;
}

stl_status_t stl_log_create(stl_log_t *log, const stl_port_t *port, const stl_config_t *config,
                            const uint8_t key[STL_KEY_SIZE])
{
    uint8_t raw[STL_ANCHOR_SIZE];
    stl_status_t status = STL_E_ARGUMENT;
    uint32_t sector = 0U;

    if ((key != NULL) && prepare_log(log, port, config))
    {
        /* A key of equal bytes means that the key memory of the device was never written. */
        if (!stl_bytes_are(key, key[0], STL_KEY_SIZE))
        {
            status = port->anchor_load(port->context, raw, STL_ANCHOR_SIZE);
            stl_bytes_wipe(raw, STL_ANCHOR_SIZE);
            if (status == STL_OK)
            {
                status = STL_E_DENIED;
            }
            else if (status == STL_E_NOT_FOUND)
            {
                status = STL_OK;
            }
            else
            {
                status = STL_E_PORT;
            }
        }

        while ((status == STL_OK) && (sector < config->sector_count))
        {
            status = erase_sector(port, sector);
            sector++;
        }

        if (status == STL_OK)
        {
            log->anchor.count = 0U;
            log->anchor.next_slot = 0U;
            log->anchor.first_sequence = 0U;
            log->anchor.first_slot = 0U;
            log->anchor.base_sequence = 0U;
            log->anchor.base_slot = 0U;
            log->anchor.change = 0U;
            log->anchor.open_change = 0U;
            stl_bytes_copy(log->anchor.key, key, STL_KEY_SIZE);
            stl_format_genesis(config->device_id, log->anchor.head);
            status = store_anchor(port, &log->anchor);
            wipe_anchor(&log->anchor);
        }
    }

    return status;
}

stl_status_t stl_log_open(stl_log_t *log, const stl_port_t *port, const stl_config_t *config)
{
    uint8_t raw[STL_ANCHOR_SIZE];
    stl_status_t status = STL_E_ARGUMENT;

    if (prepare_log(log, port, config))
    {
        status = port->anchor_load(port->context, raw, STL_ANCHOR_SIZE);
        if (status == STL_OK)
        {
            const bool intact = stl_format_get_anchor(raw, &log->anchor);

            if (intact && is_anchor_plausible(log))
            {
                log->is_open = true;
            }
            else
            {
                wipe_anchor(&log->anchor);
                status = STL_E_TAMPERED;
            }
        }
        else if (status != STL_E_NOT_FOUND)
        {
            status = STL_E_PORT;
        }
        else
        {
            /* No log exists. The caller learns that from the status. */
        }
        stl_bytes_wipe(raw, STL_ANCHOR_SIZE);

        if (log->is_open)
        {
            const stl_status_t newest = check_newest(log);

            status = stl_log_settle(log);
            if (newest != STL_OK)
            {
                status = newest;
            }
            if ((status != STL_OK) && (status != STL_E_TAMPERED))
            {
                stl_log_close(log);
            }
        }
    }

    return status;
}

stl_status_t stl_log_append(stl_log_t *log, const stl_entry_t *entry)
{
    stl_status_t status = STL_E_ARGUMENT;

    if ((log != NULL) && (entry != NULL))
    {
        if (log->is_open && (entry->event >= STL_EVENT_APPLICATION))
        {
            status = stl_log_write(log, entry);
        }
    }

    return status;
}

stl_status_t stl_log_statement(const stl_log_t *log, const uint8_t nonce[STL_NONCE_SIZE],
                               uint8_t statement[STL_STATEMENT_SIZE])
{
    stl_status_t status = STL_E_ARGUMENT;

    if ((log != NULL) && (nonce != NULL) && (statement != NULL))
    {
        if (log->is_open)
        {
            stl_format_put_statement(&log->anchor, log->config.device_id, nonce, statement);
            status = STL_OK;
        }
    }

    return status;
}

void stl_log_close(stl_log_t *log)
{
    if (log != NULL)
    {
        wipe_anchor(&log->anchor);
        log->is_open = false;
    }
}
