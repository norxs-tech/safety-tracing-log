/**
 * @file      stl_log.h
 * @brief     Tracing log in flash whose records cannot be altered without a trace.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * Every record holds the digest of the previous one and a tag that is calculated with a key
 * for this record only. The key is replaced after each record. Whoever takes over the device
 * finds the key of the next record, not those of the records that exist.
 *
 * The functions are not reentrant. The caller makes all calls for one log one after the other.
 */

#ifndef STL_LOG_H
#define STL_LOG_H

#include "stl/stl_port.h"

/** Layout of the flash area and rules for the log. The values must never change in the field. */
typedef struct
{
    uint32_t sector_size;                  /**< Bytes that one erase clears. */
    uint32_t sector_count;                 /**< Number of sectors, two or more. */
    uint32_t reserved_slots;               /**< At least STL_RESERVED_SLOTS_MIN. */
    uint64_t retention;                    /**< Seconds a record has to be kept. */
    uint8_t device_id[STL_DEVICE_ID_SIZE]; /**< Identity of the device. */
} stl_config_t;

/** Position of the log. It lives in the secure storage. */
typedef struct
{
    uint32_t count;                /**< Number of the next record. */
    uint32_t next_slot;            /**< Slot of the next record. */
    uint32_t first_sequence;       /**< Oldest record that has to be kept. */
    uint32_t first_slot;           /**< Slot where the kept records start. */
    uint32_t base_sequence;        /**< First record that counts, see stl_guard_accept_damage(). */
    uint32_t base_slot;            /**< Slot of that record. */
    uint32_t change;               /**< Number of approved changes. */
    uint32_t open_change;          /**< Change that has not reached its object yet, or zero. */
    uint8_t key[STL_KEY_SIZE];     /**< Key of the next record. */
    uint8_t head[STL_DIGEST_SIZE]; /**< Digest of the newest record. */
} stl_anchor_t;

/** A log. The members are private to the library. */
typedef struct
{
    const stl_port_t *port;    /**< Access to the hardware. */
    stl_config_t config;       /**< Copy of the configuration. */
    stl_anchor_t anchor;       /**< Copy of the anchor. */
    uint32_t slots_per_sector; /**< Records that fit into one sector. */
    uint32_t slot_count;       /**< Records that fit into the area. */
    bool is_open;              /**< Set by a successful stl_log_open(). */
} stl_log_t;

/**
 * @brief Creates the log of a new device. Belongs into production, not into the field.
 *
 * The function refuses to run when the secure storage already holds an anchor. An existing
 * log can therefore not be replaced by an empty one through this interface.
 *
 * @param log     Log to initialize. It is closed afterwards; call stl_log_open().
 * @param port    Access to the hardware.
 * @param config  Layout and rules.
 * @param key     Device key. The manufacturer keeps a copy to verify the log later. No copy may stay
 *                in the device: all keys of the log can be derived from it.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT, or STL_E_DENIED if a log exists.
 */
stl_status_t stl_log_create(stl_log_t *log, const stl_port_t *port, const stl_config_t *config,
                            const uint8_t key[STL_KEY_SIZE]);

/**
 * @brief Opens the log and completes a write that a power failure has interrupted.
 *
 * The function compares the newest record with the anchor. For all records, call
 * stl_log_check().
 *
 * @param log     Log to initialize.
 * @param port    Access to the hardware.
 * @param config  Same values as in stl_log_create().
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT, STL_E_NOT_FOUND if no log exists, or
 *         STL_E_TAMPERED. With STL_E_TAMPERED the log is open if the anchor is intact, so that
 *         further interventions are still recorded.
 */
stl_status_t stl_log_open(stl_log_t *log, const stl_port_t *port, const stl_config_t *config);

/**
 * @brief Compares all records with the anchor.
 *
 * The time grows with the number of records. An altered, exchanged, missing or added record
 * is found, and so is an older copy of the flash.
 *
 * @param log  Open log.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT or STL_E_TAMPERED.
 */
stl_status_t stl_log_check(const stl_log_t *log);

/**
 * @brief Records an event of the application, for example a new setting of the clock.
 *
 * If the function fails, the entry may still turn up in the log: the record can be complete
 * in flash when storing the anchor fails.
 *
 * @param log    Open log.
 * @param entry  Content. The event has to be STL_EVENT_APPLICATION or higher.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT, or STL_E_FULL when only the last quarter of the
 *         log is free. That quarter is kept for approved changes.
 */
stl_status_t stl_log_append(stl_log_t *log, const stl_entry_t *entry);

/**
 * @brief Reads one record by its position counted from the newest.
 * @param log     Open log.
 * @param age     Zero for the newest record.
 * @param record  Receives the record.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT, STL_E_NOT_FOUND if there is no such record, or
 *         STL_E_TAMPERED if damage lies between the newest record and this one.
 */
stl_status_t stl_log_read(const stl_log_t *log, uint32_t age, stl_record_t *record);

/**
 * @brief Number of free slots.
 * @param log  Open log.
 * @return Free slots, zero for a closed log.
 */
uint32_t stl_log_free_slots(const stl_log_t *log);

/**
 * @brief Tells whether the records of the oldest sector may be erased.
 *
 * All of them have to be older than the retention time. A record without a trusted time takes
 * the time of the next record that has one, because it cannot be newer than that.
 *
 * @param log   Open log.
 * @param last  Receives the number of the last record that would be released.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_PORT, or STL_E_NOT_DUE.
 */
stl_status_t stl_log_release_due(const stl_log_t *log, uint32_t *last);

/**
 * @brief Seals a statement about the current end of the log.
 *
 * Without it, a reader of the flash cannot tell whether the newest records were cut off. The
 * nonce shows that the statement was made for this reader and is not a copy.
 *
 * @param log        Open log.
 * @param nonce      Random number chosen by the reader.
 * @param statement  Receives the statement.
 * @return STL_OK or STL_E_ARGUMENT.
 */
stl_status_t stl_log_statement(const stl_log_t *log, const uint8_t nonce[STL_NONCE_SIZE],
                               uint8_t statement[STL_STATEMENT_SIZE]);

/**
 * @brief Closes the log and wipes the key from memory.
 * @param log  Log to close. A null pointer is ignored.
 */
void stl_log_close(stl_log_t *log);

#endif /* STL_LOG_H */
