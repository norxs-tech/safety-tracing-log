/**
 * @file      stl_types.h
 * @brief     Status codes, sizes and record fields shared by all modules.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#ifndef STL_TYPES_H
#define STL_TYPES_H

#include <stdbool.h>
#include <stdint.h>

/* --- Library version --------------------------------------------------------------- */

#define STL_VERSION_MAJOR (0U)
#define STL_VERSION_MINOR (1U)
#define STL_VERSION_PATCH (0U)

/* --- Sizes in bytes ---------------------------------------------------------------- */

#define STL_DIGEST_SIZE    (32U)  /**< SHA-256 digest and HMAC-SHA-256 tag. */
#define STL_KEY_SIZE       (32U)  /**< Device key and every key derived from it. */
#define STL_VALUE_SIZE     (32U)  /**< Value of a guarded object. */
#define STL_DEVICE_ID_SIZE (16U)  /**< Identity of the device that owns the log. */
#define STL_NONCE_SIZE     (32U)  /**< Random number chosen by the reader of a statement. */
#define STL_RECORD_SIZE    (160U) /**< One record in flash. */
#define STL_ANCHOR_SIZE    (136U) /**< Content of the secure storage. */
#define STL_STATEMENT_SIZE (136U) /**< Sealed statement about the state of the log. */
#define STL_MESSAGE_SIZE   (104U) /**< Message that an approval has to cover. */

/* --- Limits ------------------------------------------------------------------------ */

/** Slots that stay free for the records the library itself has to write. */
#define STL_RESERVED_SLOTS_MIN (8U)

/** Smallest log. Below this, reserve and rejected requests leave no room for changes. */
#define STL_SLOT_COUNT_MIN (32U)

/** Five years in seconds, counted as 1827 days: any five years hold up to two leap days. */
#define STL_RETENTION_FIVE_YEARS ((uint64_t)157852800U)

/* --- Events ------------------------------------------------------------------------ */

/*
 * Events, outcomes and clock qualities are values of the flash format. They are plain
 * bytes and not enumerations, so that a value read from flash needs no conversion into an
 * enumeration type before it has been checked.
 */

#define STL_EVENT_BASELINE        ((uint8_t)1U)  /**< First value of an object. */
#define STL_EVENT_CHANGE          ((uint8_t)2U)  /**< Approved change, before it is applied. */
#define STL_EVENT_CHANGE_FAILED   ((uint8_t)3U)  /**< The approved value could not be stored. */
#define STL_EVENT_CHANGE_FINISHED ((uint8_t)4U)  /**< The start applied an interrupted change. */
#define STL_EVENT_REJECTED        ((uint8_t)5U)  /**< A request for a change was refused. */
#define STL_EVENT_MISMATCH        ((uint8_t)6U)  /**< An object differs from its approved value. */
#define STL_EVENT_CARRIED         ((uint8_t)7U)  /**< Value repeated before a release. */
#define STL_EVENT_RELEASED        ((uint8_t)8U)  /**< The oldest records may be erased. */
#define STL_EVENT_TORN            ((uint8_t)9U)  /**< Slots were lost to a power failure. */
#define STL_EVENT_DAMAGE_ACCEPTED ((uint8_t)10U) /**< A person approved the restart of a log. */

/** First event number that an application may use for entries of its own. */
#define STL_EVENT_APPLICATION ((uint8_t)64U)

/* --- Outcomes ---------------------------------------------------------------------- */

#define STL_OUTCOME_DONE           ((uint8_t)0U) /**< The action took place. */
#define STL_OUTCOME_UNKNOWN_OBJECT ((uint8_t)1U) /**< The object does not exist. */
#define STL_OUTCOME_NOT_APPROVED   ((uint8_t)2U) /**< The approval is missing or wrong. */
#define STL_OUTCOME_OUT_OF_RANGE   ((uint8_t)3U) /**< The value is outside its limits. */
#define STL_OUTCOME_UNSAFE_STATE   ((uint8_t)4U) /**< The machine was not in a state for changes. */
#define STL_OUTCOME_STORE_FAILED   ((uint8_t)5U) /**< Writing the object failed. */

/* --- Quality of a time stamp ------------------------------------------------------- */

#define STL_CLOCK_NONE   ((uint8_t)0U) /**< No clock. The time is zero. */
#define STL_CLOCK_UPTIME ((uint8_t)1U) /**< Seconds since start, no relation to a date. */
#define STL_CLOCK_SYNCED ((uint8_t)2U) /**< Seconds since 1970-01-01 UTC from a trusted source. */

/* --- Status ------------------------------------------------------------------------ */

/** Result of every function that can fail. */
typedef enum
{
    STL_OK = 0,             /**< The function did what it says. */
    STL_E_ARGUMENT,         /**< Null pointer, value out of range or call in the wrong state. */
    STL_E_PORT,             /**< A function of the port reported an error. */
    STL_E_NOT_FOUND,        /**< There is no such record, or no log exists yet. */
    STL_E_FULL,             /**< No slot is free for this kind of entry. */
    STL_E_TAMPERED,         /**< Flash or secure storage do not hold what was written. */
    STL_E_DENIED,           /**< The approval is missing or wrong. */
    STL_E_RANGE,            /**< The value is outside the limits of the object. */
    STL_E_UNSAFE_STATE,     /**< The machine is not in a state that permits a change. */
    STL_E_MISMATCH,         /**< An object differs from its last approved value. */
    STL_E_NOT_COMMISSIONED, /**< An object has no approved value yet. */
    STL_E_NOT_DUE           /**< The oldest records have to be kept for longer. */
} stl_status_t;

/* --- Records ----------------------------------------------------------------------- */

/** What the caller supplies for one entry. The library adds number, time and seals. */
typedef struct
{
    uint8_t event;                  /**< STL_EVENT_... */
    uint8_t outcome;                /**< STL_OUTCOME_... */
    uint16_t repeat;                /**< Number of equal events that this entry stands for. */
    uint32_t actor;                 /**< Who asked for it. Zero stands for the device. */
    uint32_t object;                /**< What it is about. */
    uint8_t before[STL_VALUE_SIZE]; /**< Value before the event. */
    uint8_t after[STL_VALUE_SIZE];  /**< Value after the event. */
} stl_entry_t;

/** One record as read from the log. */
typedef struct
{
    stl_entry_t entry;                 /**< Content supplied by the caller. */
    uint8_t clock;                     /**< STL_CLOCK_... */
    uint32_t sequence;                 /**< Number of the record, starts with zero. */
    uint32_t change;                   /**< Number of approved changes including this record. */
    uint64_t time;                     /**< Seconds, see @ref clock. */
    uint8_t previous[STL_DIGEST_SIZE]; /**< Digest of the previous record. */
} stl_record_t;

#endif /* STL_TYPES_H */
