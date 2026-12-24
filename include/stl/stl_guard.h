/**
 * @file      stl_guard.h
 * @brief     Lets safety parameters and safety software change only with approval and record.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The guard writes the record first and applies the change afterwards. A change without a
 * record is therefore not possible through this interface. A change made behind its back is
 * found at the next start.
 */

#ifndef STL_GUARD_H
#define STL_GUARD_H

#include "stl/stl_log.h"

/** Object number that stands for the log itself. */
#define STL_OBJECT_LOG (0xFFFFFFFFU)

/** Kinds of object. */
typedef enum
{
    STL_KIND_NUMBER = 0, /**< Signed 32-bit number with limits. */
    STL_KIND_DIGEST      /**< Digest of a software image or a block of data. */
} stl_kind_t;

/** Description of one guarded object. */
typedef struct
{
    uint32_t id;     /**< Number of the object, unique, not STL_OBJECT_LOG. */
    stl_kind_t kind; /**< Meaning of the value. */
    int32_t minimum; /**< Smallest permitted number. Not used for a digest. */
    int32_t maximum; /**< Largest permitted number. Not used for a digest. */
} stl_object_t;

/** A request for a change. */
typedef struct
{
    uint32_t actor;                /**< Who approves the change. */
    uint32_t object;               /**< Object to change. */
    uint8_t value[STL_VALUE_SIZE]; /**< New value. */
    const uint8_t *proof;          /**< Signature or tag over the message, see below. */
    uint32_t proof_length;         /**< Number of bytes of the proof. */
} stl_request_t;

/** Functions that the integrator supplies for the guard. */
typedef struct
{
    /** @brief Reads the value of an object as it is in use, not a cached copy. */
    stl_status_t (*object_read)(void *context, uint32_t object, uint8_t value[STL_VALUE_SIZE]);

    /**
     * @brief Stores the value of an object.
     *
     * After a power failure the object has to hold the old or the new value. Any other value
     * is treated as an intervention.
     */
    stl_status_t (*object_write)(void *context, uint32_t object,
                                 const uint8_t value[STL_VALUE_SIZE]);

    /** @brief True while a change cannot endanger anybody, for example at standstill. */
    bool (*change_permitted)(void *context);

    /**
     * @brief Verifies that a person has approved a message.
     * @param context       Value of @ref stl_guard_port_t::context.
     * @param actor         Person whose key applies.
     * @param message       Message of STL_MESSAGE_SIZE bytes, see stl_guard_message().
     * @param proof         Signature or tag.
     * @param proof_length  Number of bytes of the proof.
     * @return True only if the proof is valid and the person may approve the change.
     */
    bool (*approval_valid)(void *context, uint32_t actor, const uint8_t message[STL_MESSAGE_SIZE],
                           const uint8_t *proof, uint32_t proof_length);

    /** Passed to every function above. */
    void *context;
} stl_guard_port_t;

/** State of a guard. */
typedef enum
{
    STL_GUARD_STOPPED = 0, /**< stl_guard_start() has not run or could not finish. */
    STL_GUARD_READY,       /**< All objects have their approved values. */
    STL_GUARD_REPAIR       /**< Changes are possible, but the machine must not run. */
} stl_guard_state_t;

/** A guard. The members are private to the library. */
typedef struct
{
    stl_log_t *log;               /**< Open log. */
    const stl_guard_port_t *port; /**< Access to the objects. */
    const stl_object_t *objects;  /**< Table of the objects. */
    uint32_t object_count;        /**< Entries of the table. */
    uint32_t rejected;            /**< Refused requests since start. */
    stl_guard_state_t state;      /**< See stl_guard_state_t. */
} stl_guard_t;

/**
 * @brief Connects a guard with a log and a table of objects.
 * @param guard         Guard to initialise.
 * @param log           Open log.
 * @param port          Access to the objects.
 * @param objects       Table, has to stay valid.
 * @param object_count  Entries of the table, one or more.
 * @return STL_OK or STL_E_ARGUMENT. The reserve of the log has to be at least object_count
 *         plus STL_RESERVED_SLOTS_MIN.
 */
stl_status_t stl_guard_init(stl_guard_t *guard, stl_log_t *log, const stl_guard_port_t *port,
                            const stl_object_t *objects, uint32_t object_count);

/**
 * @brief Records the first values of all objects. Belongs into production.
 *
 * The function records objects without a value only. It is refused once the start of the log is
 * gone, either by a release or by stl_guard_accept_damage(). An object without a value then
 * needs an approved change.
 *
 * @param guard  Initialised guard.
 * @param actor  Person who commissions the device.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_DENIED, STL_E_FULL, STL_E_TAMPERED or STL_E_PORT.
 */
stl_status_t stl_guard_commission(stl_guard_t *guard, uint32_t actor);

/**
 * @brief Checks the log and compares every object with its last approved value.
 *
 * Call this function at every start. The machine may run only if the result is STL_OK.
 * If a power failure has interrupted the newest change, the function finishes it. Any other
 * deviation is recorded, also if the object holds a value that was approved before.
 *
 * @param guard  Initialised guard.
 * @return STL_OK, STL_E_TAMPERED, STL_E_MISMATCH, STL_E_NOT_COMMISSIONED, STL_E_PORT or
 *         STL_E_ARGUMENT.
 */
stl_status_t stl_guard_start(stl_guard_t *guard);

/**
 * @brief Builds the message that the approval of a change has to cover.
 *
 * It names the device, the number of the change, the person, the object, the present and the
 * new value. The number grows with every change, so an approval works once.
 *
 * @param guard    Initialised guard.
 * @param actor    Person who approves.
 * @param object   Object to change, or STL_OBJECT_LOG for stl_guard_accept_damage().
 * @param value    New value. Not used for STL_OBJECT_LOG and may then be null.
 * @param message  Receives the message.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_NOT_FOUND or STL_E_PORT.
 */
stl_status_t stl_guard_message(const stl_guard_t *guard, uint32_t actor, uint32_t object,
                               const uint8_t *value, uint8_t message[STL_MESSAGE_SIZE]);

/**
 * @brief Changes an object.
 *
 * A refused request is recorded as well. Of a series of refused requests, the first, second,
 * fourth, eighth and so on are recorded, each with the count so far. Somebody who sends
 * requests without end fills the log with one record per doubling.
 *
 * In the state STL_GUARD_REPAIR, a change brings an object back to an approved value. Call
 * stl_guard_start() afterwards; the machine may run once that function returns STL_OK. Call it
 * as well when this function has returned STL_E_PORT.
 *
 * @param guard    Guard after stl_guard_start().
 * @param request  Request with its proof.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_NOT_FOUND, STL_E_DENIED, STL_E_RANGE,
 *         STL_E_UNSAFE_STATE, STL_E_FULL or STL_E_PORT.
 */
stl_status_t stl_guard_change(stl_guard_t *guard, const stl_request_t *request);

/**
 * @brief Restarts a damaged log with the approval of a person.
 *
 * The damaged records stay in flash until their retention time is over. Afterwards every
 * object needs an approved change before stl_guard_start() returns STL_OK, because its value
 * cannot be derived from the log any more. The machine is not released before
 * stl_guard_start() has run again, whatever this function returns.
 *
 * @param guard         Guard whose stl_guard_start() has returned STL_E_TAMPERED.
 * @param actor         Person who approves.
 * @param proof         Proof over the message for STL_OBJECT_LOG.
 * @param proof_length  Number of bytes of the proof.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_DENIED, STL_E_FULL or STL_E_PORT.
 */
stl_status_t stl_guard_accept_damage(stl_guard_t *guard, uint32_t actor, const uint8_t *proof,
                                     uint32_t proof_length);

/**
 * @brief Releases the oldest sector once its records have been kept long enough.
 *
 * Values that only the released records hold are recorded again before.
 *
 * @param guard  Guard in the state STL_GUARD_READY.
 * @return STL_OK, STL_E_ARGUMENT, STL_E_NOT_DUE, STL_E_FULL, STL_E_TAMPERED or STL_E_PORT.
 */
stl_status_t stl_guard_release(stl_guard_t *guard);

/**
 * @brief Converts a number into the value of an object.
 * @param number  Number.
 * @param value   Receives the value.
 */
void stl_value_from_number(int32_t number, uint8_t value[STL_VALUE_SIZE]);

/**
 * @brief Converts the value of an object into a number.
 * @param value   Value of an object of the kind STL_KIND_NUMBER.
 * @param number  Receives the number.
 * @return False if the value is not a number: the bytes after the fourth have to be zero.
 */
bool stl_value_to_number(const uint8_t value[STL_VALUE_SIZE], int32_t *number);

#endif /* STL_GUARD_H */
