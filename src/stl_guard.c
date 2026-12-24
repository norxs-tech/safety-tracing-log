/**
 * @file      stl_guard.c
 * @brief     Lets safety parameters and safety software change only with approval and record.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include "stl/stl_guard.h"

#include <stddef.h>

#include "stl_bytes.h"
#include "stl_log_internal.h"

/* Offsets in the message that an approval covers. */
#define MSG_MAGIC   (0U)
#define MSG_VERSION (4U)
#define MSG_DEVICE  (8U)
#define MSG_CHANGE  (24U)
#define MSG_ACTOR   (28U)
#define MSG_OBJECT  (32U)
#define MSG_BEFORE  (40U)
#define MSG_AFTER   (72U)

/* "TLCH" in the message. */
#define MAGIC_MESSAGE   (0x48434C54U)
#define MESSAGE_VERSION ((uint8_t)1U)

/* Largest value of the counter in a record. */
#define REPEAT_MAX (0xFFFFU)

/* Bytes of a value that hold a number. */
#define NUMBER_SIZE (4U)

/* ------------------------------------------------------------------------------------- */
/* Objects                                                                               */
/* ------------------------------------------------------------------------------------- */

/** @brief Finds the description of an object. Returns a null pointer if there is none. */
static const stl_object_t *find_object(const stl_guard_t *guard, uint32_t id)
{
    const stl_object_t *object = NULL;
    uint32_t i;

    for (i = 0U; i < guard->object_count; i++)
    {
        if (guard->objects[i].id == id)
        {
            object = &guard->objects[i];
        }
    }

    return object;
}

/** @brief True if the table has no duplicate, no reserved number and no empty range. */
static bool is_table_valid(const stl_object_t *objects, uint32_t object_count)
{
    bool valid = (object_count > 0U);
    uint32_t i;
    uint32_t other;

    for (i = 0U; i < object_count; i++)
    {
        if ((objects[i].id == STL_OBJECT_LOG) || (objects[i].minimum > objects[i].maximum) ||
            ((objects[i].kind != STL_KIND_NUMBER) && (objects[i].kind != STL_KIND_DIGEST)))
        {
            valid = false;
        }
        for (other = 0U; other < i; other++)
        {
            if (objects[other].id == objects[i].id)
            {
                valid = false;
            }
        }
    }

    return valid;
}

/** @brief True if all functions of the port are present. */
static bool is_guard_port_complete(const stl_guard_port_t *port)
{
    return (port->object_read != NULL) && (port->object_write != NULL) &&
           (port->change_permitted != NULL) && (port->approval_valid != NULL);
}

/** @brief True if an object may take a value. */
static bool is_value_permitted(const stl_object_t *object, const uint8_t value[STL_VALUE_SIZE])
{
    int32_t number = 0;
    bool permitted = true;

    if (object->kind == STL_KIND_NUMBER)
    {
        permitted = false;
        if (stl_value_to_number(value, &number))
        {
            permitted = (number >= object->minimum) && (number <= object->maximum);
        }
    }

    return permitted;
}

/** @brief Reads an object. Every error of the port becomes STL_E_PORT. */
static stl_status_t read_object(const stl_guard_t *guard, uint32_t object,
                                uint8_t value[STL_VALUE_SIZE])
{
    const stl_status_t status = guard->port->object_read(guard->port->context, object, value);

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/** @brief Stores an object and reads it back. */
static stl_status_t write_object(const stl_guard_t *guard, uint32_t object,
                                 const uint8_t value[STL_VALUE_SIZE])
{
    uint8_t copy[STL_VALUE_SIZE];
    stl_status_t status = guard->port->object_write(guard->port->context, object, value);

    if (status == STL_OK)
    {
        status = read_object(guard, object, copy);
    }
    if (status == STL_OK)
    {
        if (!stl_bytes_equal(value, copy, STL_VALUE_SIZE))
        {
            status = STL_E_PORT;
        }
    }

    return (status == STL_OK) ? STL_OK : STL_E_PORT;
}

/* ------------------------------------------------------------------------------------- */
/* Entries                                                                               */
/* ------------------------------------------------------------------------------------- */

/** @brief Writes an entry about an object. */
static stl_status_t record_event(const stl_guard_t *guard, uint8_t event, uint32_t actor,
                                 uint32_t object, const uint8_t before[STL_VALUE_SIZE],
                                 const uint8_t after[STL_VALUE_SIZE])
{
    stl_entry_t entry;

    entry.event = event;
    entry.outcome =
        (event == STL_EVENT_CHANGE_FAILED) ? STL_OUTCOME_STORE_FAILED : STL_OUTCOME_DONE;
    entry.repeat = 1U;
    entry.actor = actor;
    entry.object = object;
    stl_bytes_copy(entry.before, before, STL_VALUE_SIZE);
    stl_bytes_copy(entry.after, after, STL_VALUE_SIZE);

    /* False positive: "guard" points to a constant guard, but "log" in it does not point to a
     * constant log. No qualifier is removed. */
    /* cppcheck-suppress misra-c2012-11.8 */
    return stl_log_write(guard->log, &entry);
}

/**
 * @brief Writes an entry about an object unless its newest record says the same.
 *
 * A device that is restarted again and again in the same condition writes one record, not one
 * per start. The object has at least one record, that of its approved value.
 *
 * @return STL_OK also if the log has no room for this event, STL_E_PORT on an error.
 */
static stl_status_t record_once(const stl_guard_t *guard, uint8_t event, uint32_t object,
                                const uint8_t before[STL_VALUE_SIZE],
                                const uint8_t after[STL_VALUE_SIZE])
{
    stl_record_t newest;
    stl_status_t status = stl_log_find_last(guard->log, object, false, &newest);
    bool is_known = false;

    if (status == STL_OK)
    {
        is_known = (newest.entry.event == event) &&
                   stl_bytes_equal(newest.entry.after, after, STL_VALUE_SIZE);
    }

    if ((status == STL_OK) && (!is_known))
    {
        status = record_event(guard, event, 0U, object, before, after);
        if (status == STL_E_FULL)
        {
            status = STL_OK;
        }
    }

    return status;
}

/** @brief True for 1, 2, 4, 8 and so on. The value must not be zero. */
static bool is_power_of_two(uint32_t value)
{
    return ((value & (value - 1U)) == 0U);
}

/**
 * @brief Counts a refused request and records it if its count is a power of two.
 *
 * @param guard    Guard.
 * @param outcome  Reason of the refusal.
 * @param actor    Person that the request names. Nothing proves it.
 * @param object   Object that the request names.
 * @param before   Present value.
 * @param after    Requested value.
 */
static stl_status_t record_rejection(stl_guard_t *guard, uint8_t outcome, uint32_t actor,
                                     uint32_t object, const uint8_t before[STL_VALUE_SIZE],
                                     const uint8_t after[STL_VALUE_SIZE])
{
    stl_entry_t entry;
    stl_status_t status = STL_OK;

    if (guard->rejected < UINT32_MAX)
    {
        guard->rejected++;
    }

    if (is_power_of_two(guard->rejected))
    {
        entry.event = STL_EVENT_REJECTED;
        entry.outcome = outcome;
        entry.repeat = (uint16_t)((guard->rejected < REPEAT_MAX) ? guard->rejected : REPEAT_MAX);
        entry.actor = actor;
        entry.object = object;
        stl_bytes_copy(entry.before, before, STL_VALUE_SIZE);
        stl_bytes_copy(entry.after, after, STL_VALUE_SIZE);
        status = stl_log_write(guard->log, &entry);
        if (status == STL_E_FULL)
        {
            /* The part of the log for refused requests is used up. The request stays refused. */
            status = STL_OK;
        }
    }

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Approval                                                                              */
/* ------------------------------------------------------------------------------------- */

/** @brief Writes the message that an approval has to cover. */
static void put_message(const stl_guard_t *guard, uint32_t actor, uint32_t object,
                        const uint8_t before[STL_VALUE_SIZE], const uint8_t after[STL_VALUE_SIZE],
                        uint8_t message[STL_MESSAGE_SIZE])
{
    stl_bytes_fill(message, 0U, STL_MESSAGE_SIZE);
    stl_bytes_put_u32(&message[MSG_MAGIC], MAGIC_MESSAGE);
    message[MSG_VERSION] = MESSAGE_VERSION;
    stl_bytes_copy(&message[MSG_DEVICE], guard->log->config.device_id, STL_DEVICE_ID_SIZE);
    stl_bytes_put_u32(&message[MSG_CHANGE], guard->log->anchor.change + 1U);
    stl_bytes_put_u32(&message[MSG_ACTOR], actor);
    stl_bytes_put_u32(&message[MSG_OBJECT], object);
    stl_bytes_copy(&message[MSG_BEFORE], before, STL_VALUE_SIZE);
    stl_bytes_copy(&message[MSG_AFTER], after, STL_VALUE_SIZE);
}

/**
 * @brief Applies the rules to a request, the approval first.
 *
 * Without a valid approval the caller learns nothing about limits or the state of the machine.
 *
 * @param guard    Guard.
 * @param object   Description of the object.
 * @param request  Request.
 * @param before   Present value of the object.
 * @param outcome  Receives the reason if the request is refused, unchanged otherwise.
 */
static stl_status_t judge_request(const stl_guard_t *guard, const stl_object_t *object,
                                  const stl_request_t *request,
                                  const uint8_t before[STL_VALUE_SIZE], uint8_t *outcome)
{
    uint8_t message[STL_MESSAGE_SIZE];
    stl_status_t status = STL_OK;
    bool approved;

    put_message(guard, request->actor, request->object, before, request->value, message);
    approved = guard->port->approval_valid(guard->port->context, request->actor, message,
                                           request->proof, request->proof_length);
    if (!approved)
    {
        *outcome = STL_OUTCOME_NOT_APPROVED;
        status = STL_E_DENIED;
    }
    else if (!is_value_permitted(object, request->value))
    {
        *outcome = STL_OUTCOME_OUT_OF_RANGE;
        status = STL_E_RANGE;
    }
    else if (!guard->port->change_permitted(guard->port->context))
    {
        *outcome = STL_OUTCOME_UNSAFE_STATE;
        status = STL_E_UNSAFE_STATE;
    }
    else
    {
        /* The request passes. */
    }

    return status;
}

/**
 * @brief Records an approved change and applies it.
 *
 * If the device loses power in between, stl_guard_start() finds the record and finishes. The
 * change is closed last. Without that, the start could not tell an interrupted change from an
 * object that somebody has set back to the value before it.
 */
static stl_status_t apply_change(stl_guard_t *guard, const stl_request_t *request,
                                 const uint8_t before[STL_VALUE_SIZE])
{
    stl_status_t status = record_event(guard, STL_EVENT_CHANGE, request->actor, request->object,
                                       before, request->value);

    if (status == STL_OK)
    {
        status = write_object(guard, request->object, request->value);
        if (status != STL_OK)
        {
            /* The status of the change is what the caller needs, not that of this record. */
            (void)record_event(guard, STL_EVENT_CHANGE_FAILED, 0U, request->object, before,
                               request->value);
        }
        else
        {
            status = stl_log_close_change(guard->log);
        }
    }

    if ((status != STL_OK) && (status != STL_E_FULL))
    {
        /* Log and object may disagree now. stl_guard_start() finds out. */
        guard->state = STL_GUARD_STOPPED;
    }

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Start                                                                                 */
/* ------------------------------------------------------------------------------------- */

/**
 * @brief Finishes a change that was recorded but not applied.
 * @param guard   Guard.
 * @param object  Number of the object.
 * @param record  Record of the change.
 */
static stl_status_t finish_change(const stl_guard_t *guard, uint32_t object,
                                  const stl_record_t *record)
{
    stl_status_t status = write_object(guard, object, record->entry.after);

    if (status == STL_OK)
    {
        status = record_event(guard, STL_EVENT_CHANGE_FINISHED, record->entry.actor, object,
                              record->entry.before, record->entry.after);
    }
    else
    {
        (void)record_once(guard, STL_EVENT_CHANGE_FAILED, object, record->entry.before,
                          record->entry.after);
    }

    return status;
}

/** @brief Compares one object with its last approved value. */
static stl_status_t check_object(const stl_guard_t *guard, uint32_t object)
{
    uint8_t actual[STL_VALUE_SIZE];
    stl_record_t approved;
    stl_status_t status = read_object(guard, object, actual);

    if (status == STL_OK)
    {
        status = stl_log_find_last(guard->log, object, true, &approved);
        if (status == STL_E_NOT_FOUND)
        {
            status = STL_E_NOT_COMMISSIONED;
        }
    }

    if (status == STL_OK)
    {
        if (!stl_bytes_equal(actual, approved.entry.after, STL_VALUE_SIZE))
        {
            /* Only a change that is still open can have been interrupted. The value before a
             * change that was applied is a deviation like any other. */
            const bool is_interrupted =
                (approved.entry.event == STL_EVENT_CHANGE) &&
                (approved.change == guard->log->anchor.open_change) &&
                stl_bytes_equal(actual, approved.entry.before, STL_VALUE_SIZE);

            if (is_interrupted)
            {
                status = finish_change(guard, object, &approved);
            }
            else
            {
                status =
                    record_once(guard, STL_EVENT_MISMATCH, object, approved.entry.after, actual);
                if (status == STL_OK)
                {
                    status = STL_E_MISMATCH;
                }
            }
        }
    }

    return status;
}

/* ------------------------------------------------------------------------------------- */
/* Interface                                                                             */
/* ------------------------------------------------------------------------------------- */

/** @brief True if the guard was initialised and its log is open. */
static bool is_usable(const stl_guard_t *guard)
{
    bool usable = false;

    if (guard != NULL)
    {
        if (guard->log != NULL)
        {
            usable = guard->log->is_open;
        }
    }

    return usable;
}

stl_status_t stl_guard_init(stl_guard_t *guard, stl_log_t *log, const stl_guard_port_t *port,
                            const stl_object_t *objects, uint32_t object_count)
{
    stl_status_t status = STL_E_ARGUMENT;

    if (guard != NULL)
    {
        guard->log = NULL;
        guard->state = STL_GUARD_STOPPED;

        if ((log != NULL) && (port != NULL) && (objects != NULL))
        {
            if (log->is_open && is_guard_port_complete(port) &&
                is_table_valid(objects, object_count) &&
                (object_count <= (log->config.reserved_slots - STL_RESERVED_SLOTS_MIN)))
            {
                guard->log = log;
                guard->port = port;
                guard->objects = objects;
                guard->object_count = object_count;
                guard->rejected = 0U;
                status = STL_OK;
            }
        }
    }

    return status;
}

stl_status_t stl_guard_commission(stl_guard_t *guard, uint32_t actor)
{
    uint8_t value[STL_VALUE_SIZE];
    uint8_t none[STL_VALUE_SIZE];
    stl_record_t record;
    stl_status_t status = STL_E_ARGUMENT;
    uint32_t i = 0U;

    if (is_usable(guard))
    {
        status = stl_log_check(guard->log);
        if ((status == STL_OK) && (guard->log->anchor.base_sequence > 0U))
        {
            status = STL_E_DENIED;
        }

        stl_bytes_fill(none, 0U, STL_VALUE_SIZE);
        while ((status == STL_OK) && (i < guard->object_count))
        {
            const uint32_t object = guard->objects[i].id;

            status = stl_log_find_last(guard->log, object, true, &record);
            if (status == STL_E_NOT_FOUND)
            {
                status = read_object(guard, object, value);
                if (status == STL_OK)
                {
                    status = record_event(guard, STL_EVENT_BASELINE, actor, object, none, value);
                }
            }
            i++;
        }
    }

    return status;
}

stl_status_t stl_guard_start(stl_guard_t *guard)
{
    stl_status_t status = STL_E_ARGUMENT;
    uint32_t i = 0U;
    bool has_mismatch = false;
    bool has_gap = false;

    if (is_usable(guard))
    {
        guard->state = STL_GUARD_STOPPED;

        /* An error may have left a complete record that is not counted yet. It has to count
         * before the objects are compared, because it can be an approved change. */
        status = stl_log_settle(guard->log);
        if (status == STL_OK)
        {
            status = stl_log_check(guard->log);
        }

        /* All objects are compared even if one differs, so that the log names every one. */
        while ((status == STL_OK) && (i < guard->object_count))
        {
            status = check_object(guard, guard->objects[i].id);
            if (status == STL_E_MISMATCH)
            {
                has_mismatch = true;
                status = STL_OK;
            }
            else if (status == STL_E_NOT_COMMISSIONED)
            {
                has_gap = true;
                status = STL_OK;
            }
            else
            {
                /* The object is as approved, or an error ends the loop. */
            }
            i++;
        }

        if (status == STL_OK)
        {
            /* The open change, if there was one, has reached its object or was found to deviate. */
            status = stl_log_close_change(guard->log);
        }

        if (status == STL_OK)
        {
            if (has_mismatch)
            {
                status = STL_E_MISMATCH;
                guard->state = STL_GUARD_REPAIR;
            }
            else if (has_gap)
            {
                status = STL_E_NOT_COMMISSIONED;
                guard->state = STL_GUARD_REPAIR;
            }
            else
            {
                guard->state = STL_GUARD_READY;
            }
        }
    }

    return status;
}

stl_status_t stl_guard_message(const stl_guard_t *guard, uint32_t actor, uint32_t object,
                               const uint8_t *value, uint8_t message[STL_MESSAGE_SIZE])
{
    uint8_t before[STL_VALUE_SIZE];
    uint8_t after[STL_VALUE_SIZE];
    stl_status_t status = STL_E_ARGUMENT;

    if (is_usable(guard) && (message != NULL))
    {
        if (object == STL_OBJECT_LOG)
        {
            stl_bytes_fill(after, 0U, STL_VALUE_SIZE);
            put_message(guard, actor, object, guard->log->anchor.head, after, message);
            status = STL_OK;
        }
        else if (value == NULL)
        {
            /* An object needs a value. */
        }
        else if (find_object(guard, object) == NULL)
        {
            status = STL_E_NOT_FOUND;
        }
        else
        {
            status = read_object(guard, object, before);
            if (status == STL_OK)
            {
                put_message(guard, actor, object, before, value, message);
            }
        }
    }

    return status;
}

stl_status_t stl_guard_change(stl_guard_t *guard, const stl_request_t *request)
{
    uint8_t before[STL_VALUE_SIZE];
    uint8_t outcome = STL_OUTCOME_DONE;
    const stl_object_t *object;
    stl_status_t status = STL_E_ARGUMENT;
    stl_status_t recorded;

    if (is_usable(guard) && (request != NULL))
    {
        if ((guard->state != STL_GUARD_STOPPED) && (request->proof != NULL))
        {
            stl_bytes_fill(before, 0U, STL_VALUE_SIZE);
            object = find_object(guard, request->object);
            if (object == NULL)
            {
                outcome = STL_OUTCOME_UNKNOWN_OBJECT;
                status = STL_E_NOT_FOUND;
            }
            else
            {
                status = read_object(guard, request->object, before);
                if (status == STL_OK)
                {
                    status = judge_request(guard, object, request, before, &outcome);
                }
            }

            if (status == STL_OK)
            {
                status = apply_change(guard, request, before);
            }
            else if (outcome != STL_OUTCOME_DONE)
            {
                recorded = record_rejection(guard, outcome, request->actor, request->object, before,
                                            request->value);
                if (recorded != STL_OK)
                {
                    /* The request is refused, and the log cannot be written either. */
                    guard->state = STL_GUARD_STOPPED;
                    status = recorded;
                }
            }
            else
            {
                /* The object could not be read. */
                guard->state = STL_GUARD_STOPPED;
            }
        }
    }

    return status;
}

stl_status_t stl_guard_accept_damage(stl_guard_t *guard, uint32_t actor, const uint8_t *proof,
                                     uint32_t proof_length)
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t after[STL_VALUE_SIZE];
    uint8_t head[STL_DIGEST_SIZE];
    stl_status_t status = STL_E_ARGUMENT;
    stl_status_t recorded;

    if (is_usable(guard) && (proof != NULL))
    {
        guard->state = STL_GUARD_STOPPED;
        status = stl_log_check(guard->log);
        if (status == STL_OK)
        {
            /* There is nothing to accept. An intact log cannot be restarted. */
            status = STL_E_ARGUMENT;
        }
        else if (status == STL_E_TAMPERED)
        {
            stl_bytes_fill(after, 0U, STL_VALUE_SIZE);
            stl_bytes_copy(head, guard->log->anchor.head, STL_DIGEST_SIZE);
            put_message(guard, actor, STL_OBJECT_LOG, head, after, message);
            if (guard->port->approval_valid(guard->port->context, actor, message, proof,
                                            proof_length))
            {
                status = record_event(guard, STL_EVENT_DAMAGE_ACCEPTED, actor, STL_OBJECT_LOG, head,
                                      after);
            }
            else
            {
                recorded = record_rejection(guard, STL_OUTCOME_NOT_APPROVED, actor, STL_OBJECT_LOG,
                                            head, after);
                status = (recorded == STL_OK) ? STL_E_DENIED : recorded;
            }
        }
        else
        {
            /* The flash cannot be read. */
        }
    }

    return status;
}

stl_status_t stl_guard_release(stl_guard_t *guard)
{
    stl_record_t record;
    stl_status_t status = STL_E_ARGUMENT;
    uint32_t last = 0U;
    uint32_t i = 0U;

    if (is_usable(guard))
    {
        if (guard->state == STL_GUARD_READY)
        {
            /* A damaged log is evidence and stays as it is. */
            status = stl_log_check(guard->log);
            if (status == STL_OK)
            {
                status = stl_log_release_due(guard->log, &last);
            }

            while ((status == STL_OK) && (i < guard->object_count))
            {
                const uint32_t object = guard->objects[i].id;

                status = stl_log_find_last(guard->log, object, true, &record);
                if (status == STL_OK)
                {
                    if (record.sequence <= last)
                    {
                        status = record_event(guard, STL_EVENT_CARRIED, 0U, object,
                                              record.entry.after, record.entry.after);
                    }
                }
                i++;
            }

            if (status == STL_OK)
            {
                status = stl_log_release(guard->log);
            }
        }
    }

    return status;
}

void stl_value_from_number(int32_t number, uint8_t value[STL_VALUE_SIZE])
{
    /* The conversion to unsigned is defined for negative numbers: modulo 2^32. */
    const uint32_t bits = (uint32_t)number;

    stl_bytes_fill(value, 0U, STL_VALUE_SIZE);
    stl_bytes_put_u32(value, bits);
}

bool stl_value_to_number(const uint8_t value[STL_VALUE_SIZE], int32_t *number)
{
    const uint32_t bits = stl_bytes_get_u32(value);

    /* A cast from unsigned to signed is implementation-defined above INT32_MAX. */
    if (bits <= (uint32_t)INT32_MAX)
    {
        *number = (int32_t)bits;
    }
    else
    {
        /* For two's complement, the value is -1 minus the inverted bits. */
        const uint32_t inverted = ~bits;

        *number = -1 - (int32_t)inverted;
    }

    return stl_bytes_are(&value[NUMBER_SIZE], 0U, STL_VALUE_SIZE - NUMBER_SIZE);
}
