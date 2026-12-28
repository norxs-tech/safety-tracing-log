/**
 * @file      stl_log_internal.h
 * @brief     Functions of the log that only the guard may call.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#ifndef STL_LOG_INTERNAL_H
#define STL_LOG_INTERNAL_H

#include "stl/stl_log.h"

/**
 * @brief Completes a write that was interrupted by a power failure or an error of the port.
 *
 * Until then the log may hold a complete record that the anchor does not count.
 *
 * @param log  Open log.
 * @return STL_OK or STL_E_PORT. A full log is not an error here.
 */
stl_status_t stl_log_settle(stl_log_t *log);

/**
 * @brief Writes an entry with any event.
 *
 * How many slots have to be free depends on the event, see required_free_slots().
 *
 * @param log    Open log.
 * @param entry  Content.
 * @return STL_OK, STL_E_PORT or STL_E_FULL.
 */
stl_status_t stl_log_write(stl_log_t *log, const stl_entry_t *entry);

/**
 * @brief Notes that the newest approved change has reached its object.
 *
 * From then on, the value before this change is as wrong as any other. While a change is open, the
 * anchor holds its number, and an object with the value before it was interrupted by a power
 * failure.
 *
 * @param log  Open log.
 * @return STL_OK, also if no change is open, or STL_E_PORT.
 */
stl_status_t stl_log_close_change(stl_log_t *log);

/**
 * @brief Finds the newest record of an object.
 * @param log       Open log.
 * @param object    Number of the object.
 * @param approved  True to skip all records that do not hold an approved value.
 * @param record    Receives the record.
 * @return STL_OK, STL_E_NOT_FOUND or STL_E_PORT. In a damaged log, records before the damage
 *         are not found.
 */
stl_status_t stl_log_find_last(const stl_log_t *log, uint32_t object, bool approved,
                               stl_record_t *record);

/**
 * @brief Releases the oldest sector if its records are old enough.
 * @param log  Open log without damage.
 * @return STL_OK, STL_E_NOT_DUE, STL_E_FULL or STL_E_PORT.
 */
stl_status_t stl_log_release(stl_log_t *log);

#endif /* STL_LOG_INTERNAL_H */
