/**
 * @file      stl_port.h
 * @brief     Functions that the integrator supplies: flash, secure storage and clock.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The library calls these functions from the context of its caller and waits for them.
 * Each of them returns STL_OK or STL_E_PORT unless stated otherwise.
 */

#ifndef STL_PORT_H
#define STL_PORT_H

#include "stl/stl_types.h"

/** Access to the hardware. The structure has to stay valid as long as the log is in use. */
typedef struct
{
    /**
     * @brief Reads from the flash area of the log.
     * @param context  Value of @ref stl_port_t::context.
     * @param address  Offset from the start of the area.
     * @param data     Destination.
     * @param length   Number of bytes.
     */
    stl_status_t (*flash_read)(void *context, uint32_t address, uint8_t *data, uint32_t length);

    /**
     * @brief Programs erased flash. The range never crosses a sector.
     *
     * The library compares the result with a read afterwards. The function does not have to
     * do that itself.
     */
    stl_status_t (*flash_program)(void *context, uint32_t address, const uint8_t *data,
                                  uint32_t length);

    /** @brief Erases one sector. All bytes read 0xFF afterwards. */
    stl_status_t (*flash_erase)(void *context, uint32_t sector);

    /**
     * @brief Loads the anchor from the secure storage.
     * @return STL_E_NOT_FOUND if and only if no anchor has ever been stored. An unreadable
     *         anchor is STL_E_PORT; otherwise an attacker could make the device start a new
     *         log by damaging the old anchor.
     */
    stl_status_t (*anchor_load)(void *context, uint8_t *data, uint32_t length);

    /**
     * @brief Replaces the anchor in the secure storage.
     *
     * After a power failure at any point, the storage holds either the old or the new anchor.
     * The old one must not be readable any more once the function has returned, because it
     * contains the key of the last record.
     */
    stl_status_t (*anchor_store)(void *context, const uint8_t *data, uint32_t length);

    /**
     * @brief Reads the clock.
     * @param context  Value of @ref stl_port_t::context.
     * @param seconds  Time in seconds.
     * @param quality  STL_CLOCK_UPTIME or STL_CLOCK_SYNCED.
     *
     * If the function fails, the record gets the quality STL_CLOCK_NONE. A broken clock must
     * not stop the device from recording an intervention.
     */
    stl_status_t (*clock_read)(void *context, uint64_t *seconds, uint8_t *quality);

    /** Passed to every function above. */
    void *context;
} stl_port_t;

#endif /* STL_PORT_H */
