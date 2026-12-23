/**
 * @file      sim.h
 * @brief     Simulated device: flash, secure storage, clock, objects and power supply.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The flash behaves like NOR flash. Programming can only clear bits, and programming a unit
 * twice is reported as an error. The power can fail between any two steps and within the
 * programming of a unit or the erasure of a sector.
 */

#ifndef SIM_H
#define SIM_H

#include <setjmp.h>
#include <stdbool.h>
#include <stdint.h>

#include "stl/stl_guard.h"

#define SIM_SECTOR_SIZE  (1024U)
#define SIM_SECTORS      (8U)
#define SIM_FLASH_SIZE   (SIM_SECTOR_SIZE * SIM_SECTORS)
#define SIM_SLOTS        ((SIM_SECTOR_SIZE / STL_RECORD_SIZE) * SIM_SECTORS)
#define SIM_PER_SECTOR   (SIM_SECTOR_SIZE / STL_RECORD_SIZE)
#define SIM_ERASES       (SIM_FLASH_SIZE / STL_RECORD_SIZE)
#define SIM_PROGRAM_UNIT (8U)
#define SIM_OBJECTS      (3U)
#define SIM_RESERVED     (STL_RESERVED_SLOTS_MIN + SIM_OBJECTS)

#define SIM_SPEED_LIMIT  (0x0100U) /* number, 0 to 3000 */
#define SIM_STOP_TIME    (0x0101U) /* number, 10 to 500 */
#define SIM_FIRMWARE     (0x0200U) /* digest */

#define SIM_ENGINEER     (7U) /* the person whose approvals are valid */

#define SIM_NEVER        (UINT32_MAX)

/** Calls of the port that can be made to fail. */
typedef enum
{
    SIM_FLASH_READ = 0,
    SIM_FLASH_PROGRAM,
    SIM_FLASH_ERASE,
    SIM_ANCHOR_LOAD,
    SIM_ANCHOR_STORE,
    SIM_CLOCK_READ,
    SIM_OBJECT_READ,
    SIM_OBJECT_WRITE,
    SIM_CALL_KINDS
} sim_call_t;

/** State of the device. Everything except the last group survives a power failure. */
typedef struct
{
    uint8_t flash[SIM_FLASH_SIZE];
    uint8_t anchor[STL_ANCHOR_SIZE];
    bool has_anchor;
    uint8_t objects[SIM_OBJECTS][STL_VALUE_SIZE];

    uint64_t time;
    uint8_t clock;
    bool standstill;

    uint32_t steps_left; /* steps until the power fails, or SIM_NEVER */
    uint32_t steps_done; /* steps since the counter was cleared */
    uint32_t noise;      /* state of the generator for torn units */
    jmp_buf power_off;   /* where a power failure continues */

    uint32_t fail_call;             /* number of the call that fails, or SIM_NEVER */
    uint32_t calls;                 /* calls since the counter was cleared */
    stl_status_t fail_status;       /* status that the failing call returns */
    bool fail_after;                /* the failing call does its work before it reports the error */
    bool fail_silently;             /* a failing write does nothing and reports success */
    uint32_t broken;                /* kinds of calls that fail every time, one bit each */
    uint32_t sector_size;           /* bytes that one erase clears */
    uint32_t area;                  /* bytes that belong to the log */
    uint32_t erases[SIM_ERASES];    /* erasures per sector */
    uint32_t double_programs;       /* units that were programmed twice */
    uint32_t kinds[SIM_CALL_KINDS]; /* calls per kind */
} sim_t;

/** Key of the simulated device and configuration of its log. */
extern const uint8_t sim_key[STL_KEY_SIZE];
extern const stl_config_t sim_config;
extern const stl_object_t sim_objects[SIM_OBJECTS];

/** @brief Returns the device to the state in which it leaves the assembly line. */
void sim_reset(sim_t *sim);

/** @brief Fills in the ports of log and guard. */
void sim_ports(sim_t *sim, stl_port_t *port, stl_guard_port_t *guard_port);

/** @brief Clears the counters and the planned power failure. */
void sim_power_on(sim_t *sim);

/** @brief Signs a message like the service tool of the engineer. */
void sim_approve(uint32_t actor, const uint8_t message[STL_MESSAGE_SIZE],
                 uint8_t proof[STL_DIGEST_SIZE]);

/** @brief Index of an object in sim_t::objects. */
uint32_t sim_object_index(uint32_t object);

/** @brief Pseudo-random number generator (xorshift). Same seed, same sequence. */
uint32_t sim_random(uint32_t *state);

/** A device with an open log and a guard. */
typedef struct
{
    sim_t sim;
    stl_config_t config;
    stl_port_t port;
    stl_guard_port_t guard_port;
    stl_log_t log;
    stl_guard_t guard;
} rig_t;

/** @brief New device with an empty log. */
void rig_new(rig_t *rig);

/** @brief New device with an empty log of any layout that fits into the simulated flash. */
void rig_new_with(rig_t *rig, const stl_config_t *config);

/** @brief New device, commissioned and started. */
void rig_commissioned(rig_t *rig);

/** @brief Restarts the device: opens the log, initialises and starts the guard. */
stl_status_t rig_restart(rig_t *rig);

/** @brief Requests a change with a valid approval. */
stl_status_t rig_change(rig_t *rig, uint32_t object, const uint8_t value[STL_VALUE_SIZE]);

/** @brief Requests a change of a number with a valid approval. */
stl_status_t rig_change_number(rig_t *rig, uint32_t object, int32_t number);

/** @brief Appends an entry of the application with a recognisable content. */
stl_status_t rig_note(rig_t *rig, uint32_t number);

#endif /* SIM_H */
