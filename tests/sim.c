/**
 * @file      sim.c
 * @brief     Model of a device: flash, secure storage, clock, objects and power supply.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include "sim.h"

#include <string.h>

#include "stl/stl_sha256.h"
#include "test.h"

const uint8_t sim_key[STL_KEY_SIZE] = {0x10U, 0x21U, 0x32U, 0x43U, 0x54U, 0x65U, 0x76U, 0x87U,
                                       0x98U, 0xA9U, 0xBAU, 0xCBU, 0xDCU, 0xEDU, 0xFEU, 0x0FU,
                                       0x1EU, 0x2DU, 0x3CU, 0x4BU, 0x5AU, 0x69U, 0x78U, 0x87U,
                                       0x96U, 0xA5U, 0xB4U, 0xC3U, 0xD2U, 0xE1U, 0xF0U, 0x0FU};

const stl_config_t sim_config = {
    .sector_size = SIM_SECTOR_SIZE,
    .sector_count = SIM_SECTORS,
    .reserved_slots = SIM_RESERVED,
    .retention = STL_RETENTION_FIVE_YEARS,
    .device_id = {'T', 'E', 'S', 'T', '-', 'D', 'E', 'V', 'I', 'C', 'E', '-', '0', '0', '0', '1'}};

const stl_object_t sim_objects[SIM_OBJECTS] = {{SIM_SPEED_LIMIT, STL_KIND_NUMBER, 0, 3000},
                                               {SIM_STOP_TIME, STL_KIND_NUMBER, 10, 500},
                                               {SIM_FIRMWARE, STL_KIND_DIGEST, 0, 0}};

/* Key of the engineer. A product uses a signature instead of a shared key. */
static const uint8_t engineer_key[] = "test key of the engineer";

uint32_t sim_random(uint32_t *state)
{
    uint32_t x = *state;

    x ^= x << 13U;
    x ^= x >> 17U;
    x ^= x << 5U;
    *state = x;

    return x;
}

/* Counts one step. If the budget is used up, the power fails and the call never returns. */
static void step(sim_t *sim)
{
    sim->steps_done++;
    if (sim->steps_left != SIM_NEVER)
    {
        if (sim->steps_left == 0U)
        {
            longjmp(sim->power_off, 1);
        }
        sim->steps_left--;
    }
}

/* True if this call of the port is the one that has to fail. */
static bool fails(sim_t *sim, sim_call_t kind)
{
    const bool is_write = (kind == SIM_FLASH_PROGRAM) || (kind == SIM_FLASH_ERASE) ||
                          (kind == SIM_ANCHOR_STORE) || (kind == SIM_OBJECT_WRITE);
    const bool selected = (sim->calls == sim->fail_call) || (((sim->broken >> kind) & 1U) != 0U);
    const bool result = selected && (is_write || (!sim->fail_silently));

    sim->calls++;
    sim->kinds[kind]++;

    return result;
}

static stl_status_t flash_read(void *context, uint32_t address, uint8_t *data, uint32_t length)
{
    sim_t *const sim = context;

    CHECK((address + length) <= sim->area);
    if (fails(sim, SIM_FLASH_READ))
    {
        return sim->fail_status;
    }
    memcpy(data, &sim->flash[address], length);

    return STL_OK;
}

static stl_status_t flash_program(void *context, uint32_t address, const uint8_t *data,
                                  uint32_t length)
{
    sim_t *const sim = context;
    const bool fail = fails(sim, SIM_FLASH_PROGRAM);
    uint32_t offset;
    uint32_t i;

    CHECK((address + length) <= sim->area);
    CHECK((address / sim->sector_size) == (((address + length) - 1U) / sim->sector_size));
    CHECK((length % SIM_PROGRAM_UNIT) == 0U);
    if (fail && (!sim->fail_after))
    {
        return sim->fail_silently ? STL_OK : sim->fail_status;
    }

    for (offset = 0U; offset < length; offset += SIM_PROGRAM_UNIT)
    {
        uint8_t *const unit = &sim->flash[address + offset];

        for (i = 0U; i < SIM_PROGRAM_UNIT; i++)
        {
            if (unit[i] != 0xFFU)
            {
                sim->double_programs++;
                break;
            }
        }
        if (sim->steps_left == 0U)
        {
            /* The power fails while this unit is programmed: some bits are already cleared. */
            for (i = 0U; i < SIM_PROGRAM_UNIT; i++)
            {
                unit[i] &= (uint8_t)(data[offset + i] | (uint8_t)sim_random(&sim->noise));
            }
        }
        step(sim);
        for (i = 0U; i < SIM_PROGRAM_UNIT; i++)
        {
            unit[i] &= data[offset + i];
        }
    }

    return fail ? sim->fail_status : STL_OK;
}

static stl_status_t flash_erase(void *context, uint32_t sector)
{
    sim_t *const sim = context;
    const bool fail = fails(sim, SIM_FLASH_ERASE);
    uint32_t i;

    CHECK(((sector + 1U) * sim->sector_size) <= sim->area);
    if (fail && (!sim->fail_after))
    {
        return sim->fail_silently ? STL_OK : sim->fail_status;
    }

    /* First step: nothing erased yet. Second step: about half of the bytes are erased. */
    step(sim);
    for (i = 0U; i < sim->sector_size; i++)
    {
        if ((sim_random(&sim->noise) & 1U) != 0U)
        {
            sim->flash[(sector * sim->sector_size) + i] = 0xFFU;
        }
    }
    step(sim);
    memset(&sim->flash[sector * sim->sector_size], 0xFF, sim->sector_size);
    sim->erases[sector]++;
    step(sim);

    return fail ? sim->fail_status : STL_OK;
}

static stl_status_t anchor_load(void *context, uint8_t *data, uint32_t length)
{
    sim_t *const sim = context;

    CHECK(length == STL_ANCHOR_SIZE);
    if (fails(sim, SIM_ANCHOR_LOAD))
    {
        return sim->fail_status;
    }
    if (!sim->has_anchor)
    {
        return STL_E_NOT_FOUND;
    }
    memcpy(data, sim->anchor, length);

    return STL_OK;
}

static stl_status_t anchor_store(void *context, const uint8_t *data, uint32_t length)
{
    sim_t *const sim = context;
    const bool fail = fails(sim, SIM_ANCHOR_STORE);

    CHECK(length == STL_ANCHOR_SIZE);
    if (fail && (!sim->fail_after))
    {
        return sim->fail_silently ? STL_OK : sim->fail_status;
    }

    /* The storage is atomic: the power fails before or after the exchange. */
    step(sim);
    memcpy(sim->anchor, data, length);
    sim->has_anchor = true;
    step(sim);

    return fail ? sim->fail_status : STL_OK;
}

static stl_status_t clock_read(void *context, uint64_t *seconds, uint8_t *quality)
{
    sim_t *const sim = context;

    if (fails(sim, SIM_CLOCK_READ))
    {
        return sim->fail_status;
    }
    *seconds = sim->time;
    *quality = sim->clock;

    return STL_OK;
}

uint32_t sim_object_index(uint32_t object)
{
    uint32_t i;

    for (i = 0U; i < SIM_OBJECTS; i++)
    {
        if (sim_objects[i].id == object)
        {
            break;
        }
    }
    CHECK(i < SIM_OBJECTS);

    return i % SIM_OBJECTS;
}

static stl_status_t object_read(void *context, uint32_t object, uint8_t value[STL_VALUE_SIZE])
{
    sim_t *const sim = context;

    if (fails(sim, SIM_OBJECT_READ))
    {
        return sim->fail_status;
    }
    memcpy(value, sim->objects[sim_object_index(object)], STL_VALUE_SIZE);

    return STL_OK;
}

static stl_status_t object_write(void *context, uint32_t object,
                                 const uint8_t value[STL_VALUE_SIZE])
{
    sim_t *const sim = context;
    const bool fail = fails(sim, SIM_OBJECT_WRITE);

    if (fail && (!sim->fail_after))
    {
        return sim->fail_silently ? STL_OK : sim->fail_status;
    }
    step(sim);
    memcpy(sim->objects[sim_object_index(object)], value, STL_VALUE_SIZE);
    step(sim);

    return fail ? sim->fail_status : STL_OK;
}

static bool change_permitted(void *context)
{
    const sim_t *const sim = context;

    return sim->standstill;
}

void sim_approve(uint32_t actor, const uint8_t message[STL_MESSAGE_SIZE],
                 uint8_t proof[STL_DIGEST_SIZE])
{
    CHECK(actor == SIM_ENGINEER);
    stl_hmac_sha256(engineer_key, sizeof(engineer_key), message, STL_MESSAGE_SIZE, proof);
}

static bool approval_valid(void *context, uint32_t actor, const uint8_t message[STL_MESSAGE_SIZE],
                           const uint8_t *proof, uint32_t proof_length)
{
    uint8_t expected[STL_DIGEST_SIZE];

    (void)context;
    if ((actor != SIM_ENGINEER) || (proof_length != STL_DIGEST_SIZE))
    {
        return false;
    }
    sim_approve(actor, message, expected);

    return memcmp(expected, proof, STL_DIGEST_SIZE) == 0;
}

void sim_power_on(sim_t *sim)
{
    sim->steps_left = SIM_NEVER;
    sim->steps_done = 0U;
    sim->fail_call = SIM_NEVER;
    sim->fail_status = STL_E_PORT;
    sim->fail_after = false;
    sim->fail_silently = false;
    sim->broken = 0U;
    sim->calls = 0U;
    memset(sim->kinds, 0, sizeof(sim->kinds));
}

void sim_reset(sim_t *sim)
{
    memset(sim, 0, sizeof(*sim));
    memset(sim->flash, 0xFF, sizeof(sim->flash));
    stl_value_from_number(1500, sim->objects[0]);
    stl_value_from_number(200, sim->objects[1]);
    memset(sim->objects[2], 0xA5, STL_VALUE_SIZE);
    sim->time = 1800000000U;
    sim->clock = STL_CLOCK_SYNCED;
    sim->standstill = true;
    sim->noise = 0x2545F491U;
    sim->sector_size = SIM_SECTOR_SIZE;
    sim->area = SIM_FLASH_SIZE;
    sim_power_on(sim);
}

void sim_ports(sim_t *sim, stl_port_t *port, stl_guard_port_t *guard_port)
{
    port->flash_read = &flash_read;
    port->flash_program = &flash_program;
    port->flash_erase = &flash_erase;
    port->anchor_load = &anchor_load;
    port->anchor_store = &anchor_store;
    port->clock_read = &clock_read;
    port->context = sim;

    guard_port->object_read = &object_read;
    guard_port->object_write = &object_write;
    guard_port->change_permitted = &change_permitted;
    guard_port->approval_valid = &approval_valid;
    guard_port->context = sim;
}

void rig_new(rig_t *rig)
{
    rig_new_with(rig, &sim_config);
}

void rig_new_with(rig_t *rig, const stl_config_t *config)
{
    sim_reset(&rig->sim);
    sim_ports(&rig->sim, &rig->port, &rig->guard_port);
    rig->config = *config;
    rig->sim.sector_size = config->sector_size;
    rig->sim.area = config->sector_size * config->sector_count;
    CHECK(rig->sim.area <= SIM_FLASH_SIZE);
    CHECK(stl_log_create(&rig->log, &rig->port, &rig->config, sim_key) == STL_OK);
    CHECK(stl_log_open(&rig->log, &rig->port, &rig->config) == STL_OK);
    CHECK(stl_guard_init(&rig->guard, &rig->log, &rig->guard_port, sim_objects, SIM_OBJECTS) ==
          STL_OK);
}

void rig_commissioned(rig_t *rig)
{
    rig_new(rig);
    CHECK(stl_guard_commission(&rig->guard, SIM_ENGINEER) == STL_OK);
    CHECK(stl_guard_start(&rig->guard) == STL_OK);
}

stl_status_t rig_restart(rig_t *rig)
{
    stl_status_t status = stl_log_open(&rig->log, &rig->port, &rig->config);

    if (rig->log.is_open)
    {
        const stl_status_t opened = status;

        status = stl_guard_init(&rig->guard, &rig->log, &rig->guard_port, sim_objects, SIM_OBJECTS);
        CHECK(status == STL_OK);
        status = stl_guard_start(&rig->guard);
        if (opened != STL_OK)
        {
            CHECK(status == opened);
        }
    }

    return status;
}

stl_status_t rig_change(rig_t *rig, uint32_t object, const uint8_t value[STL_VALUE_SIZE])
{
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE];
    stl_request_t request;
    stl_status_t status = stl_guard_message(&rig->guard, SIM_ENGINEER, object, value, message);

    if (status == STL_OK)
    {
        sim_approve(SIM_ENGINEER, message, proof);
        request.actor = SIM_ENGINEER;
        request.object = object;
        memcpy(request.value, value, STL_VALUE_SIZE);
        request.proof = proof;
        request.proof_length = sizeof(proof);
        status = stl_guard_change(&rig->guard, &request);
    }

    return status;
}

stl_status_t rig_change_number(rig_t *rig, uint32_t object, int32_t number)
{
    uint8_t value[STL_VALUE_SIZE];

    stl_value_from_number(number, value);

    return rig_change(rig, object, value);
}

stl_status_t rig_note(rig_t *rig, uint32_t number)
{
    stl_entry_t entry;

    memset(&entry, 0, sizeof(entry));
    entry.event = STL_EVENT_APPLICATION;
    entry.repeat = 1U;
    entry.actor = number;
    entry.object = 0xA000U;
    memset(entry.before, (int)(number & 0xFFU), sizeof(entry.before));
    memset(entry.after, (int)((number >> 8U) & 0xFFU), sizeof(entry.after));

    return stl_log_append(&rig->log, &entry);
}
