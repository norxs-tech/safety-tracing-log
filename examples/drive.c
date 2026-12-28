/**
 * @file      drive.c
 * @brief     Example: speed limit and firmware of a drive under the protection of the guard.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * The example runs on a PC. Flash and secure storage are arrays. It plays a service visit and
 * two interventions and writes the files that tools/stl_verify.py needs:
 *
 *   drive.flash      content of the flash
 *   drive.statement  statement of the device about the end of the log
 *   drive.nonce      number that the statement was made for
 *   drive.id         identity of the device
 *   drive.key        device key, which the manufacturer keeps in a real product
 *
 * Usage: stl_example [directory]
 */

#define _POSIX_C_SOURCE 200809L /* open, fdopen */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "stl/stl_guard.h"
#include "stl/stl_sha256.h"

#define SECTOR_SIZE        (4096U)
#define SECTOR_COUNT       (4U)

#define OBJECT_SPEED_LIMIT (1U) /* rpm */
#define OBJECT_FIRMWARE    (2U) /* digest of the image */
#define OBJECT_COUNT       (2U)

#define PERSON_FACTORY     (1U)
#define PERSON_TECHNICIAN  (12U)

/* The hardware of this example. */
typedef struct
{
    uint8_t flash[SECTOR_SIZE * SECTOR_COUNT];
    uint8_t anchor[STL_ANCHOR_SIZE];
    bool has_anchor;
    uint8_t objects[OBJECT_COUNT][STL_VALUE_SIZE];
    uint64_t time;
    bool standstill;
} drive_t;

/* Test keys. In a product the first one is random, and only the manufacturer has it: the device
 * forgets it in production. A signature of the technician takes the place of the second one. */
static const uint8_t device_key[STL_KEY_SIZE] = {
    0x4EU, 0x4FU, 0x54U, 0x20U, 0x41U, 0x20U, 0x53U, 0x45U, 0x43U, 0x52U, 0x45U,
    0x54U, 0x3AU, 0x20U, 0x74U, 0x65U, 0x73U, 0x74U, 0x20U, 0x6BU, 0x65U, 0x79U,
    0x20U, 0x6FU, 0x66U, 0x20U, 0x65U, 0x78U, 0x61U, 0x6DU, 0x70U, 0x6CU};
static const uint8_t technician_key[] = "NOT A SECRET: technician";

static const stl_object_t object_table[OBJECT_COUNT] = {
    {OBJECT_SPEED_LIMIT, STL_KIND_NUMBER, 0, 3000}, {OBJECT_FIRMWARE, STL_KIND_DIGEST, 0, 0}};

/* ------------------------------------------------------------------------------------- */
/* Port of the log                                                                       */
/* ------------------------------------------------------------------------------------- */

static stl_status_t flash_read(void *context, uint32_t address, uint8_t *data, uint32_t length)
{
    const drive_t *const drive = context;

    memcpy(data, &drive->flash[address], length);

    return STL_OK;
}

static stl_status_t flash_program(void *context, uint32_t address, const uint8_t *data,
                                  uint32_t length)
{
    drive_t *const drive = context;
    uint32_t i;

    /* Programming can clear bits, not set them. */
    for (i = 0U; i < length; i++)
    {
        drive->flash[address + i] &= data[i];
    }

    return STL_OK;
}

static stl_status_t flash_erase(void *context, uint32_t sector)
{
    drive_t *const drive = context;

    memset(&drive->flash[sector * SECTOR_SIZE], 0xFF, SECTOR_SIZE);

    return STL_OK;
}

static stl_status_t anchor_load(void *context, uint8_t *data, uint32_t length)
{
    const drive_t *const drive = context;

    if (drive->has_anchor)
    {
        memcpy(data, drive->anchor, length);
    }

    return drive->has_anchor ? STL_OK : STL_E_NOT_FOUND;
}

static stl_status_t anchor_store(void *context, const uint8_t *data, uint32_t length)
{
    drive_t *const drive = context;

    memcpy(drive->anchor, data, length);
    drive->has_anchor = true;

    return STL_OK;
}

static stl_status_t clock_read(void *context, uint64_t *seconds, uint8_t *quality)
{
    const drive_t *const drive = context;

    *seconds = drive->time;
    *quality = STL_CLOCK_SYNCED;

    return STL_OK;
}

/* ------------------------------------------------------------------------------------- */
/* Port of the guard                                                                     */
/* ------------------------------------------------------------------------------------- */

static stl_status_t object_read(void *context, uint32_t object, uint8_t value[STL_VALUE_SIZE])
{
    const drive_t *const drive = context;

    memcpy(value, drive->objects[object - 1U], STL_VALUE_SIZE);

    return STL_OK;
}

static stl_status_t object_write(void *context, uint32_t object,
                                 const uint8_t value[STL_VALUE_SIZE])
{
    drive_t *const drive = context;

    memcpy(drive->objects[object - 1U], value, STL_VALUE_SIZE);

    return STL_OK;
}

static bool change_permitted(void *context)
{
    const drive_t *const drive = context;

    return drive->standstill;
}

static bool approval_valid(void *context, uint32_t actor, const uint8_t message[STL_MESSAGE_SIZE],
                           const uint8_t *proof, uint32_t proof_length)
{
    uint8_t expected[STL_DIGEST_SIZE];

    (void)context;
    stl_hmac_sha256(technician_key, sizeof(technician_key), message, STL_MESSAGE_SIZE, expected);

    return (actor == PERSON_TECHNICIAN) && (proof_length == STL_DIGEST_SIZE) &&
           (memcmp(expected, proof, STL_DIGEST_SIZE) == 0);
}

/* ------------------------------------------------------------------------------------- */
/* Service visit                                                                         */
/* ------------------------------------------------------------------------------------- */

/* The service tool asks the drive for the message, signs it and sends the request. */
static stl_status_t request_speed(stl_guard_t *guard, int32_t rpm, bool has_key)
{
    stl_request_t request;
    uint8_t message[STL_MESSAGE_SIZE];
    uint8_t proof[STL_DIGEST_SIZE] = {0U};
    stl_status_t status;

    request.actor = PERSON_TECHNICIAN;
    request.object = OBJECT_SPEED_LIMIT;
    stl_value_from_number(rpm, request.value);
    request.proof = proof;
    request.proof_length = sizeof(proof);

    status = stl_guard_message(guard, request.actor, request.object, request.value, message);
    if (status == STL_OK)
    {
        if (has_key)
        {
            stl_hmac_sha256(technician_key, sizeof(technician_key), message, sizeof(message),
                            proof);
        }
        status = stl_guard_change(guard, &request);
    }

    return status;
}

static void expect(const char *step, stl_status_t status, stl_status_t expected)
{
    printf("%-58s %s\n", step, (status == expected) ? "as expected" : "UNEXPECTED");
    if (status != expected)
    {
        exit(EXIT_FAILURE);
    }
}

/* A new file belongs to its user alone: one of the files holds the device key. */
static FILE *create_file(const char *path)
{
    const int file = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    FILE *const stream = (file >= 0) ? fdopen(file, "wb") : NULL;

    if ((file >= 0) && (stream == NULL))
    {
        (void)close(file);
    }

    return stream;
}

static void write_file(const char *directory, const char *name, const uint8_t *data, size_t length)
{
    char path[512];
    FILE *stream;
    int used = snprintf(path, sizeof(path), "%s/%s", directory, name);

    stream = ((used > 0) && (used < (int)sizeof(path))) ? create_file(path) : NULL;
    if (stream == NULL)
    {
        printf("cannot write %s\n", name);
        exit(EXIT_FAILURE);
    }
    if ((fwrite(data, 1U, length, stream) != length) || (fclose(stream) != 0))
    {
        printf("cannot write %s\n", name);
        exit(EXIT_FAILURE);
    }
}

/* Writes bytes as hexadecimal text. */
static void write_hex(const char *directory, const char *name, const uint8_t *data, size_t length)
{
    char text[129];
    size_t i;

    for (i = 0U; (i < length) && (((2U * i) + 2U) < sizeof(text)); i++)
    {
        (void)snprintf(&text[2U * i], 3U, "%02x", data[i]);
    }
    write_file(directory, name, (const uint8_t *)text, strlen(text));
}

int main(int argc, char **argv)
{
    static drive_t drive;
    const char *const directory = (argc > 1) ? argv[1] : ".";
    const stl_port_t port = {&flash_read,   &flash_program, &flash_erase, &anchor_load,
                             &anchor_store, &clock_read,    &drive};
    const stl_guard_port_t guard_port = {&object_read, &object_write, &change_permitted,
                                         &approval_valid, &drive};
    const stl_config_t config = {.sector_size = SECTOR_SIZE,
                                 .sector_count = SECTOR_COUNT,
                                 .reserved_slots = STL_RESERVED_SLOTS_MIN + OBJECT_COUNT,
                                 .retention = STL_RETENTION_FIVE_YEARS,
                                 .device_id = {'D', 'R', 'I', 'V', 'E', '-', '0', '0', '0', '0',
                                               '0', '0', '0', '0', '1', '7'}};
    stl_log_t log;
    stl_guard_t guard;
    uint8_t nonce[STL_NONCE_SIZE];
    uint8_t statement[STL_STATEMENT_SIZE];
    int32_t rpm = 0;

    printf("safety-tracing-log %u.%u.%u\n\n", STL_VERSION_MAJOR, STL_VERSION_MINOR,
           STL_VERSION_PATCH);

    /* Production */
    drive.time = 1800000000U;
    drive.standstill = true;
    stl_value_from_number(1500, drive.objects[OBJECT_SPEED_LIMIT - 1U]);
    stl_sha256((const uint8_t *)"firmware 1.0", 12U, drive.objects[OBJECT_FIRMWARE - 1U]);
    expect("factory creates the log", stl_log_create(&log, &port, &config, device_key), STL_OK);
    expect("factory opens the log", stl_log_open(&log, &port, &config), STL_OK);
    expect("factory connects the guard",
           stl_guard_init(&guard, &log, &guard_port, object_table, OBJECT_COUNT), STL_OK);
    expect("factory records the first values", stl_guard_commission(&guard, PERSON_FACTORY),
           STL_OK);
    expect("the drive starts", stl_guard_start(&guard), STL_OK);

    /* Service visit */
    drive.time += 86400U;
    expect("technician lowers the speed limit to 800", request_speed(&guard, 800, true), STL_OK);
    expect("technician asks for 5000, the limit is 3000", request_speed(&guard, 5000, true),
           STL_E_RANGE);
    drive.standstill = false;
    expect("technician asks for 900 while the motor turns", request_speed(&guard, 900, true),
           STL_E_UNSAFE_STATE);
    drive.standstill = true;

    /* Somebody with access to the network, but without the key of the technician */
    drive.time += 3600U;
    expect("a stranger asks for 3000", request_speed(&guard, 3000, false), STL_E_DENIED);
    expect("a stranger asks for 3000 again", request_speed(&guard, 3000, false), STL_E_DENIED);

    /* Somebody with a programmer who writes the parameter memory directly */
    drive.time += 3600U;
    stl_value_from_number(3000, drive.objects[OBJECT_SPEED_LIMIT - 1U]);
    stl_log_close(&log);
    expect("the drive is restarted", stl_log_open(&log, &port, &config), STL_OK);
    expect("the guard is connected",
           stl_guard_init(&guard, &log, &guard_port, object_table, OBJECT_COUNT), STL_OK);
    expect("the drive refuses to start", stl_guard_start(&guard), STL_E_MISMATCH);

    /* Repair */
    drive.time += 7200U;
    expect("technician sets the limit to 800 again", request_speed(&guard, 800, true), STL_OK);
    expect("the drive starts", stl_guard_start(&guard), STL_OK);
    if (stl_value_to_number(drive.objects[OBJECT_SPEED_LIMIT - 1U], &rpm))
    {
        printf("\nspeed limit in use: %ld rpm\n", (long)rpm);
    }
    printf("free slots: %lu\n", (unsigned long)stl_log_free_slots(&log));

    /* Export. The reader chooses the nonce; a fixed one keeps this example repeatable. */
    memset(nonce, 0x24, sizeof(nonce));
    expect("the drive seals a statement", stl_log_statement(&log, nonce, statement), STL_OK);
    write_file(directory, "drive.flash", drive.flash, sizeof(drive.flash));
    write_file(directory, "drive.statement", statement, sizeof(statement));
    write_hex(directory, "drive.nonce", nonce, sizeof(nonce));
    write_hex(directory, "drive.id", config.device_id, sizeof(config.device_id));
    write_hex(directory, "drive.key", device_key, sizeof(device_key));
    stl_log_close(&log);

    return EXIT_SUCCESS;
}
