/**
 * @file      image_tool.c
 * @brief     Writes flash images for the test of the external verifier.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * Usage: stl_image_tool <directory>
 *
 * For each scenario the program writes the flash (.flash), a statement (.statement) and one
 * line per bit of the flash (.verdicts): 1 if the device finds that this bit was flipped, else
 * 0. The Python test compares these verdicts with those of the verifier.
 */

#define _POSIX_C_SOURCE 200809L /* open, fdopen */

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "sim.h"
#include "test.h"

static rig_t rig;

/* Checks inside the model of the device end the program: an image must not be wrong. */
bool test_check(bool condition, const char *text, const char *file, int line)
{
    if (!condition)
    {
        fprintf(stderr, "%s:%d: %s\n", file, line, text);
        exit(EXIT_FAILURE);
    }

    return condition;
}

static void write_file(const char *directory, const char *name, const char *suffix,
                       const uint8_t *data, size_t length)
{
    char path[512];
    FILE *stream;
    int file;

    CHECK(snprintf(path, sizeof(path), "%s/%s.%s", directory, name, suffix) < (int)sizeof(path));
    file = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    CHECK(file >= 0);
    stream = fdopen(file, "wb");
    CHECK(stream != NULL);
    if (stream != NULL)
    {
        CHECK(fwrite(data, 1U, length, stream) == length);
        CHECK(fclose(stream) == 0);
    }
}

static void export_scenario(const char *directory, const char *name)
{
    static uint8_t verdicts[SIM_FLASH_SIZE * 8U];
    uint8_t statement[STL_STATEMENT_SIZE];
    uint8_t nonce[STL_NONCE_SIZE];
    uint32_t bit;

    memset(nonce, 0x42, sizeof(nonce));
    CHECK(stl_log_check(&rig.log) == STL_OK);
    CHECK(stl_log_statement(&rig.log, nonce, statement) == STL_OK);
    write_file(directory, name, "flash", rig.sim.flash, sizeof(rig.sim.flash));
    write_file(directory, name, "statement", statement, sizeof(statement));

    for (bit = 0U; bit < sizeof(verdicts); bit++)
    {
        rig.sim.flash[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
        verdicts[bit] = (stl_log_check(&rig.log) == STL_OK) ? (uint8_t)'0' : (uint8_t)'1';
        rig.sim.flash[bit / 8U] ^= (uint8_t)(1U << (bit % 8U));
    }
    write_file(directory, name, "verdicts", verdicts, sizeof(verdicts));
}

static void fill(void)
{
    uint32_t i = 0U;

    while (rig_note(&rig, i) == STL_OK)
    {
        i++;
    }
}

/* Interrupts one entry after some steps and starts the device again. */
static void tear(uint32_t steps)
{
    if (setjmp(rig.sim.power_off) == 0)
    {
        rig.sim.steps_left = steps;
        (void)rig_note(&rig, 1U);
    }
    sim_power_on(&rig.sim);
    CHECK(rig_restart(&rig) == STL_OK);
}

static void scenario_plain(void)
{
    rig_commissioned(&rig);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 800) == STL_OK);
    CHECK(rig_change_number(&rig, SIM_STOP_TIME, 5) == STL_E_RANGE);
    CHECK(rig_note(&rig, 7U) == STL_OK);
}

static void scenario_torn(void)
{
    rig_commissioned(&rig);
    tear(4U);
    tear(18U);
    CHECK(rig_change_number(&rig, SIM_SPEED_LIMIT, 700) == STL_OK);
    tear(9U);
    CHECK(rig_note(&rig, 7U) == STL_OK);
}

static void scenario_ring(void)
{
    uint32_t round;

    rig_commissioned(&rig);
    for (round = 0U; round < 6U; round++)
    {
        fill();
        rig.sim.time += STL_RETENTION_FIVE_YEARS;
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
        CHECK(stl_guard_release(&rig.guard) == STL_OK);
    }
    CHECK(rig_note(&rig, 7U) == STL_OK);
}

static void scenario_empty(void)
{
    rig_new(&rig);
}

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        fprintf(stderr, "usage: %s <directory>\n", argv[0]);
        return EXIT_FAILURE;
    }

    scenario_plain();
    export_scenario(argv[1], "plain");
    scenario_torn();
    export_scenario(argv[1], "torn");
    scenario_ring();
    export_scenario(argv[1], "ring");
    scenario_empty();
    export_scenario(argv[1], "empty");

    return EXIT_SUCCESS;
}
