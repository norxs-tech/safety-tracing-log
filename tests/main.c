/**
 * @file      main.c
 * @brief     Runs the test suites and prints the results.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * Usage: stl_tests                        all suites
 *        stl_tests <suite>                one suite
 *        stl_tests random <seed> <rounds> random operation with a given seed
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test.h"

static unsigned long checks;
static unsigned long failures;
static unsigned long case_failures;
static unsigned long cases;
static unsigned long failed_cases;
static const char *case_requirement;
static const char *case_text;

/* Prints the result of the case that has just ended. */
static void end_case(void)
{
    if (case_text != NULL)
    {
        const bool passed = (case_failures == 0U);

        printf("[%s] %s: %s\n", passed ? "pass" : "FAIL", case_requirement, case_text);
        failed_cases += passed ? 0U : 1U;
        case_text = NULL;
    }
}

void test_case(const char *requirement, const char *text)
{
    end_case();
    case_requirement = requirement;
    case_text = text;
    case_failures = 0U;
    cases++;
}

bool test_check(bool condition, const char *text, const char *file, int line)
{
    checks++;
    if (!condition)
    {
        failures++;
        case_failures++;
        if (failures <= 20U)
        {
            printf("%s:%d: failed: %s\n", file, line, text);
        }
    }

    return condition;
}

void test_figure(const char *name, unsigned long value)
{
    printf("[figure] %s: %lu\n", name, value);
}

/* The random suite with fixed values, as part of the normal run. */
static void suite_random_default(void)
{
    suite_random(20261223U, 20000U);
}

int main(int argc, char **argv)
{
    static const struct
    {
        const char *name;
        void (*run)(void);
    } suites[] = {{"crypto", &suite_crypto}, {"log", &suite_log},
                  {"power", &suite_power},   {"tamper", &suite_tamper},
                  {"forged", &suite_forged}, {"content", &suite_content},
                  {"guard", &suite_guard},   {"ports", &suite_ports},
                  {"wipe", &suite_wipe},     {"random", &suite_random_default}};
    const char *const wanted = (argc > 1) ? argv[1] : "all";
    size_t i;
    bool found = false;

    if ((argc == 4) && (strcmp(wanted, "random") == 0))
    {
        suite_random((uint32_t)strtoul(argv[2], NULL, 10), (uint32_t)strtoul(argv[3], NULL, 10));
        found = true;
    }
    else
    {
        for (i = 0U; i < (sizeof(suites) / sizeof(suites[0])); i++)
        {
            if ((strcmp(wanted, "all") == 0) || (strcmp(wanted, suites[i].name) == 0))
            {
                suites[i].run();
                found = true;
            }
        }
    }
    end_case();

    if (!found)
    {
        printf("unknown suite: %s\n", wanted);
        return EXIT_FAILURE;
    }
    printf("[summary] suite %s: %lu cases, %lu failed; %lu checks, %lu failed\n", wanted, cases,
           failed_cases, checks, failures);

    return (failures == 0U) ? EXIT_SUCCESS : EXIT_FAILURE;
}
