/**
 * @file      test.h
 * @brief     Checks and suites. No external test framework is needed.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#ifndef TEST_H
#define TEST_H

#include <stdbool.h>
#include <stdint.h>

/** Reports a failed condition with its place and goes on. */
#define CHECK(condition) test_check((condition), #condition, __FILE__, __LINE__)

/** Starts a test case. The identifier in front of the text is the requirement it verifies. */
#define CASE(requirement, text) test_case((requirement), (text))

/** @brief Counts a check. Returns the condition. */
bool test_check(bool condition, const char *text, const char *file, int line);

/** @brief Names the test case that the following checks belong to. */
void test_case(const char *requirement, const char *text);

/** @brief Prints a number that belongs into the test report. */
void test_figure(const char *name, unsigned long value);

/* Suites, see main.c. */
void suite_crypto(void);
void suite_log(void);
void suite_power(void);
void suite_tamper(void);
void suite_forged(void);
void suite_content(void);
void suite_guard(void);
void suite_ports(void);
void suite_wipe(void);
void suite_random(uint32_t seed, uint32_t rounds);

#endif /* TEST_H */
