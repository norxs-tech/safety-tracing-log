/**
 * @file      stl_bytes.h
 * @brief     Copying, comparing and encoding of bytes. Private to the library.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * All numbers in flash, in the anchor and in messages are little-endian.
 */

#ifndef STL_BYTES_H
#define STL_BYTES_H

#include <stdbool.h>
#include <stdint.h>

/** @brief Copies length bytes. The buffers must not overlap. */
void stl_bytes_copy(uint8_t *to, const uint8_t *from, uint32_t length);

/** @brief Sets length bytes to one value. */
void stl_bytes_fill(uint8_t *to, uint8_t value, uint32_t length);

/** @brief Overwrites secret data with zeros. The compiler cannot remove the writes. */
void stl_bytes_wipe(uint8_t *data, uint32_t length);

/**
 * @brief Wipes the stack that the functions called before have used.
 *
 * SHA-256 leaves values there from which its input can be calculated, and a compiler adds copies of
 * registers. The function reaches deep enough for stl_sha256_finish() and the functions below it;
 * tools/check_target.py checks this for the Cortex-M7.
 */
void stl_bytes_wipe_stack(void);

/** @brief Compares two buffers in a time that does not depend on their content. */
bool stl_bytes_equal(const uint8_t *left, const uint8_t *right, uint32_t length);

/** @brief True if all bytes have the given value. */
bool stl_bytes_are(const uint8_t *data, uint8_t value, uint32_t length);

/** @brief Writes a 16-bit number. */
void stl_bytes_put_u16(uint8_t *to, uint16_t value);

/** @brief Writes a 32-bit number. */
void stl_bytes_put_u32(uint8_t *to, uint32_t value);

/** @brief Writes a 64-bit number. */
void stl_bytes_put_u64(uint8_t *to, uint64_t value);

/** @brief Reads a 16-bit number. */
uint16_t stl_bytes_get_u16(const uint8_t *from);

/** @brief Reads a 32-bit number. */
uint32_t stl_bytes_get_u32(const uint8_t *from);

/** @brief Reads a 64-bit number. */
uint64_t stl_bytes_get_u64(const uint8_t *from);

#endif /* STL_BYTES_H */
