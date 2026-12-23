/**
 * @file      stl_sha256.h
 * @brief     SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 2104).
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * An integration with a hardware accelerator replaces stl_sha256.c and keeps this header.
 */

#ifndef STL_SHA256_H
#define STL_SHA256_H

#include "stl/stl_types.h"

#define STL_SHA256_BLOCK_SIZE  (64U) /**< Block size of SHA-256 in bytes. */
#define STL_SHA256_STATE_WORDS (8U)  /**< Words of the chaining value. */

/** State of a calculation. */
typedef struct
{
    uint32_t state[STL_SHA256_STATE_WORDS]; /**< Chaining value. */
    uint8_t block[STL_SHA256_BLOCK_SIZE];   /**< Input that does not fill a block yet. */
    uint32_t used;                          /**< Bytes in @ref block, always below 64. */
    uint64_t length;                        /**< Bytes processed so far. */
} stl_sha256_t;

/**
 * @brief Starts a calculation.
 * @param hash  State to initialise.
 */
void stl_sha256_start(stl_sha256_t *hash);

/**
 * @brief Adds data to a calculation.
 * @param hash    State from stl_sha256_start().
 * @param data    Input.
 * @param length  Number of bytes, may be zero.
 */
void stl_sha256_update(stl_sha256_t *hash, const uint8_t *data, uint32_t length);

/**
 * @brief Ends a calculation and wipes the state.
 * @param hash    State from stl_sha256_start().
 * @param digest  Receives the 32 bytes of the digest.
 */
void stl_sha256_finish(stl_sha256_t *hash, uint8_t digest[STL_DIGEST_SIZE]);

/**
 * @brief Digest of one buffer.
 * @param data    Input.
 * @param length  Number of bytes, may be zero.
 * @param digest  Receives the 32 bytes of the digest.
 */
void stl_sha256(const uint8_t *data, uint32_t length, uint8_t digest[STL_DIGEST_SIZE]);

/**
 * @brief HMAC-SHA-256 of one buffer.
 * @param key         Key of any length.
 * @param key_length  Number of bytes of the key.
 * @param data        Message.
 * @param length      Number of bytes of the message, may be zero.
 * @param tag         Receives the 32 bytes of the tag.
 */
void stl_hmac_sha256(const uint8_t *key, uint32_t key_length, const uint8_t *data, uint32_t length,
                     uint8_t tag[STL_DIGEST_SIZE]);

#endif /* STL_SHA256_H */
