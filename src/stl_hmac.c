/**
 * @file      stl_hmac.c
 * @brief     HMAC-SHA-256 (RFC 2104).
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * HMAC has a file of its own so that the compiler does not merge it with SHA-256. The stack of the
 * called functions then lies below this function and can be wiped after them.
 */

#include "stl/stl_sha256.h"
#include "stl_bytes.h"

void stl_hmac_sha256(const uint8_t *key, uint32_t key_length, const uint8_t *data, uint32_t length,
                     uint8_t tag[STL_DIGEST_SIZE])
{
    stl_sha256_t hash;
    uint8_t pad[STL_SHA256_BLOCK_SIZE];
    uint8_t inner[STL_DIGEST_SIZE];
    uint32_t i;

    /* A key that is longer than one block is replaced by its digest. */
    stl_bytes_fill(pad, 0U, STL_SHA256_BLOCK_SIZE);
    if (key_length > STL_SHA256_BLOCK_SIZE)
    {
        stl_sha256_start(&hash);
        stl_sha256_update(&hash, key, key_length);
        stl_sha256_finish(&hash, pad);
    }
    else
    {
        stl_bytes_copy(pad, key, key_length);
    }

    for (i = 0U; i < STL_SHA256_BLOCK_SIZE; i++)
    {
        pad[i] = (uint8_t)((uint32_t)pad[i] ^ 0x36U);
    }
    stl_sha256_start(&hash);
    stl_sha256_update(&hash, pad, STL_SHA256_BLOCK_SIZE);
    stl_sha256_update(&hash, data, length);
    stl_sha256_finish(&hash, inner);

    /* 0x36 XOR 0x5C turns the inner pad into the outer pad. */
    for (i = 0U; i < STL_SHA256_BLOCK_SIZE; i++)
    {
        pad[i] = (uint8_t)((uint32_t)pad[i] ^ (0x36U ^ 0x5CU));
    }
    stl_sha256_start(&hash);
    stl_sha256_update(&hash, pad, STL_SHA256_BLOCK_SIZE);
    stl_sha256_update(&hash, inner, STL_DIGEST_SIZE);
    stl_sha256_finish(&hash, tag);

    stl_bytes_wipe(pad, STL_SHA256_BLOCK_SIZE);
    stl_bytes_wipe(inner, STL_DIGEST_SIZE);
    stl_bytes_wipe_stack();
}
