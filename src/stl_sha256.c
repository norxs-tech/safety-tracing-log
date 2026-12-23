/**
 * @file      stl_sha256.c
 * @brief     SHA-256 (FIPS 180-4) and HMAC-SHA-256 (RFC 2104) in software.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include "stl/stl_sha256.h"

#include "stl_bytes.h"

#define ROUNDS        (64U) /* Rounds of the compression function. */
#define LENGTH_OFFSET (56U) /* Position of the message length in the last block. */

/**
 * @brief Rotates a word to the right.
 * @param value  Word.
 * @param count  1 to 31.
 */
static uint32_t rotate_right(uint32_t value, uint32_t count)
{
    return (value >> count) | (value << (32U - count));
}

/** @brief Reads a word in the byte order of SHA-256, most significant byte first. */
static uint32_t load_word(const uint8_t *from)
{
    const uint32_t byte0 = (uint32_t)from[0];
    const uint32_t byte1 = (uint32_t)from[1];
    const uint32_t byte2 = (uint32_t)from[2];
    const uint32_t byte3 = (uint32_t)from[3];

    return (byte0 << 24U) | (byte1 << 16U) | (byte2 << 8U) | byte3;
}

/** @brief Writes a word in the byte order of SHA-256. */
static void store_word(uint8_t *to, uint32_t value)
{
    to[0] = (uint8_t)((value >> 24U) & 0xFFU);
    to[1] = (uint8_t)((value >> 16U) & 0xFFU);
    to[2] = (uint8_t)((value >> 8U) & 0xFFU);
    to[3] = (uint8_t)(value & 0xFFU);
}

/**
 * @brief Compression function, FIPS 180-4, 6.2.2.
 * @param state  Chaining value, updated in place.
 * @param block  64 bytes of input.
 */
static void compress(uint32_t state[STL_SHA256_STATE_WORDS],
                     const uint8_t block[STL_SHA256_BLOCK_SIZE])
{
    /* Round constants, FIPS 180-4, 4.2.2. */
    static const uint32_t round_constant[ROUNDS] = {
        0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U, 0x3956C25BU, 0x59F111F1U, 0x923F82A4U,
        0xAB1C5ED5U, 0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U, 0x72BE5D74U, 0x80DEB1FEU,
        0x9BDC06A7U, 0xC19BF174U, 0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU, 0x2DE92C6FU,
        0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU, 0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
        0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U, 0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU,
        0x53380D13U, 0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U, 0xA2BFE8A1U, 0xA81A664BU,
        0xC24B8B70U, 0xC76C51A3U, 0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U, 0x19A4C116U,
        0x1E376C08U, 0x2748774CU, 0x34B0BCB5U, 0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
        0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U, 0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U,
        0xC67178F2U};
    uint32_t schedule[16];
    uint32_t work[STL_SHA256_STATE_WORDS];
    uint32_t i;
    uint32_t round;

    for (i = 0U; i < STL_SHA256_STATE_WORDS; i++)
    {
        work[i] = state[i];
    }

    for (round = 0U; round < ROUNDS; round++)
    {
        const uint32_t slot = round % 16U;
        uint32_t sum1;
        uint32_t sum0;
        uint32_t choice;
        uint32_t majority;
        uint32_t first;
        uint32_t second;

        /* The schedule keeps the last 16 words only, which saves 192 bytes of stack. */
        if (round < 16U)
        {
            schedule[slot] = load_word(&block[4U * slot]);
        }
        else
        {
            const uint32_t w15 = schedule[(round + 1U) % 16U];
            const uint32_t w2 = schedule[(round + 14U) % 16U];
            const uint32_t w7 = schedule[(round + 9U) % 16U];
            const uint32_t small0 = rotate_right(w15, 7U) ^ rotate_right(w15, 18U) ^ (w15 >> 3U);
            const uint32_t small1 = rotate_right(w2, 17U) ^ rotate_right(w2, 19U) ^ (w2 >> 10U);

            schedule[slot] = schedule[slot] + small0 + w7 + small1;
        }

        sum1 = rotate_right(work[4], 6U) ^ rotate_right(work[4], 11U) ^ rotate_right(work[4], 25U);
        choice = (work[4] & work[5]) ^ ((~work[4]) & work[6]);
        first = work[7] + sum1 + choice + round_constant[round] + schedule[slot];

        sum0 = rotate_right(work[0], 2U) ^ rotate_right(work[0], 13U) ^ rotate_right(work[0], 22U);
        majority = (work[0] & work[1]) ^ (work[0] & work[2]) ^ (work[1] & work[2]);
        second = sum0 + majority;

        work[7] = work[6];
        work[6] = work[5];
        work[5] = work[4];
        work[4] = work[3] + first;
        work[3] = work[2];
        work[2] = work[1];
        work[1] = work[0];
        work[0] = first + second;
    }

    for (i = 0U; i < STL_SHA256_STATE_WORDS; i++)
    {
        state[i] = state[i] + work[i];
    }
}

void stl_sha256_start(stl_sha256_t *hash)
{
    /* Initial chaining value, FIPS 180-4, 5.3.3. */
    static const uint32_t initial_state[STL_SHA256_STATE_WORDS] = {
        0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
        0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U};
    uint32_t i;

    for (i = 0U; i < STL_SHA256_STATE_WORDS; i++)
    {
        hash->state[i] = initial_state[i];
    }
    hash->used = 0U;
    hash->length = 0U;
}

void stl_sha256_update(stl_sha256_t *hash, const uint8_t *data, uint32_t length)
{
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        hash->block[hash->used] = data[i];
        hash->used++;
        if (hash->used == STL_SHA256_BLOCK_SIZE)
        {
            compress(hash->state, hash->block);
            hash->used = 0U;
        }
    }
    hash->length += (uint64_t)length;
}

void stl_sha256_finish(stl_sha256_t *hash, uint8_t digest[STL_DIGEST_SIZE])
{
    const uint64_t bits = hash->length * 8U;
    uint32_t i;

    /* Padding: one bit, zeros, and the length in bits in the last eight bytes. */
    hash->block[hash->used] = 0x80U;
    hash->used++;
    if (hash->used > LENGTH_OFFSET)
    {
        stl_bytes_fill(&hash->block[hash->used], 0U, STL_SHA256_BLOCK_SIZE - hash->used);
        compress(hash->state, hash->block);
        hash->used = 0U;
    }
    stl_bytes_fill(&hash->block[hash->used], 0U, LENGTH_OFFSET - hash->used);
    store_word(&hash->block[LENGTH_OFFSET], (uint32_t)(bits >> 32U));
    store_word(&hash->block[LENGTH_OFFSET + 4U], (uint32_t)(bits & 0xFFFFFFFFU));
    compress(hash->state, hash->block);

    for (i = 0U; i < STL_SHA256_STATE_WORDS; i++)
    {
        store_word(&digest[4U * i], hash->state[i]);
        hash->state[i] = 0U;
    }
    stl_bytes_wipe(hash->block, STL_SHA256_BLOCK_SIZE);
    hash->used = 0U;
    hash->length = 0U;
}

void stl_sha256(const uint8_t *data, uint32_t length, uint8_t digest[STL_DIGEST_SIZE])
{
    stl_sha256_t hash;

    stl_sha256_start(&hash);
    stl_sha256_update(&hash, data, length);
    stl_sha256_finish(&hash, digest);
}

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
        stl_sha256(key, key_length, pad);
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
}
