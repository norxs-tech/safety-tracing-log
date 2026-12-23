/**
 * @file      test_crypto.c
 * @brief     SHA-256, HMAC-SHA-256 and the byte helpers against published and calculated values.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>

#include "stl/stl_sha256.h"
#include "stl_bytes.h"
#include "test.h"
#include "vectors.h"

/* Converts a hexadecimal string into bytes. */
static void from_hex(const char *text, uint8_t *bytes)
{
    const char *const digits = "0123456789abcdef";

    while (*text != '\0')
    {
        const size_t high = (size_t)(strchr(digits, text[0]) - digits);
        const size_t low = (size_t)(strchr(digits, text[1]) - digits);

        *bytes = (uint8_t)((high << 4U) | low);
        bytes++;
        text += 2;
    }
}

static void check_digest(const char *message, const char *expected)
{
    uint8_t digest[STL_DIGEST_SIZE];
    uint8_t reference[STL_DIGEST_SIZE];

    from_hex(expected, reference);
    stl_sha256((const uint8_t *)message, (uint32_t)strlen(message), digest);
    CHECK(memcmp(digest, reference, sizeof(digest)) == 0);
}

static void check_tag(const uint8_t *key, uint32_t key_length, const uint8_t *data, uint32_t length,
                      const char *expected)
{
    uint8_t tag[STL_DIGEST_SIZE];
    uint8_t reference[STL_DIGEST_SIZE];

    from_hex(expected, reference);
    stl_hmac_sha256(key, key_length, data, length, tag);
    CHECK(memcmp(tag, reference, sizeof(tag)) == 0);
}

/* Same pattern as message() in tools/make_vectors.py. */
static void pattern(uint8_t *data, uint32_t length)
{
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        data[i] = (uint8_t)((7U * i) + length);
    }
}

static void test_published_digests(void)
{
    stl_sha256_t hash;
    uint8_t digest[STL_DIGEST_SIZE];
    uint8_t reference[STL_DIGEST_SIZE];
    uint8_t part[1000];
    uint32_t i;

    CASE("STL-R16", "SHA-256 gives the example values of FIPS 180-4");
    check_digest("", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    check_digest("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check_digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    check_digest("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                 "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                 "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    /* One million times the letter "a", added in parts of 1000 bytes. */
    memset(part, 'a', sizeof(part));
    stl_sha256_start(&hash);
    for (i = 0U; i < 1000U; i++)
    {
        stl_sha256_update(&hash, part, sizeof(part));
    }
    stl_sha256_finish(&hash, digest);
    from_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", reference);
    CHECK(memcmp(digest, reference, sizeof(digest)) == 0);
}

static void test_published_tags(void)
{
    uint8_t key[131];
    uint8_t data[50];
    const char *const larger = "This is a test using a larger than block-size key and a larger t"
                               "han block-size data. The key needs to be hashed before being use"
                               "d by the HMAC algorithm.";
    const char *const hashed = "Test Using Larger Than Block-Size Key - Hash Key First";
    uint32_t i;

    CASE("STL-R16", "HMAC-SHA-256 gives the example values of RFC 4231");
    memset(key, 0x0B, sizeof(key));
    check_tag(key, 20U, (const uint8_t *)"Hi There", 8U,
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check_tag((const uint8_t *)"Jefe", 4U, (const uint8_t *)"what do ya want for nothing?", 28U,
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    memset(key, 0xAA, sizeof(key));
    memset(data, 0xDD, sizeof(data));
    check_tag(key, 20U, data, 50U,
              "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    for (i = 0U; i < 25U; i++)
    {
        key[i] = (uint8_t)(i + 1U);
    }
    memset(data, 0xCD, sizeof(data));
    check_tag(key, 25U, data, 50U,
              "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    memset(key, 0xAA, sizeof(key));
    check_tag(key, 131U, (const uint8_t *)hashed, (uint32_t)strlen(hashed),
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    check_tag(key, 131U, (const uint8_t *)larger, (uint32_t)strlen(larger),
              "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2");
}

static void test_calculated_vectors(void)
{
    uint8_t message[VECTOR_COUNT];
    uint8_t key[VECTOR_COUNT];
    uint8_t digest[STL_DIGEST_SIZE];
    stl_sha256_t hash;
    uint32_t length;

    CASE("STL-R16", "digests and tags agree with Python for every length from 0 to 199");
    for (length = 0U; length < VECTOR_COUNT; length++)
    {
        const uint32_t split = length / 3U;

        pattern(message, length);
        stl_sha256(message, length, digest);
        CHECK(memcmp(digest, vector_digest[length], sizeof(digest)) == 0);

        /* The result does not depend on how the message is divided. */
        stl_sha256_start(&hash);
        stl_sha256_update(&hash, message, split);
        stl_sha256_update(&hash, &message[split], length - split);
        stl_sha256_finish(&hash, digest);
        CHECK(memcmp(digest, vector_digest[length], sizeof(digest)) == 0);
        CHECK(stl_bytes_are((const uint8_t *)hash.state, 0U, sizeof(hash.state)));
        CHECK(stl_bytes_are(hash.block, 0U, sizeof(hash.block)));
        CHECK((hash.used == 0U) && (hash.length == 0U));

        pattern(key, length);
        pattern(message, (VECTOR_COUNT - 1U) - length);
        stl_hmac_sha256(key, length, message, (VECTOR_COUNT - 1U) - length, digest);
        CHECK(memcmp(digest, vector_tag[length], sizeof(digest)) == 0);
    }
}

static void test_bytes(void)
{
    uint8_t left[40];
    uint8_t right[40];
    uint32_t i;

    CASE("STL-R19", "numbers are stored little-endian and read back");
    stl_bytes_put_u16(left, 0x1234U);
    CHECK((left[0] == 0x34U) && (left[1] == 0x12U));
    CHECK(stl_bytes_get_u16(left) == 0x1234U);
    stl_bytes_put_u32(left, 0x89ABCDEFU);
    CHECK((left[0] == 0xEFU) && (left[1] == 0xCDU) && (left[2] == 0xABU) && (left[3] == 0x89U));
    CHECK(stl_bytes_get_u32(left) == 0x89ABCDEFU);
    stl_bytes_put_u64(left, 0x0123456789ABCDEFU);
    for (i = 0U; i < 8U; i++)
    {
        CHECK(left[i] == (uint8_t)(0x0123456789ABCDEFU >> (8U * i)));
    }
    CHECK(stl_bytes_get_u64(left) == 0x0123456789ABCDEFU);

    CASE("STL-R01", "a difference in any single bit is noticed when tags are compared");
    memset(left, 0x5A, sizeof(left));
    for (i = 0U; i < (8U * sizeof(left)); i++)
    {
        memcpy(right, left, sizeof(left));
        CHECK(stl_bytes_equal(left, right, sizeof(left)));
        right[i / 8U] ^= (uint8_t)(1U << (i % 8U));
        CHECK(!stl_bytes_equal(left, right, sizeof(left)));
        CHECK(!stl_bytes_are(right, 0x5AU, sizeof(right)));
    }
    stl_bytes_wipe(left, sizeof(left));
    CHECK(stl_bytes_are(left, 0U, sizeof(left)));
}

void suite_crypto(void)
{
    test_published_digests();
    test_published_tags();
    test_calculated_vectors();
    test_bytes();
}
