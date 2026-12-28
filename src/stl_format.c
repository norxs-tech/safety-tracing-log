/**
 * @file      stl_format.c
 * @brief     Layout of records, anchor and statement, and the keys.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include "stl_format.h"

#include "stl/stl_sha256.h"
#include "stl_bytes.h"

/* Version of all layouts in this file. */
#define FORMAT_VERSION ((uint8_t)1U)

/* Offsets in a record. */
#define REC_MAGIC    (0U)
#define REC_VERSION  (2U)
#define REC_EVENT    (3U)
#define REC_OUTCOME  (4U)
#define REC_CLOCK    (5U)
#define REC_REPEAT   (6U)
#define REC_SEQUENCE (8U)
#define REC_CHANGE   (12U)
#define REC_TIME     (16U)
#define REC_ACTOR    (24U)
#define REC_OBJECT   (28U)
#define REC_BEFORE   (32U)
#define REC_AFTER    (64U)
#define REC_PREVIOUS (96U)

/* Offsets in the anchor. */
#define ANC_MAGIC          (0U)
#define ANC_VERSION        (4U)
#define ANC_COUNT          (8U)
#define ANC_NEXT_SLOT      (12U)
#define ANC_FIRST_SEQUENCE (16U)
#define ANC_FIRST_SLOT     (20U)
#define ANC_BASE_SEQUENCE  (24U)
#define ANC_BASE_SLOT      (28U)
#define ANC_CHANGE         (32U)
#define ANC_OPEN_CHANGE    (36U)
#define ANC_KEY            (40U)
#define ANC_HEAD           (72U)
#define ANC_CHECKSUM       (104U)

/* Offsets in a statement. */
#define STA_MAGIC          (0U)
#define STA_VERSION        (4U)
#define STA_COUNT          (8U)
#define STA_FIRST_SEQUENCE (12U)
#define STA_BASE_SEQUENCE  (16U)
#define STA_CHANGE         (20U)
#define STA_DEVICE         (24U)
#define STA_HEAD           (40U)
#define STA_NONCE          (72U)
#define STA_TAG            (104U)

/* Marks at the start of the three layouts: "TL", "TLAN" and "TLST" in flash. */
#define MAGIC_RECORD    ((uint16_t)0x4C54U)
#define MAGIC_ANCHOR    (0x4E414C54U)
#define MAGIC_STATEMENT (0x54534C54U)

/* Purposes of a derived key. One key never serves two purposes. */
#define PURPOSE_SEAL      ((uint8_t)1U)
#define PURPOSE_NEXT      ((uint8_t)2U)
#define PURPOSE_STATEMENT ((uint8_t)3U)

#define LABEL_SIZE        (8U)

/** @brief Derives the key for one purpose from the key of the anchor. */
static void derive(const uint8_t key[STL_KEY_SIZE], uint8_t purpose, uint8_t derived[STL_KEY_SIZE])
{
    /* "TL-KDF" and the format version, then the purpose. */
    const uint8_t label[LABEL_SIZE] = {0x54U, 0x4CU, 0x2DU,          0x4BU,
                                       0x44U, 0x46U, FORMAT_VERSION, purpose};

    stl_hmac_sha256(key, STL_KEY_SIZE, label, LABEL_SIZE, derived);
}

/** @brief Checksum of an anchor. A key is a part of the input, so the stack is wiped afterwards. */
static void checksum_anchor(const uint8_t raw[STL_ANCHOR_SIZE], uint8_t checksum[STL_DIGEST_SIZE])
{
    stl_sha256_t hash;

    stl_sha256_start(&hash);
    stl_sha256_update(&hash, raw, ANC_CHECKSUM);
    stl_sha256_finish(&hash, checksum);
    stl_bytes_wipe_stack();
}

void stl_format_put_record(const stl_record_t *record, uint8_t raw[STL_RECORD_SIZE])
{
    stl_bytes_put_u16(&raw[REC_MAGIC], MAGIC_RECORD);
    raw[REC_VERSION] = FORMAT_VERSION;
    raw[REC_EVENT] = record->entry.event;
    raw[REC_OUTCOME] = record->entry.outcome;
    raw[REC_CLOCK] = record->clock;
    stl_bytes_put_u16(&raw[REC_REPEAT], record->entry.repeat);
    stl_bytes_put_u32(&raw[REC_SEQUENCE], record->sequence);
    stl_bytes_put_u32(&raw[REC_CHANGE], record->change);
    stl_bytes_put_u64(&raw[REC_TIME], record->time);
    stl_bytes_put_u32(&raw[REC_ACTOR], record->entry.actor);
    stl_bytes_put_u32(&raw[REC_OBJECT], record->entry.object);
    stl_bytes_copy(&raw[REC_BEFORE], record->entry.before, STL_VALUE_SIZE);
    stl_bytes_copy(&raw[REC_AFTER], record->entry.after, STL_VALUE_SIZE);
    stl_bytes_copy(&raw[REC_PREVIOUS], record->previous, STL_DIGEST_SIZE);
}

bool stl_format_get_record(const uint8_t raw[STL_RECORD_SIZE], stl_record_t *record)
{
    const bool known = (stl_bytes_get_u16(&raw[REC_MAGIC]) == MAGIC_RECORD) &&
                       (raw[REC_VERSION] == FORMAT_VERSION);

    record->entry.event = raw[REC_EVENT];
    record->entry.outcome = raw[REC_OUTCOME];
    record->clock = raw[REC_CLOCK];
    record->entry.repeat = stl_bytes_get_u16(&raw[REC_REPEAT]);
    record->sequence = stl_bytes_get_u32(&raw[REC_SEQUENCE]);
    record->change = stl_bytes_get_u32(&raw[REC_CHANGE]);
    record->time = stl_bytes_get_u64(&raw[REC_TIME]);
    record->entry.actor = stl_bytes_get_u32(&raw[REC_ACTOR]);
    record->entry.object = stl_bytes_get_u32(&raw[REC_OBJECT]);
    stl_bytes_copy(record->entry.before, &raw[REC_BEFORE], STL_VALUE_SIZE);
    stl_bytes_copy(record->entry.after, &raw[REC_AFTER], STL_VALUE_SIZE);
    stl_bytes_copy(record->previous, &raw[REC_PREVIOUS], STL_DIGEST_SIZE);

    return known;
}

void stl_format_put_anchor(const stl_anchor_t *anchor, uint8_t raw[STL_ANCHOR_SIZE])
{
    stl_bytes_fill(raw, 0U, STL_ANCHOR_SIZE);
    stl_bytes_put_u32(&raw[ANC_MAGIC], MAGIC_ANCHOR);
    raw[ANC_VERSION] = FORMAT_VERSION;
    stl_bytes_put_u32(&raw[ANC_COUNT], anchor->count);
    stl_bytes_put_u32(&raw[ANC_NEXT_SLOT], anchor->next_slot);
    stl_bytes_put_u32(&raw[ANC_FIRST_SEQUENCE], anchor->first_sequence);
    stl_bytes_put_u32(&raw[ANC_FIRST_SLOT], anchor->first_slot);
    stl_bytes_put_u32(&raw[ANC_BASE_SEQUENCE], anchor->base_sequence);
    stl_bytes_put_u32(&raw[ANC_BASE_SLOT], anchor->base_slot);
    stl_bytes_put_u32(&raw[ANC_CHANGE], anchor->change);
    stl_bytes_put_u32(&raw[ANC_OPEN_CHANGE], anchor->open_change);
    stl_bytes_copy(&raw[ANC_KEY], anchor->key, STL_KEY_SIZE);
    stl_bytes_copy(&raw[ANC_HEAD], anchor->head, STL_DIGEST_SIZE);
    checksum_anchor(raw, &raw[ANC_CHECKSUM]);
}

bool stl_format_get_anchor(const uint8_t raw[STL_ANCHOR_SIZE], stl_anchor_t *anchor)
{
    uint8_t checksum[STL_DIGEST_SIZE];
    bool intact;

    checksum_anchor(raw, checksum);
    intact = stl_bytes_equal(checksum, &raw[ANC_CHECKSUM], STL_DIGEST_SIZE);

    anchor->count = stl_bytes_get_u32(&raw[ANC_COUNT]);
    anchor->next_slot = stl_bytes_get_u32(&raw[ANC_NEXT_SLOT]);
    anchor->first_sequence = stl_bytes_get_u32(&raw[ANC_FIRST_SEQUENCE]);
    anchor->first_slot = stl_bytes_get_u32(&raw[ANC_FIRST_SLOT]);
    anchor->base_sequence = stl_bytes_get_u32(&raw[ANC_BASE_SEQUENCE]);
    anchor->base_slot = stl_bytes_get_u32(&raw[ANC_BASE_SLOT]);
    anchor->change = stl_bytes_get_u32(&raw[ANC_CHANGE]);
    anchor->open_change = stl_bytes_get_u32(&raw[ANC_OPEN_CHANGE]);
    stl_bytes_copy(anchor->key, &raw[ANC_KEY], STL_KEY_SIZE);
    stl_bytes_copy(anchor->head, &raw[ANC_HEAD], STL_DIGEST_SIZE);

    return intact && (stl_bytes_get_u32(&raw[ANC_MAGIC]) == MAGIC_ANCHOR) &&
           (raw[ANC_VERSION] == FORMAT_VERSION);
}

void stl_format_put_statement(const stl_anchor_t *anchor,
                              const uint8_t device_id[STL_DEVICE_ID_SIZE],
                              const uint8_t nonce[STL_NONCE_SIZE], uint8_t raw[STL_STATEMENT_SIZE])
{
    uint8_t key[STL_KEY_SIZE];

    stl_bytes_fill(raw, 0U, STL_STATEMENT_SIZE);
    stl_bytes_put_u32(&raw[STA_MAGIC], MAGIC_STATEMENT);
    raw[STA_VERSION] = FORMAT_VERSION;
    stl_bytes_put_u32(&raw[STA_COUNT], anchor->count);
    stl_bytes_put_u32(&raw[STA_FIRST_SEQUENCE], anchor->first_sequence);
    stl_bytes_put_u32(&raw[STA_BASE_SEQUENCE], anchor->base_sequence);
    stl_bytes_put_u32(&raw[STA_CHANGE], anchor->change);
    stl_bytes_copy(&raw[STA_DEVICE], device_id, STL_DEVICE_ID_SIZE);
    stl_bytes_copy(&raw[STA_HEAD], anchor->head, STL_DIGEST_SIZE);
    stl_bytes_copy(&raw[STA_NONCE], nonce, STL_NONCE_SIZE);

    derive(anchor->key, PURPOSE_STATEMENT, key);
    stl_hmac_sha256(key, STL_KEY_SIZE, raw, STA_TAG, &raw[STA_TAG]);
    stl_bytes_wipe(key, STL_KEY_SIZE);
}

void stl_format_seal(const uint8_t key[STL_KEY_SIZE], const uint8_t raw[STL_RECORD_SIZE],
                     uint8_t tag[STL_DIGEST_SIZE])
{
    uint8_t seal_key[STL_KEY_SIZE];

    derive(key, PURPOSE_SEAL, seal_key);
    stl_hmac_sha256(seal_key, STL_KEY_SIZE, raw, STL_RECORD_TAG_OFFSET, tag);
    stl_bytes_wipe(seal_key, STL_KEY_SIZE);
}

void stl_format_next_key(uint8_t key[STL_KEY_SIZE])
{
    uint8_t next[STL_KEY_SIZE];

    derive(key, PURPOSE_NEXT, next);
    stl_bytes_copy(key, next, STL_KEY_SIZE);
    stl_bytes_wipe(next, STL_KEY_SIZE);
}

void stl_format_genesis(const uint8_t device_id[STL_DEVICE_ID_SIZE],
                        uint8_t digest[STL_DIGEST_SIZE])
{
    /* "TL-START" */
    const uint8_t label[LABEL_SIZE] = {0x54U, 0x4CU, 0x2DU, 0x53U, 0x54U, 0x41U, 0x52U, 0x54U};
    stl_sha256_t hash;

    stl_sha256_start(&hash);
    stl_sha256_update(&hash, label, LABEL_SIZE);
    stl_sha256_update(&hash, device_id, STL_DEVICE_ID_SIZE);
    stl_sha256_finish(&hash, digest);
}
