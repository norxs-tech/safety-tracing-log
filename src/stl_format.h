/**
 * @file      stl_format.h
 * @brief     Layout of records, anchor and statement, and the keys. Private to the library.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 *
 * docs/format.md describes the same layout for the authors of other readers.
 */

#ifndef STL_FORMAT_H
#define STL_FORMAT_H

#include "stl/stl_log.h"

/** Bytes of a record that its tag covers. The tag follows them. */
#define STL_RECORD_TAG_OFFSET (128U)

/** @brief Writes all fields of a record except the tag, whose bytes stay as they are. */
void stl_format_put_record(const stl_record_t *record, uint8_t raw[STL_RECORD_SIZE]);

/**
 * @brief Reads a record. The tag is not verified.
 * @return False if the bytes are not a record of this format version.
 */
bool stl_format_get_record(const uint8_t raw[STL_RECORD_SIZE], stl_record_t *record);

/** @brief Writes an anchor including its checksum. */
void stl_format_put_anchor(const stl_anchor_t *anchor, uint8_t raw[STL_ANCHOR_SIZE]);

/**
 * @brief Reads an anchor.
 * @return False if the checksum or the format version is wrong.
 */
bool stl_format_get_anchor(const uint8_t raw[STL_ANCHOR_SIZE], stl_anchor_t *anchor);

/** @brief Writes a statement about the anchor, including its tag. */
void stl_format_put_statement(const stl_anchor_t *anchor,
                              const uint8_t device_id[STL_DEVICE_ID_SIZE],
                              const uint8_t nonce[STL_NONCE_SIZE], uint8_t raw[STL_STATEMENT_SIZE]);

/** @brief Calculates the tag of a record from the key of the anchor. */
void stl_format_seal(const uint8_t key[STL_KEY_SIZE], const uint8_t raw[STL_RECORD_SIZE],
                     uint8_t tag[STL_DIGEST_SIZE]);

/** @brief Replaces the key of a record by the key of the next record. */
void stl_format_next_key(uint8_t key[STL_KEY_SIZE]);

/** @brief Digest that takes the place of the previous record for record number zero. */
void stl_format_genesis(const uint8_t device_id[STL_DEVICE_ID_SIZE],
                        uint8_t digest[STL_DIGEST_SIZE]);

#endif /* STL_FORMAT_H */
