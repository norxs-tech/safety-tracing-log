/**
 * @file      stl_bytes.c
 * @brief     Copying, comparing and encoding of bytes.
 * @project   safety-tracing-log
 * @copyright (c) 2026 norxs Technology LLC
 * @license   SPDX-License-Identifier: Apache-2.0
 */

#include "stl_bytes.h"

/*
 * Bytes of stack to wipe. The frames of a 64-bit processor are about twice as large. The options of
 * the compiler can define a larger number.
 */
#ifndef STL_STACK_AREA
#if defined(UINTPTR_MAX) && (UINTPTR_MAX > 0xFFFFFFFFU)
#define STL_STACK_AREA (640U)
#else
#define STL_STACK_AREA (320U)
#endif
#endif

void stl_bytes_copy(uint8_t *to, const uint8_t *from, uint32_t length)
{
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        to[i] = from[i];
    }
}

void stl_bytes_fill(uint8_t *to, uint8_t value, uint32_t length)
{
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        to[i] = value;
    }
}

void stl_bytes_wipe(uint8_t *data, uint32_t length)
{
    /* A write through a volatile pointer is a side effect and has to stay in the program. */
    volatile uint8_t *const target = data;
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        target[i] = 0U;
    }
}

void stl_bytes_wipe_stack(void)
{
    uint8_t area[STL_STACK_AREA];

    stl_bytes_wipe(area, STL_STACK_AREA);
}

bool stl_bytes_equal(const uint8_t *left, const uint8_t *right, uint32_t length)
{
    uint32_t difference = 0U;
    uint32_t i;

    /* No early exit: the time must not tell how many leading bytes of a tag are right. */
    for (i = 0U; i < length; i++)
    {
        difference |= (uint32_t)left[i] ^ (uint32_t)right[i];
    }

    return (difference == 0U);
}

bool stl_bytes_are(const uint8_t *data, uint8_t value, uint32_t length)
{
    bool same = true;
    uint32_t i;

    for (i = 0U; i < length; i++)
    {
        if (data[i] != value)
        {
            same = false;
        }
    }

    return same;
}

void stl_bytes_put_u16(uint8_t *to, uint16_t value)
{
    const uint32_t wide = (uint32_t)value;

    to[0] = (uint8_t)(wide & 0xFFU);
    to[1] = (uint8_t)((wide >> 8U) & 0xFFU);
}

void stl_bytes_put_u32(uint8_t *to, uint32_t value)
{
    to[0] = (uint8_t)(value & 0xFFU);
    to[1] = (uint8_t)((value >> 8U) & 0xFFU);
    to[2] = (uint8_t)((value >> 16U) & 0xFFU);
    to[3] = (uint8_t)((value >> 24U) & 0xFFU);
}

void stl_bytes_put_u64(uint8_t *to, uint64_t value)
{
    const uint32_t low = (uint32_t)(value & 0xFFFFFFFFU);
    const uint32_t high = (uint32_t)(value >> 32U);

    stl_bytes_put_u32(&to[0], low);
    stl_bytes_put_u32(&to[4], high);
}

uint16_t stl_bytes_get_u16(const uint8_t *from)
{
    const uint32_t low = (uint32_t)from[0];
    const uint32_t high = (uint32_t)from[1];

    return (uint16_t)(low | (high << 8U));
}

uint32_t stl_bytes_get_u32(const uint8_t *from)
{
    const uint32_t byte0 = (uint32_t)from[0];
    const uint32_t byte1 = (uint32_t)from[1];
    const uint32_t byte2 = (uint32_t)from[2];
    const uint32_t byte3 = (uint32_t)from[3];

    return byte0 | (byte1 << 8U) | (byte2 << 16U) | (byte3 << 24U);
}

uint64_t stl_bytes_get_u64(const uint8_t *from)
{
    const uint64_t low = (uint64_t)stl_bytes_get_u32(&from[0]);
    const uint64_t high = (uint64_t)stl_bytes_get_u32(&from[4]);

    return low | (high << 32U);
}
