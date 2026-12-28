# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
#
# Cortex-M7 without an operating system, GNU Arm Embedded toolchain.

set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR cortex-m7)
set(CMAKE_C_COMPILER arm-none-eabi-gcc)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(CMAKE_C_FLAGS_INIT "-mcpu=cortex-m7 -mthumb -ffreestanding")
