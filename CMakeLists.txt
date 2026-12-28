# SPDX-License-Identifier: Apache-2.0
# (c) 2026 norxs Technology LLC
#
# safety-tracing-log
#
#   cmake -B build -G Ninja -DSTL_SANITIZE=ON
#   cmake --build build
#   ctest --test-dir build --output-on-failure

cmake_minimum_required(VERSION 3.20)

project(safety-tracing-log
    VERSION 0.1.4
    DESCRIPTION "Tracing log for safety parameters and safety software"
    LANGUAGES C)

# The library names its version in the header. It has to be the one of the project.
file(STRINGS include/stl/stl_types.h STL_VERSION_LINES REGEX "^#define STL_VERSION_(MAJOR|MINOR|PATCH) ")
string(REGEX MATCHALL "[0-9]+" STL_VERSION_NUMBERS "${STL_VERSION_LINES}")
list(JOIN STL_VERSION_NUMBERS "." STL_HEADER_VERSION)
if(NOT STL_HEADER_VERSION STREQUAL PROJECT_VERSION)
    message(FATAL_ERROR "stl_types.h names version ${STL_HEADER_VERSION}, the project is ${PROJECT_VERSION}")
endif()

option(STL_BUILD_TESTS "Build tests and example, host only" ON)
option(STL_SANITIZE "AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(STL_COVERAGE "Instrumentation for gcov" OFF)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(stl_warnings INTERFACE)
target_compile_options(stl_warnings INTERFACE
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wshadow -Wundef -Wcast-qual -Wcast-align
    -Wmissing-prototypes -Wstrict-prototypes -Wold-style-definition
    -Wwrite-strings -Wvla -Wformat=2 -Wdouble-promotion)

add_library(stl STATIC
    src/stl_bytes.c
    src/stl_format.c
    src/stl_guard.c
    src/stl_hmac.c
    src/stl_log.c
    src/stl_sha256.c)
target_include_directories(stl PUBLIC include PRIVATE src)
target_link_libraries(stl PRIVATE stl_warnings)
target_compile_options(stl PRIVATE -ffunction-sections -fdata-sections -fstack-usage)

# The wiping of the stack relies on calls between files. Link-time optimization would merge them.
target_compile_options(stl PRIVATE -fno-lto)
set_target_properties(stl PROPERTIES INTERPROCEDURAL_OPTIMIZATION OFF)

if(STL_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all)
    add_link_options(-fsanitize=address,undefined)
    target_compile_options(stl PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all)
    # AddressSanitizer wants -O1 at least. Without optimization its frames are several times as large.
    target_compile_options(stl PRIVATE $<$<NOT:$<CONFIG:Release,RelWithDebInfo,MinSizeRel>>:-O1>)
endif()

if(STL_COVERAGE)
    target_compile_options(stl PRIVATE --coverage -O0)
    target_link_options(stl PUBLIC --coverage)
endif()

if(STL_BUILD_TESTS)
    enable_testing()
    find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)

    add_executable(stl_tests
        tests/main.c
        tests/sim.c
        tests/test_content.c
        tests/test_crypto.c
        tests/test_forged.c
        tests/test_guard.c
        tests/test_log.c
        tests/test_ports.c
        tests/test_power.c
        tests/test_random.c
        tests/test_tamper.c
        tests/test_wipe.c)
    target_include_directories(stl_tests PRIVATE src)
    target_link_libraries(stl_tests PRIVATE stl stl_warnings)

    foreach(suite crypto content log power tamper forged guard ports wipe random)
        add_test(NAME ${suite} COMMAND stl_tests ${suite})
    endforeach()
    # AddressSanitizer can move local variables to the heap. This suite searches the stack.
    set_tests_properties(wipe PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=0")

    add_executable(stl_image_tool tests/image_tool.c tests/sim.c)
    target_include_directories(stl_image_tool PRIVATE src)
    target_link_libraries(stl_image_tool PRIVATE stl stl_warnings)
    add_test(NAME verifier COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_verifier.py $<TARGET_FILE:stl_image_tool>)

    add_executable(stl_example examples/drive.c)
    target_link_libraries(stl_example PRIVATE stl stl_warnings)
    add_test(NAME example COMMAND stl_example ${CMAKE_CURRENT_BINARY_DIR})
    set_tests_properties(example PROPERTIES FIXTURES_SETUP example_files)
    add_test(NAME example_verified COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tools/stl_verify.py drive.flash --sector-size 4096
        --key @drive.key --device-id @drive.id --statement drive.statement --nonce @drive.nonce)
    set_tests_properties(example_verified PROPERTIES FIXTURES_REQUIRED example_files
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})

    # Size, stack and symbols of the Cortex-M7 build. Needs the cross compiler.
    find_program(STL_ARM_GCC arm-none-eabi-gcc)
    if(STL_ARM_GCC)
        add_test(NAME target COMMAND Python3::Interpreter
            ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_target.py)
    endif()
endif()
