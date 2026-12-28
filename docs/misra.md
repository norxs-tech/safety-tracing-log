# MISRA C:2025

The library in `src/` and `include/` is written to MISRA C:2025. This page says how each
guideline is checked, which deviations exist, and what a project adds for a statement of
compliance. It names guidelines by number only; the text is in the standard.

## 1. Tools

| Mark | Check | Run by |
|---|---|---|
| A | cppcheck 2.13 with its MISRA add-on. The add-on uses the numbers of MISRA C:2012; the numbers of the rules in question are the same in 2025 | `tools/check_misra.py` |
| C | Checks of cppcheck itself | `tools/check_misra.py` |
| G | GCC and Clang with the warnings in `CMakeLists.txt`, treated as errors | Every build |
| O | Own check, proven with planted violations | `tools/check_misra.py` |
| N | The library does not use the feature. An own check makes sure of it | `tools/check_misra.py` |
| T | Tests with AddressSanitizer, UndefinedBehaviorSanitizer and MemorySanitizer | `ctest` |
| M | `tools/check_target.py` on the Cortex-M7 build | `ctest` |
| R | Read. No tool in use decides it | Section 3 |

## 2. Guidelines

| Guideline | Check | Note |
|---|---|---|
| Dir 1.1, 1.2 | R, G | Section 3 |
| Dir 2.1 | G | |
| Dir 3.1 | O | Traceability with evidence-graph, `evidence/` |
| Dir 4.1 | T, C | |
| Dir 4.2, 4.3 | N | No assembly |
| Dir 4.4, 4.5 | R | |
| Dir 4.6 | N | `uint8_t` to `uint64_t`, `int32_t` and `bool` only |
| Dir 4.7 | A, R | Rule 17.7 finds an ignored result, not one that is misread |
| Dir 4.8 | R | Section 3 |
| Dir 4.9 | N | No macro with parameters |
| Dir 4.10 | O | |
| Dir 4.11 | N | No function of the standard library is called |
| Dir 4.12 | N, M | |
| Dir 4.13 | R | Order of `stl_log_open()` and `stl_log_close()` |
| Dir 4.14 | T, R | Values from flash, secure storage and port are checked before use |
| Dir 4.15 | N | No floating point |
| Dir 5.1 to 5.3 | N | No threads |
| Rules 1.1 to 1.5 | A, C, G | `-std=c11 -Wpedantic` |
| Rules 2.1 to 2.8 | A, C, G | Coverage of 100 % shows that no code is unreachable |
| Rules 3.1, 3.2, 4.1, 4.2 | A | |
| Rules 5.1 to 5.9 | A, C, G | |
| Rules 6.1, 6.2 | A | |
| Rule 6.3 | N | No union |
| Rules 7.1 to 7.4 | A | |
| Rules 7.5, 7.6 | N | No macros for integer constants |
| Rules 8.1 to 8.14 | A, C | |
| Rules 8.15 to 8.17 | N | |
| Rule 8.18, new in 2025 | O | The object file of all headers defines nothing |
| Rule 8.19, new in 2025 | O | |
| Rules 9.1 to 9.7 | A, C, T | |
| Rules 10.1 to 10.8 | A, G | `-Wconversion -Wsign-conversion` |
| Rules 11.1 to 11.9 | A | One false positive, section 5 |
| Rule 11.10 | N | No atomic types |
| Rule 11.11, new in 2025 | O | Eight queries on the syntax tree of Clang |
| Rules 12.1 to 12.4 | A | |
| Rules 12.5, 12.6 | N | |
| Rules 13.1 to 13.6 | A, C | |
| Rules 14.1 to 14.4 | A, C | |
| Rules 15.1 to 15.7 | A | Rule 15.5, one exit per function, is disapplied in 2025. The library keeps to it |
| Rules 16.1 to 16.7 | A | |
| Rules 17.1 to 17.8 | A, C, G, M | Recursion is checked twice |
| Rules 17.9 to 17.11 | N | |
| Rules 17.12, 17.13 | R | |
| Rules 18.1 to 18.8 | A, C, T | |
| Rules 18.9, 18.10 | R | |
| Rule 19.1 | C | |
| Rule 19.2, rule 19.3, new in 2025 | N | No union |
| Rules 20.1 to 20.14 | A, C | |
| Rules 21.1, 21.2 | A | |
| Rules 21.3 to 21.26, 22.1 to 22.20 | N | Only `stdbool.h`, `stddef.h` and `stdint.h` are included |
| Rules 23.1 to 23.8 | N | No `_Generic` |

## 3. Notes on what was read

| Guideline | Result |
|---|---|
| Dir 1.1 | The library relies on 8-bit bytes and on two's complement of `int32_t`, which `stdint.h` guarantees where the types exist. No signed value is shifted, no unsigned value above the range is cast to a signed type; see `stl_value_to_number()` |
| Dir 4.4 | No code in comments |
| Dir 4.8 | `stl_log_t` and `stl_guard_t` are visible although the application does not use the members. The caller provides the memory, so the compiler needs the size. The headers call the members private |
| Dir 4.13 | A closed log refuses every call; `test_guard.c` and `test_log.c` test it |
| Dir 1.2, rule 13.2 | `volatile` is used in one function, `stl_bytes_wipe()`. The compiler must not remove the writes that wipe a key |
| Rule 17.12 | No function of the library is used as a value. Pointers to functions come from the port |
| Rule 18.9 | No function returns a structure |

These notes come from the authors.

## 4. From these checks to a statement of compliance

A statement of compliance is made for a project and follows MISRA Compliance:2020. A project that needs
one adds:

1. A checker that covers MISRA C:2025 completely and whose fitness for the purpose is shown, for
   example by a tool qualification.
2. A comparison of section 2 with the text of the standard. The list uses the published lists of the
   guideline numbers.
3. An independent review of every guideline marked R.
4. The guideline re-categorization plan and the guideline compliance summary.

The scope is the library, `src/` and `include/`. Tests, tools and example use the standard library, and
the tests use `longjmp()` for a power failure.

## 5. Findings and deviations

| Place | Guideline | Kind | Reason |
|---|---|---|---|
| `record_event()` in `src/stl_guard.c` | 11.8 | False positive of the add-on | The guard is constant, the log it points to is not. No qualifier is removed. Suppressed in the source next to the line |

No deviation is needed.

These general messages of cppcheck are switched off in `tools/check_misra.py`. None of them is a
MISRA guideline:

| Message | Reason |
|---|---|
| `missingIncludeSystem`, `checkersReport` | Notes about cppcheck itself |
| `variableScope` | Proposes to declare variables later. The library declares them at the start of a function |
| `unusedFunction` | The interface of a library has functions that the library does not call |
