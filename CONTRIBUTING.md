# Contributing

Contributions are welcome. This library stands between a person and a machine, so a change is
accepted only together with the evidence for it.

## Before you start

Open an issue for anything larger than a correction. A change of the flash format or of the
interface needs an agreement first.

## Rules for the code

| Subject | Rule |
|---|---|
| Guideline | MISRA C:2025. `python3 tools/check_misra.py` has to report 0 findings |
| Memory | No heap, no recursion, no variable of the library, no stack frame above 512 bytes |
| Control flow | One exit per function, no `goto` |
| Errors | Every result is used or cast to `void` with a comment that gives the reason |
| Types | `stdint.h` and `bool` |
| Comments | English. Say why, not what. Doxygen for every function |
| Layout | `.clang-format` |

A suppressed finding needs its reason next to the line and an entry in `docs/misra.md`.

## Rules for tests

1. Each requirement in `evidence/requirements.toml` has a test case that names it: `CASE("STL-R04", "...")`.
2. A corrected defect comes with a test that fails without the correction.
3. Lines, branches and MC/DC of `src/` stay at 100 %.
4. `python3 tools/mutate.py` reports no planted error that survives without an explanation in
   `docs/mutants.md`.
5. After the tests have passed, accept the results:

```bash
ctest --test-dir build --output-junit results.xml
evidence-graph accept build/results.xml
```

## Pull request

- Describe the reason, the effect on the requirements and the tests.
- Update `CHANGELOG.md` under `[Unreleased]`.
- Run `python3 tools/generate_sbom.py` after files were added or removed.
- By submitting a change you agree that it is licensed under the Apache License 2.0 and that it is
  your own work.

Never report a vulnerability in an issue or a pull request. See [SECURITY.md](SECURITY.md).
