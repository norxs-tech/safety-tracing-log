## Summary

<!-- What does this change do, and why? -->

Closes #

## Checklist

- [ ] The change belongs to a requirement in `evidence/requirements.toml`
- [ ] New or changed behaviour has a test that fails without the change
- [ ] All tests pass with AddressSanitizer and UndefinedBehaviorSanitizer
- [ ] `tools/check_misra.py` and `tools/check_target.py` report no finding
- [ ] Lines, branches and MC/DC of `src/` stay at 100 %, `tools/mutate.py` finds every planted error
- [ ] The flash format is unchanged, or its version and `docs/format.md` have changed
- [ ] `docs/threat-analysis.md` is updated if an attack, a measure or a condition changes
- [ ] `evidence-graph check` has no finding, the lock file is updated
- [ ] `CHANGELOG.md` and the bill of materials are updated (`python3 tools/generate_sbom.py`)

Please report vulnerabilities in private, see `SECURITY.md`.
