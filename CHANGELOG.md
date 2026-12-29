# Changelog

The versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

- Badge of the OpenSSF Best Practices program in the README.

## [0.1.4] - 2026-12-28

This release replaces all earlier ones.

- Log in a ring of flash sectors with a digest chain, an anchor in the secure storage and a key per
  record.
- Guard for safety parameters and software images: approval, limits, safe state, record before change,
  comparison at every start.
- Recovery after a power failure at any step. Retention for five years, release by sector, restart of
  a damaged log with an approval.
- Statement about the end of the log for remote readers, and a verifier in Python that shares no code
  with the library.
- Flash format version 1, see [docs/format.md](docs/format.md).
- 122 test cases, 100 % of the lines and branches, MC/DC for every condition. The tests run on x86_64,
  aarch64, 32-bit Arm and s390x. The [test report](docs/test-report.md) has all results.
- Source archive, SPDX bill of materials, results of the tests, SHA-256 checksums, and signed
  attestations of the origin and of the tests.

## Earlier versions

Versions before 0.1.4 are withdrawn and must not be used: some of them contain defects in safety and
security functions.
