# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers
follow [Semantic Versioning](https://semver.org/). The flash format has a version of its own, see
[docs/format.md](docs/format.md).

## [Unreleased]

## [0.1.0] - 2026-12-24

First version.

- Log in a ring of flash sectors with a digest chain, an anchor in the secure storage and a key
  per record.
- Guard for safety parameters and software images: approval, limits, safe state, record before
  change, comparison at every start.
- Recovery after a power failure at any step.
- Retention for five years, release by sector, restart of a damaged log with an approval.
- Statement about the end of the log for remote readers.
- Verifier in Python that shares no code with the library.
- Flash format version 1.
