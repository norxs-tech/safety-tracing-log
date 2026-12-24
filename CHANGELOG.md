# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The version numbers
follow [Semantic Versioning](https://semver.org/). The flash format has a version of its own, see
[docs/format.md](docs/format.md).

## [Unreleased]

## [0.1.1] - 2026-12-24

### Fixed

- An object that somebody had set back to the value before the newest approved change was taken
  for a change interrupted by a power failure. `stl_guard_start()` wrote the approved value again
  and released the machine, and the log contained `CHANGE_FINISHED` instead of the deviation. Such
  an object is now a deviation like any other: it is recorded, and the machine is not released.

### Changed

- The anchor holds the number of a change that has not reached its object yet, in four bytes that
  were zero before. Its size and the version of the flash format stay the same. An approved change
  stores the anchor twice.
- An anchor of version 0.1.0 has no open change. If power failed during a change under 0.1.0 and
  the device starts with 0.1.1 next, the start reports a deviation, and the object needs an
  approved change.
- `tools/mutate.py` first tests the unchanged library with the sanitizers. Before, a sanitizer that
  did not start on a machine made every surviving change look as if it had been found.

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
