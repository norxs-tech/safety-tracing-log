# OpenChain: ISO/IEC 5230 and ISO/IEC 18974

**Project:** safety-tracing-log
**Revision:** 0.1.0
**Date:** 2026-12-24
**(c) 2026 norxs Technology LLC**

## 1. Purpose

norxs Technology LLC operates an open source program according to **ISO/IEC 5230:2020**
(license compliance) and **ISO/IEC 18974:2023** (security assurance). Both specifications
describe a program of the organisation. This document shows how this repository implements
it.

## 2. ISO/IEC 5230: License Compliance

| Clause | Subject | In this repository |
|--------|---------|--------------------|
| 3.1.1 | Policy | norxs Open Source Policy (organisation); summary in section 4 |
| 3.1.3 | Awareness | [`CONTRIBUTING.md`](../CONTRIBUTING.md): license of a contribution, own work only |
| 3.1.4 | Program scope | All public repositories of `github.com/norxs-tech` |
| 3.1.5 | License obligations | The library and the verifier contain no third-party source and need no package at run time. Compilers, cppcheck, clang-tools, QEMU and [evidence-graph](https://github.com/norxs-tech/evidence-graph) are used for tests and checks and are not distributed |
| 3.2.1 | Access | contact@norxs.com, subject `[OSS-COMPLIANCE]` |
| 3.3.1 | Bill of materials | [`sbom/safety-tracing-log-0.1.0.spdx.json`](../sbom/safety-tracing-log-0.1.0.spdx.json), SPDX 2.3, written by `tools/generate_sbom.py`. CI fails when it does not match the files |
| 3.3.2 | License compliance | One license, Apache-2.0, for everything in the repository |
| 3.4.1 | Compliance artifacts | [`LICENSE`](../LICENSE) (Apache-2.0), [`NOTICE`](../NOTICE) and the bill of materials, also part of every release |
| 3.5.1 | Contributions | [`CONTRIBUTING.md`](../CONTRIBUTING.md), section "Pull request" |

## 3. ISO/IEC 18974: Security Assurance

| Clause | Subject | In this repository |
|--------|---------|--------------------|
| 4.1.1 | Policy | This document and [`SECURITY.md`](../SECURITY.md) |
| 4.1.4 | Program scope | All public repositories of `github.com/norxs-tech` |
| 4.1.5 | Standard practice implementation | [Threat analysis](threat-analysis.md); tests with sanitizers, altered logs, power failures, planted errors, MISRA checks and CodeQL with every push; corrections described in [`CHANGELOG.md`](../CHANGELOG.md) |
| 4.2.1 | Access | security@norxs.com, times for the answer in [`SECURITY.md`](../SECURITY.md) |
| 4.3.1 | Software bill of materials | As in section 2 |
| 4.3.2 | Security assurance | There is no third-party component that would have to be monitored. The library brings its own SHA-256, checked against the example values of FIPS 180-4. Dependabot keeps the workflow actions current |

## 4. Rules

1. Every source file has an `SPDX-License-Identifier`.
2. The library has no dependency besides the C standard headers and the port of the integrator.
   Third-party source code does not become part of it.
3. A change of the files updates the bill of materials in the same pull request.

ISO/IEC 5230 and ISO/IEC 18974 are specifications for a program. This document is a statement of
norxs Technology LLC about its own repository. There is no independent assessment.

Questions: contact@norxs.com

(c) 2026 norxs Technology LLC
