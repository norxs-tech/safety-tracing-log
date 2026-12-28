# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.4 and later | Yes |
| before 0.1.4 | No. These versions are withdrawn, see [CHANGELOG.md](CHANGELOG.md) |

## Reporting a vulnerability

Please do not open a public issue.

| Channel | Address |
|---|---|
| Email | security@norxs.com, subject prefix `[SECURITY]` |
| GitHub | *Security* tab, *Report a vulnerability* |

Helpful are the version or commit, the function, the steps to reproduce it, and what an attacker
gains. Say whether you want to be named.

| Phase | Target |
|---|---|
| Confirmation of receipt | 2 business days |
| First assessment | 10 business days |
| News about the progress | every 14 days |
| Correction or measure for critical and high severity | 90 days after the assessment |
| Publication | agreed with the reporter |

## What is of interest here

- A changed, missing or added record that `stl_log_check()` or `tools/stl_verify.py` accepts
- A change of an object without a valid approval, or with an approval that was used before
- A release of the machine although an object differs from its approved value
- A sequence of power failures or port errors after which log and object contradict each other
- A way to stop approved changes without having an approval
- Input to the verifier that makes it stop or run without end

Attacks that need control over the firmware or the secure storage are described in
[docs/threat-analysis.md](docs/threat-analysis.md), sections 2 and 4. An attack that gets further
than written there is of interest.
