# Evidence register — SOC-001 lab

These images were taken from actual Windows and Splunk screenshots shared during the authorized detection test. The repository contains **cropped, privacy-reviewed copies**, not untouched originals or generated replacement screenshots.

| File | What it supports | Boundaries |
|---|---|---|
| [01 — Final scheduled alert](01-final-alert-trigger-1855.png) | SOC-001 fired at **18:55:01 IST, 17 Dec 2026** | Shows alert history, not raw final 4625 record details |
| [02 — Earlier alert history](02-earlier-alert-trigger-history.png) | Earlier automatic triggers at **17:30/17:35 IST** | Not the final 18:55 test |
| [03 — Windows event validation](03-windows-event-validation-earlier-test.png) | PowerShell Security Event ID 4625 validation | Earlier independent log-generation check; not the final 18:52 record trio |
| [04 — Failed-login KPI](04-failed-authentication-dashboard-kpi.png) | Dashboard snapshot reporting **15** failed-logon events | Lookback snapshot, not three-event final alert |

## Capture handling

- The images are cropped or permanently redacted to exclude visible browser and local-account details identified during review.
- These are presentation-grade lab evidence, **not** an immutable forensic evidence archive.
- Keep unmodified originals private. Do not publish raw `.evtx` logs, secrets, computer profile directories or unreviewed terminal screenshots.
- The final triggered-search image showing the `failed_attempts=3` row was not included as a separate PNG; the documented result remains in the [investigation report](../../docs/SOC-001_Investigation_Report.md).

## SHA-256 checksums (published PNG bytes)

```text
d848b44e1802658a366fa25752137661ad4ddef626e5fcacf62d6edbee1fade7  01-final-alert-trigger-1855.png
94fa22a4b512386d1d4442862dfe040aaaac28cbb571a32a9381ec83c0a13a99  02-earlier-alert-trigger-history.png
3126cbf4817f15978f9a0f01d65e57ccb89d27a3e959416a65df1c07b9b2eaac  03-windows-event-validation-earlier-test.png
db7775ff6a74f4297561453c924690c9e62d4f89192b39b494c4847832b7dff4  04-failed-authentication-dashboard-kpi.png
```

## Scope statement

The screenshots demonstrate **simulation and detection validation**. They do not provide evidence of an unauthorized intrusion or real user compromise.
