# Final SOC-001 alert — provenance and scope

## Published artifact

**Image:** [assets/evidence/01-final-alert-trigger-1855.png](../../assets/evidence/01-final-alert-trigger-1855.png)

**Source:** User-supplied Splunk Enterprise screenshot of the SOC-001 alert details page, captured after the validation exercise.

**Observed content:** Enabled scheduled alert `SOC-001 - Repeated Windows Authentication Failures`; first Trigger History entry at **2026-12-17 18:55:01 India Standard Time**; earlier 17:35/17:30 triggers beneath it.

**Redaction:** Browser/context areas cropped. The local Splunk account-owner field was obscured with opaque background pixels before publishing. No synthetic event content added.

**Published image SHA-256:** `d848b44e1802658a366fa25752137661ad4ddef626e5fcacf62d6edbee1fade7`

## Complementary observed result

The separate triggered-search screenshot shown in the project conversation returned a grouping for target `SOC-Lab-A`, `failed_attempts=3`, in the **18:50–18:55 IST** interval. This second screenshot was not committed as an editable PNG; the observation is recorded in the [investigation report](../SOC-001_Investigation_Report.md).

## Evidence boundaries

The earlier 17:35 history screenshot is not evidence of the separate 18:55 test. This is a controlled security simulation, not proof of a hostile attack or account compromise. No raw Security log or user credential is published.
