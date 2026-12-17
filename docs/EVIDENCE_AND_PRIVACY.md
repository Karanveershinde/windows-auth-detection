# Evidence handling and public repository policy

This is a public educational repository. Screenshots in the original project conversation contained browser interfaces, Splunk account details and Windows desktop context. **Original full captures are not automatically suitable for publication.**

## Reviewed publication decisions

| Source | Status | Reason / limitations |
|---|---|---|
| Final SOC-001 alert history (18:55:01 IST) | **Sanitized PNG published** | Account-owner details and browser context redacted; original alert timestamp retained |
| Earlier SOC-001 alert history (17:30/17:35 IST) | **Sanitized PNG published** | Clearly labeled as an earlier lab test |
| Earlier PowerShell Event ID 4625 verification | **Cropped PNG published** | Not presented as proof of the separate final 18:52:47 event trio |
| Splunk failed-login KPI | **Sanitized PNG published** | Shows 15-event dashboard snapshot, not final 3-event count |
| Final triggered search result (`failed_attempts=3`) | **Not published as image** | Editable source image not independently accessible in the working environment; result documented in case report |
| Architecture diagram | **Original vector published** | Drawn for explanation, not represented as a Splunk screenshot |
| Raw `.evtx`, CSV exports, passwords and tokens | **Excluded** | Sensitive local data and credentials |

Browse the [reviewed screenshot evidence and checksum manifest](../assets/evidence/README.md).

## Sanitization procedure

1. Select the portion containing relevant detection evidence, avoiding browser tabs and taskbar.
2. Permanently obscure local Splunk ownership identifiers and other identifying interface details.
3. Re-encode to PNG without carrying source image metadata.
4. Inspect the resulting image for exposed usernames, email addresses, hostnames, file paths, secrets and misleading context.
5. Record provenance, interpretation limitations and SHA-256 digests.

**Privacy is risk reduction, not an absolute security guarantee.** Evidence screenshots should undergo a fresh review before being reused in a different context.

## Publication and integrity

The evidence gallery contains selected edited screen captures—not complete system recordings or raw forensic evidence. The hashes identify the sanitized published bytes. They do not authenticate the original event collection chain or establish forensic chain of custody.

The published experiment is an **authorized simulation**. Do not interpret the alert as evidence of actual intrusion.

See [SECURITY.md](../SECURITY.md) and the [SOC-001 investigation report](SOC-001_Investigation_Report.md).
