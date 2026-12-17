# SOC-001 detection engineering notes

## Detection objective

Identify **three or more unique** Windows failed logon events (4625) for the **same target username on the same host**, within an aligned five-minute time bucket. The alert identifies behavior meriting triage; it does **not** certify a malicious attack.

## Query

See [the tested SPL rule](../detections/SOC-001_Repeated_Authentication_Failures.spl).

| Element | Purpose | Engineering caveat |
|---|---|---|
| `EventCode=4625` | Select failed Windows logons | Confirm equivalent field name for other ingestion formats |
| `mvindex(Account_Name,-1)` | Extract target name from multi-value field observed in lab | Field ordering is source/extraction-specific; normalize before production |
| `bin _time span=5m` | Bucket records by fixed 5-minute intervals | Cross-boundary bursts may be missed |
| `dc(RecordNumber)` | Count distinct Windows record identifiers per group | Validate nonempty field and index/host uniqueness in broader deployments |
| `stats ... BY _time host target_user` | Aggregate by time, host, account | Does not group by IP or authentication origin |
| `failed_attempts >= 3` | Threshold for a result | Low threshold likely noisy outside lab |

## Observed validation

- 17 Dec 2026 at **18:52:47 IST**: three fresh local Event ID 4625 records verified via PowerShell (`5036383`, `5036384`, `5036385`).
- 17 Dec 2026 at **18:55:01 IST**: SOC-001 scheduled alert fired automatically.
- Triggered search returned `target_user=SOC-Lab-A`, `failed_attempts=3` for the 18:50–18:55 bucket.

**Do not interpret the test as a confirmed brute-force attack or account compromise.** A nonexistent lab identity was used.

## Tuning opportunities (not implemented)

- Replace positional multi-value extraction with reliably parsed target-account fields.
- Consider a rolling lookback with overlap or a stream-based approach to reduce time-bucket boundary loss.
- Correlate failed logons with 4624 (success), 4740 (lockout), Logon_Type and source network information when present.
- Filter known misconfigured systems with auditable exceptions and documented baselines.
- Add host/account severity context, suppression rules and runbook links.

## ATT&CK mapping

[MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) is related to the *detection use case*; adversary activity was not established by this controlled test.
