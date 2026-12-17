# SOC-001 — Repeated Windows Authentication Failures

**Investigation:** Authorized Windows authentication detection validation  
**Date:** 17 December 2026 (IST)  
**Case disposition:** Closed — controlled simulation; detection validated; **no confirmed account compromise**  
**Platforms:** Windows 11, Windows Security auditing, PowerShell, Splunk Enterprise  
**Review status:** Lab investigation documentation; no forensic chain-of-custody certification.

> **Public evidence note:** This report documents a controlled laboratory. A privacy-reviewed screenshot of the final **18:55:01 IST** scheduled alert is [published in the evidence gallery](../assets/evidence/01-final-alert-trigger-1855.png). A separate final triggered-search results screenshot is **not** published. No raw Security event log, password, authentication secret or unredacted desktop capture is included.

## Executive summary

A controlled test generated three failed Windows authentication events against nonexistent lab user `SOC-Lab-A`. Windows logged Event ID **4625** three times at **18:52:47 IST** on 17 December 2026. Native Windows Security log input forwarded the events to Splunk's `soc_lab` index with sourcetype `WinEventLog:Security`. The enabled scheduled alert **SOC-001 — Repeated Windows Authentication Failures** fired at **18:55:01 IST**. Its triggered search returned one grouping with `target_user=SOC-Lab-A` and `failed_attempts=3` for the **18:50–18:55 IST** window.

**Validated:** event generation, native ingestion, SPL correlation, scheduled alert trigger and analyst review.  
**Not established:** external attacker identity, malicious password guessing, successful unauthorized login, lateral movement, data loss or compromise.

## Case metadata

| Field | Value |
|---|---|
| Case ID | SOC-001 |
| Host | One Windows 11 endpoint (sanitized: `LAB-WIN11`) |
| Source | `WinEventLog:Security` |
| Index | `soc_lab` |
| Windows event | 4625 — Failed Logon |
| Target username | `SOC-Lab-A` (nonexistent lab account) |
| Rule threshold | At least 3 distinct record numbers per host/account/fixed five-minute bucket |
| Schedule | `*/5 * * * *` |
| Alert condition | Number of Results > 0 |
| Action | Add to Triggered Alerts |
| Lab severity | Medium (exercise-only priority; not a formal production severity) |

## Architecture

```text
Authorized local failed-login simulation
             |
             v
Windows Security Log (Event ID 4625)
             |
             v
Splunk native Windows Event Log input
  index=soc_lab / sourcetype=WinEventLog:Security
             |
             v
SPL aggregation + 5-minute scheduled SOC-001 alert
             |
        +----+----+
        v         v
  Triggered    Monitoring dashboard
  alert        (8 panels)
        |
        v
  Analyst verification and case documentation
```

**Important distinction:** Early development used a PowerShell exporter, a local `auth-events.csv` file and the `csv` sourcetype for a proof of concept. The **final** 18:55 alert used native `WinEventLog:Security` ingestion; no CSV upload was needed for that test.

## Detection rule (verified in Splunk results)

```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| bin _time span=5m
| stats dc(RecordNumber) AS failed_attempts BY _time host target_user
| where failed_attempts >= 3
| sort - _time
```

The Windows `EventCode=4625` filter selects failed logons. `Account_Name` was a multi-value field in the observed lab searches; `mvindex(Account_Name,-1)` selected the target account based on its observed extraction order. `bin _time span=5m` creates **aligned** five-minute intervals, not sliding windows. `dc(RecordNumber)` counts distinct event record numbers within each host/account/time grouping. `where failed_attempts >= 3` returns groups above the test threshold. Validate target-field extraction and record uniqueness assumptions before using this query in production.

## Verified event timeline

All timestamps in India Standard Time (UTC+05:30).

| Timestamp | Evidence | Finding |
|---|---|---|
| Before 18:52:47, 17 Dec | Administrator PowerShell | `$testStart` recorded; intentional invalid-identity logon test started |
| **18:52:47, 17 Dec** | PowerShell `Get-WinEvent` | Three events, Event ID 4625, target `SOC-Lab-A` |
| **18:55:01, 17 Dec** | Splunk SOC-001 Trigger History | New scheduled alert trigger |
| 18:50–18:55, 17 Dec | Splunk triggered-search results | One account/host bucket, `failed_attempts=3` |

**Verified Windows Record IDs:** `5036383`, `5036384`, `5036385`. The 18:55 trigger followed the recorded failures by approximately 2 minutes 14 seconds. This is an observed laboratory interval, not a contractual detection latency.

## Windows event interpretation

Event ID 4625 records a failed authentication attempt. An earlier lab event inspection displayed **Logon Type 2 (Interactive)** and failure status/substatus `0xC000006D` / `0xC0000064` (unknown or incorrect username). The three final 18:52:47 records were verified by timestamp, event ID, record ID and target, but their individual status/substatus fields were **not separately exported**. Do not assume those earlier codes apply identically to all three final events.

Prior account checks showed `SOC-Lab-A` and `SOC-Lab-B` were not local users. This test therefore does not prove password guessing against an existing valid user. No reliable external source IP or attacker identity is established.

## Dashboard investigation snapshot

A saved **Windows Authentication Monitoring** dashboard displayed eight populated panels (last-24-hour view):

| Panel | Observed result |
|---|---|
| Total Failed Authentication Attempts | **15** Event ID 4625 records |
| Failed Authentication Attempts Over Time | Visible clustered spikes |
| Top Targeted Usernames | `SOC-Lab-A`: **14**; `SOC-Lab-B`: **1** |
| Failed Authentication Attempts by Host | **15** events on one Windows host |
| Total Successful Authentication Attempts | **276** Event ID 4624 records (not 276 unique people) |
| Failed Authentication by Logon Type | Populated pie chart |
| Repeated Authentication Failure Detection | Populated grouped detection table |
| Recent Failed Authentication Events | Populated event-detail table |

These are **dashboard snapshot counts** spanning earlier controlled tests. They are not the three-event final trigger total and do not imply confirmed malicious activity.

## Investigation assessment and disposition

**Observed:** 3 local lab login failures, distinct Windows record identifiers, corresponding Splunk aggregation and automatic alert.  
**Assessment:** The rule successfully detected repeated failures as designed. The matching condition is a triage signal; similar real-world telemetry can arise from user mistakes, stale service credentials, invalid usernames, misconfigurations or adversarial guessing.  
**Disposition:** **Closed — authorized simulation / successful SOC-001 validation.**  
**Containment / eradication / recovery:** None documented or required as part of this controlled test. No production remediation was performed.

**Related MITRE ATT&CK context:** T1110 (Brute Force) is a reasonable *detection-use-case association*, not proof of a malicious T1110 attack. T1110.001 (Password Guessing) is conceptually related but was not demonstrated against a valid account.

## Limitations and improvements

1. Aligned five-minute buckets can miss three failures that straddle adjacent buckets but occur in under five elapsed minutes.
2. `mvindex(Account_Name,-1)` is specific to the observed Splunk field extraction; validate a normalized `TargetUserName` mapping.
3. The search does not correlate source IP, workstation, network authentication method, account validity or subsequent successful logons.
4. Scheduled searches may be affected by event ingestion latency; review offset/overlap and deduplication.
5. Three failures can be a noisy threshold in production. Tune using baselines and account/host criticality.
6. Store original `.evtx` records, hashes, sanitized screenshots, search job metadata, and a contemporaneous analyst timeline for formal evidence quality.
7. Correlate Event IDs 4625, 4624 and 4740 where available, following organizational privacy, monitoring and response procedures.

## Evidence register

| ID | Recorded evidence | Availability |
|---|---|---|
| E-01 | PowerShell output showing three fresh 4625 events | Viewed in conversation; no source `.evtx` bundle |
| E-02 | Record IDs 5036383, 5036384, 5036385 | Transcribed from verified PowerShell output |
| E-03 | SOC-001 trigger at 18:55:01 | [Sanitized image published](../assets/evidence/01-final-alert-trigger-1855.png); hash in [evidence register](../assets/evidence/README.md) |
| E-04 | Trigger result showing `failed_attempts=3` | Viewed in the project conversation; separate final-results PNG not published |
| E-05 | Native ingestion searches against `soc_lab` | Screenshots in project conversation |
| E-06 | Eight-panel monitoring dashboard | Screenshots in project conversation |
| E-07 | Audit policy: Logon Success and Failure | Administrator PowerShell output |
| E-08 | Earlier CSV proof-of-concept | Historical test only, not proof of final live alert |

**Evidence integrity:** No screenshot has been fabricated or substituted. The [final alert image](../assets/evidence/01-final-alert-trigger-1855.png) shows the **18:55:01** trigger; an [earlier screenshot](../assets/evidence/02-earlier-alert-trigger-history.png) showing **17:35** trigger history is labeled as an earlier test. The report is a lab investigation account, not an independently validated forensic chain-of-custody package.

## Selected verification command (credentials omitted)

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
    StartTime = $testStart
} -ErrorAction SilentlyContinue |
Where-Object { $_.Message -match 'SOC-Lab-A' } |
Select-Object TimeCreated, Id, RecordId
```

## References

1. Microsoft Learn, [Event 4625 — An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625).
2. NIST, [SP 800-61 Revision 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) (April 2025).
3. MITRE ATT&CK, [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/).
4. MITRE ATT&CK, [T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/).

**Document version:** 1.0 • **Case type:** Educational SOC detection validation • **Public repository:** `Karanveershinde/windows-auth-detection`.
