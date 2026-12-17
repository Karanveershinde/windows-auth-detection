<div align="center">

# Windows Authentication Detection & SOC Alerting

**A Windows security monitoring lab built with Splunk Enterprise**

Detection engineering · Scheduled alerting · Event correlation · Analyst investigation

</div>

![SOC-001 detection architecture](assets/architecture.svg)

---

## Overview

This project documents an end-to-end **Windows authentication failure detection** exercise on an authorized Windows 11 lab. It uses native Windows Security event ingestion, an SPL correlation search and a scheduled alert in Splunk Enterprise, supported by a monitoring dashboard and an investigation report.

**Outcome:** The scheduled **SOC-001** alert triggered for three simulated failed logons targeting a nonexistent lab account. This is a **controlled detection validation**, not evidence of a real attack or account compromise.

| Area | Verified result |
|:---|:---|
| Primary telemetry | Windows Security Event ID **4625** |
| Ingestion | Native `WinEventLog:Security` into `soc_lab` |
| Detection | **3 or more** distinct failures / account / host / aligned 5-minute window |
| Scheduling | `*/5 * * * *` |
| Validated trigger | **17 Dec 2026, 18:55:01 IST** |
| Dashboard | **8 panels** covering authentication and investigation views |
| Case outcome | Controlled simulation detected; no compromise confirmed |

## Investigation at a glance

Three deliberately unsuccessful authentication attempts produced Security Event ID 4625 records at **18:52:47 IST**. A scheduled Splunk search detected the grouped events and fired SOC-001 at **18:55:01 IST**. The alert result showed `failed_attempts=3` in the **18:50–18:55** bucket. Record identifiers were **5036383**, **5036384** and **5036385**.

> The test targeted a nonexistent local lab username. Repeated failed logons can have benign causes; this observation alone does not establish malicious password guessing.

**[Read the SOC-001 investigation report](docs/SOC-001_Investigation_Report.md)** · **[Inspect the SPL rule](detections/SOC-001_Repeated_Authentication_Failures.spl)** · **[Review setup](docs/SETUP.md)**

## Evidence gallery

The following images are **genuine captures from the local Splunk / Windows lab**, cropped and reviewed for public presentation. They document specific observed results rather than representing a production security incident.

### Final scheduled alert

![SOC-001 final scheduled alert trigger at 18:55:01 IST](assets/evidence/01-final-alert-trigger-1855.png)

**Figure 1.** Splunk SOC-001 alert details and trigger history. The top row records the **17 December 2026, 18:55:01 IST** scheduled trigger. Browser chrome and account-owner information were removed. The associated detection returned three unique failures in the 18:50–18:55 time bucket, as documented in the [case report](docs/SOC-001_Investigation_Report.md).

### Supporting lab evidence

| Earlier alert validation | Windows event verification |
|:---:|:---:|
| ![Earlier SOC-001 trigger history](assets/evidence/02-earlier-alert-trigger-history.png) | ![Earlier PowerShell Event ID 4625 validation](assets/evidence/03-windows-event-validation-earlier-test.png) |
| Earlier scheduled triggers at **17:30** and **17:35 IST**. | Separate earlier lab check showing Windows failed-logon event records. |

**Authentication overview — dashboard KPI**

![Splunk total failed authentication attempts KPI showing 15 events](assets/evidence/04-failed-authentication-dashboard-kpi.png)

**Figure 4.** Dashboard snapshot reporting **15** Event ID 4625 records during the selected lookback. This is not the count for the three-event final alert test.

<sub>Evidence boundaries: the separate final `failed_attempts=3` search-results screenshot is documented in the investigation but is not included in this public gallery. Earlier test captures are labeled as earlier tests. No unreviewed raw logs, credentials, or personal desktop screenshots were published.</sub>

[Browse the sanitized evidence directory](assets/evidence/) · [Read evidence-handling methodology](docs/EVIDENCE_AND_PRIVACY.md)

---

## Detection approach

```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| bin _time span=5m
| stats dc(RecordNumber) AS failed_attempts BY _time host target_user
| where failed_attempts >= 3
| sort - _time
```

The query identifies repeated failures in **fixed five-minute time buckets** using distinct Windows record numbers, grouped by host and extracted target username. The `Account_Name` extraction order was validated for this lab's event format; it must be re-evaluated before using the search with other Windows log formats.

- **Why it matters:** provides a triage signal for concentrated authentication failures.
- **What it does not do:** establish intent, attribute an attacker, or prove account compromise.
- **Known blind spot:** fixed five-minute bins can split a burst across two adjacent buckets.

Read the [detection engineering notes](docs/DETECTION_ENGINEERING.md) for implementation assumptions and tuning opportunities.

## SOC monitoring dashboard

The saved **Windows Authentication Monitoring** dashboard contains eight panels:

| Monitoring | Investigation |
|:---|:---|
| Total failed authentication events | Failed authentication by host |
| Total successful authentication events | Targeted user accounts |
| Five-minute failure trend | Failed logons by logon type |
| Repeated failure detection matches | Recent failed event details |

A historical dashboard snapshot showed **15 failed** and **276 successful logon events** in the chosen 24-hour period. The counts reflect Windows events, **not** unique people or confirmed incidents. The same snapshot showed **14** failures targeting `SOC-Lab-A` and **1** targeting `SOC-Lab-B`.

The [dashboard SPL catalog](docs/DASHBOARD_QUERIES.md) documents all eight panel queries.

## Reproduce the lab

1. Prepare an **authorized** Windows 11/Splunk Enterprise environment and enable Windows logon auditing.
2. Create the `soc_lab` index and configure the **native Windows Security event input**.
3. Run the read-only [event verification script](scripts/verify-security-events.ps1) and confirm Event ID 4625 ingestion.
4. Save the [SOC-001 detection query](detections/SOC-001_Repeated_Authentication_Failures.spl) as a scheduled alert (`*/5 * * * *`, last five minutes, result count greater than zero).
5. Validate against a **locally authorized** test scenario, then review Trigger History and View Results.
6. Build the monitoring panels from the [dashboard query catalog](docs/DASHBOARD_QUERIES.md).

**[Detailed setup and verification guide](docs/SETUP.md)**

## Repository contents

```text
.
├── assets/
│   ├── architecture.svg
│   └── evidence/
│       ├── 01-final-alert-trigger-1855.png
│       ├── 02-earlier-alert-trigger-history.png
│       ├── 03-windows-event-validation-earlier-test.png
│       └── 04-failed-authentication-dashboard-kpi.png
├── config/
│   └── inputs.conf.example
├── detections/
│   └── SOC-001_Repeated_Authentication_Failures.spl
├── docs/
│   ├── DASHBOARD_QUERIES.md
│   ├── DETECTION_ENGINEERING.md
│   ├── EVIDENCE_AND_PRIVACY.md
│   ├── SETUP.md
│   └── SOC-001_Investigation_Report.md
├── scripts/
│   └── verify-security-events.ps1
├── .gitignore
├── LICENSE
├── README.md
└── SECURITY.md
```

## Evidence, limitations and ethics

This repository publishes **four selected, cropped, sanitized lab screenshots** in its evidence gallery, but **does not publish raw Windows event exports, real credentials or unreviewed screenshots**. The original architecture diagram above was created for this repository and is not a screenshot presented as forensic proof.

The early proof-of-concept used CSV-based event ingestion. The final live-alert test validated **native Windows Event Log ingestion**, without manually importing a CSV.

See [evidence and privacy decisions](docs/EVIDENCE_AND_PRIVACY.md) and [security policy](SECURITY.md). The written investigation is a lab case study, not a certified forensic chain-of-custody record.

## References

- [Microsoft — Event 4625: An account failed to log on](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [MITRE ATT&CK — T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) (conceptual detection-use-case relationship only)
- [NIST SP 800-61 Rev. 3 — Incident Response Recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [Splunk — Windows Event Log data collection](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-windows-data/monitor-windows-event-log-data-with-splunk-enterprise)

---

<sub>Educational defensive-security project. No unauthorized authentication testing or real-world intrusion is represented.</sub>
