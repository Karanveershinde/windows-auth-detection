# Lab setup and verification

> **Scope:** Local Windows 11 + Splunk Enterprise security lab. Follow organization policies for monitoring Windows audit events. This page documents a reproducible *approach*; it is not a byte-for-byte export of the original machine configuration.

## Prerequisites

- Windows 11 with permission to read the local Security event log.
- Splunk Enterprise installed on the Windows host.
- A Splunk index named `soc_lab` and appropriate search capabilities.
- Windows logon auditing enabled for **Success and Failure**.
- An authorized, isolated lab for controlled testing.

## Configuration steps

1. In Windows elevated PowerShell, inspect auditing:

   ```powershell
   auditpol /get /subcategory:"Logon"
   ```

2. In Splunk, configure a **local Windows Event Log input** monitoring the `Security` channel, writing to `soc_lab`. Refer to [Splunk's Windows Event Log documentation](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-windows-data/monitor-windows-event-log-data-with-splunk-enterprise). The `config/inputs.conf.example` file is illustrative, not an operational export.

3. Confirm native ingestion in Search & Reporting:

   ```spl
   index=soc_lab sourcetype="WinEventLog:Security"
   | stats count by sourcetype
   ```

4. Inspect failed logon events:

   ```spl
   index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
   | table _time host EventCode Account_Name Logon_Type RecordNumber
   | head 20
   ```

5. Save the search in [../detections/SOC-001_Repeated_Authentication_Failures.spl](../detections/SOC-001_Repeated_Authentication_Failures.spl) as a **Scheduled Alert**, with **Last 5 minutes** as the time range and `*/5 * * * *` as the cron expression.
6. Set trigger condition to **Number of Results > 0**, trigger **Once**, and action **Add to Triggered Alerts**.
7. Inspect the alert’s **Trigger History** and **View Results**. An alert being enabled is not itself proof of a successful trigger.

## Read-only event verification

Run from an elevated PowerShell session:

```powershell
.\scripts\verify-security-events.ps1 -Minutes 60
```

This script only lists time, event code, record ID and machine name; it intentionally omits account names and messages from console output.

## Important operational differences

- Earlier project testing used a CSV exporter. Native Windows Security ingestion is the final validated path.
- The lab used deliberate failures against a nonexistent account; do **not** reproduce login-failure tests against unauthorized systems or real users.
- A five-minute scheduled search with fixed time bins is not a continuously sliding five-minute detector.
- The original Splunk configuration and dashboard are not automatically provisioned by cloning this repository. Recreate settings in your own authorized Splunk instance.
