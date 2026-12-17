# Dashboard search catalog

These are the searches used to build the eight panels of **Windows Authentication Monitoring**. Each panel used the last 24 hours in the observed lab dashboard. Snapshot totals change when events age out or new events arrive.

## 1 — Total failed authentication attempts (Single Value)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| stats count AS failed_attempts
```

## 2 — Failed authentication attempts over time (Line Chart)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| timechart span=5m count AS failed_attempts
```

## 3 — Top targeted usernames (Bar Chart)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| where isnotnull(target_user) AND target_user!=""
| stats count AS failed_attempts BY target_user
| sort - failed_attempts
| head 10
```

## 4 — Failed authentication attempts by host (Bar Chart)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| stats count AS failed_attempts BY host
| sort - failed_attempts
| head 10
```

## 5 — Total successful authentication attempts (Single Value)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4624
| stats count AS successful_logins
```

## 6 — Failed authentication by logon type (Pie Chart)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval logon_type=coalesce(Logon_Type,LogonType)
| eval logon_type=case(logon_type="2","Interactive (2)", logon_type="3","Network (3)", logon_type="10","Remote Interactive (10)", logon_type="4","Batch (4)", logon_type="5","Service (5)", isnull(logon_type),"Unknown", true(),"Other (".logon_type.")")
| stats count AS failed_attempts BY logon_type
```

## 7 — Repeated authentication failure detection (Statistics Table)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| where isnotnull(target_user) AND target_user!=""
| bin _time span=5m
| stats dc(RecordNumber) AS failed_attempts BY _time host target_user
| where failed_attempts >= 3
| sort - _time
| table _time host target_user failed_attempts
```

## 8 — Recent failed authentication events (Statistics Table)
```spl
index=soc_lab sourcetype="WinEventLog:Security" EventCode=4625
| eval target_user=mvindex(Account_Name,-1)
| table _time host target_user Logon_Type RecordNumber
| sort - _time
| head 20
```

**Observed snapshot:** 15 failures, 276 Event ID 4624 records, `SOC-Lab-A=14`, `SOC-Lab-B=1`, one host with 15 failures, populated logon type and investigation tables. **276 does not represent 276 distinct people signing in.** These counts reflect the dashboard snapshot, not the three-event SOC-001 final validation window.
