# Evidence handling and public repository policy

This is a **public educational repository**. The evidence available in the original conversation includes screenshots with account identifiers, long localhost URLs and operating-system interface details. Original screenshots are **not automatically safe to publish**.

## Publication decision

| Evidence | Decision | Reason |
|---|---|---|
| Final alert trigger / results screenshots | **Withheld** | Independently retrievable original image not available for a reliable reviewed redaction |
| Earlier alert history screenshot (17:30/17:35) | **Withheld** | Displays local Splunk username; also predates final 18:55 validation |
| Windows PowerShell / event-log screenshots | **Withheld** | Hostnames, paths or local account details may be present; no reliable full redaction review |
| Architecture and detection flow vector art | **Published** | Original diagrams; no private information |
| Lab test usernames | **Published** | Clearly fictional test labels only |
| Raw `.evtx`, local `.csv`, credentials | **Excluded** | Security and privacy risks |

## Guidance to future contributors

Before adding a screenshot, inspect **all** visible text including: browser URL, browser profile, account/email, machine name, filesystem path, log contents, taskbar notifications, API tokens and network addresses. **Crop to the relevant application content, then apply irreversible redaction and inspect at full resolution.** A blur alone can be unsafe for sensitive data. Keep a private copy of the unmodified original if your organization permits it.

Never commit raw logs, exported local account lists, screenshots with personal identifiers, real passwords, API tokens, private keys or credentials. See `.gitignore` and [SECURITY.md](../SECURITY.md).

## Evidence quality

The public documentation is a faithful written account of the observed lab results, **not** an independently verified forensic evidence archive. The full investigation documents event IDs and timestamps. No fabricated screenshots or stock SOC-dashboard screenshots are passed off as proof.
