# Final SOC-001 alert evidence: publication record

## Available verified artifact

**Screenshot:** `SOC-001_Final_Alert_Trigger_Sanitized.png` (prepared locally; not yet committed to the repository).

**Original source:** User-supplied capture of Splunk Enterprise alert details page.

**Observed content:** SOC-001 enabled; scheduled alert configuration; Trigger History shows `2026-12-17 18:55:01 India Standard Time` in the first row and earlier 17:35/17:30 entries underneath.

**Sanitization:** Browser tabs, browser address and global Splunk account navigation cropped out. The row containing the local Splunk ownership/account identifier was replaced with opaque background pixels. No generative reconstruction was used. Timestamp and alert title were retained.

**Sanitized PNG SHA-256:** `d848b44e1802658a366fa25752137661ad4ddef626e5fcacf62d6edbee1fade7`.

**Publication note:** This PNG is not included here yet; the document records the intended asset and its integrity checksum, not a claim of publication.

## Complementary detection result

A second user-shared screenshot of the search result shows `failed_attempts=3`, the `SOC-Lab-A` target, and the `18:50:00` aligned bucket for the 18:50–18:55 IST search interval. Its original is visible in the conversation but was not mounted as a separately editable file in the current workspace. It is not published or reconstructed.

## Evidentiary boundaries

This evidence documents a **controlled simulation** of unsuccessful logons, not a real attack or compromise. The earlier 17:35 screenshot must not be misrepresented as proof of the 18:55 run. No raw event data, secret or personal Windows user path should be committed.

For the event IDs, counts, methodology and limitations, see [the SOC-001 investigation report](../SOC-001_Investigation_Report.md).
