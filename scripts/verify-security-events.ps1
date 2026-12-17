<# 
.SYNOPSIS
  Read-only verification of recent failed Windows logon events.
.DESCRIPTION
  For an authorized Windows lab. Does not create logons, change auditing,
  export usernames to disk, or send event data externally.
.PARAMETER Minutes
  Lookback duration (default 60).
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 10080)]
    [int]$Minutes = 60
)
$start = (Get-Date).AddMinutes(-$Minutes)
$events = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4625
    StartTime = $start
} -ErrorAction SilentlyContinue)
if ($events.Count -eq 0) {
    Write-Output "No Event ID 4625 entries found in the last $Minutes minutes."
    return
}
$events |
    Select-Object TimeCreated, Id, RecordId, MachineName |
    Sort-Object TimeCreated -Descending |
    Format-Table -AutoSize
Write-Output "Found $($events.Count) Event ID 4625 record(s)."
