# Scenario 1: Encoded PowerShell Execution

| | |
|---|---|
| Date | 2026-11-25 |
| MITRE ATT&CK | T1059.001 (Command and Scripting Interpreter: PowerShell) |
| Target | win11 (Windows 11 ARM64, Sysmon + Wazuh agent) |
| Detection | Built-in Wazuh rule |
| Rule ID, level | 92057, level 12 |

## What I did
On win11, from an elevated PowerShell session, I ran a command using the `-EncodedCommand` parameter. The payload is harmless (`Write-Host "labtest"`). Base64 encoding is a common way to hide command content from simple log searches.

```powershell
powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAbABhAGIAdABlAHMAdAAiAA==
```

## What Wazuh showed
Sysmon recorded the process creation (Event ID 1), the agent forwarded it to the siem VM, and rule 92057 fired at level 12. The alert includes `data.win.eventdata.commandLine` with `-EncodedCommand`, `parentImage`, and the `rule.mitre.*` fields.

## Detection
Rule 92057 is built into Wazuh.

## Screenshots
![Alert list](01-encoded-powershell-alerts.png)
![Alert details](01-encoded-powershell-details.png)

## Takeaways
Default Wazuh rules are enough to catch this technique when Sysmon is installed. Without Sysmon, the full command line would not be in the logs.
