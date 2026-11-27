# Scenario 3: Persistence via Scheduled Task

| | |
|---|---|
| Date | 2026-11-25 (re-run 2026-11-27) |
| MITRE ATT&CK | T1053.005 (Scheduled Task/Job: Scheduled Task) |
| Target | win11 (Windows 11 ARM64, Sysmon + Wazuh agent) |
| Detection | **Custom rule** written by me |
| Rule ID, level | 100002, level 10 |

## What I did
On win11, from an elevated PowerShell session, I created a scheduled task that runs at logon as SYSTEM, a common persistence technique.

```powershell
schtasks /create /tn "LabTest" /tr "C:\Windows\System32\cmd.exe" /sc onlogon /ru SYSTEM /f
```

## What Wazuh showed
There was no built-in alert for this command. The Sysmon event (Event ID 1) reached Wazuh, but no existing rule matched it, so I wrote my own.

## Detection
Custom rule in `/var/ossec/etc/rules/local_rules.xml` (full file in `detections/local_rules.xml`):

```xml
<rule id="100002" level="10">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image" type="pcre2">(?i)schtasks\.exe</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
  <description>Scheduled task created via schtasks.exe (possible persistence)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
</rule>
```

The rule matches Sysmon process-creation events where the image is `schtasks.exe` and the command line contains `/create`.

## Screenshots
![Alert list](03-scheduled-task-alerts.png)
![Alert details](03-scheduled-task-details.png)

## Takeaways
Built-in rules have gaps, and Sysmon data makes it easy to fill them. Known limitations: the rule will also fire on legitimate admin tasks, and it does not detect tasks created through other methods (the Task Scheduler API, PowerShell `Register-ScheduledTask`).
