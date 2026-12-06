# Scenario 7: LSASS Memory Dump via comsvcs.dll (Atomic Red Team)

| | |
|---|---|
| Date | 2026-12-05 |
| MITRE ATT&CK | T1003.001 (OS Credential Dumping: LSASS Memory) |
| Target | win11 |
| Tool | Atomic Red Team (Invoke-AtomicTest), test T1003.001-2 |
| Detection | Custom Wazuh rule |
| Rule ID, level | 100003, level 12 |

## What I did

Installed Atomic Red Team on win11 and ran a standard, catalogued test instead of a hand-written command.

Test T1003.001-2 ("Dump LSASS.exe Memory using comsvcs.dll") uses a built-in Windows DLL as a LOLBin to dump the LSASS process's memory, a classic credential-theft technique:

    C:\Windows\System32\rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).id $env:TEMP\lsass-comsvcs.dmp full

Windows Defender initially blocked even downloading the Atomic Red Team installer script ("malicious content"), so real-time protection was disabled for the duration of the test and re-enabled immediately after.

## Finding 1: the technique itself failed

The dump file was never created (`Test-Path` returned `False` on every run), even with Defender's real-time protection off and the command running elevated. This points to this Windows 11 build's **LSA Protection (RunAsPPL)**, which blocks direct memory access to `lsass.exe` from unprotected processes regardless of admin rights. A real credential-dumping attempt using this exact technique would already have failed here, independent of any logging or alerting.

## Finding 2: Sysmon doesn't monitor ProcessAccess (Event ID 10) at all

The canonical way to detect LSASS dumping is a Sysmon Event ID 10 (ProcessAccess) targeting `lsass.exe`. Checking the raw Windows event log directly confirmed Sysmon never generates this event type on this host:

    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath "*[System[(EventID=10)]]"
    # No events were found

This is a known trait of generic public Sysmon configs (including SwiftOnSecurity's): ProcessAccess is extremely high-volume, so many configs leave it mostly or entirely disabled rather than trying to tune it.

## Finding 3: process creation was logged, but no rule matched it

Sysmon did log the process creation itself (Event ID 1) for `rundll32.exe` with the full `comsvcs.dll ... MiniDump` command line and the target PID, at the exact time the test ran. But since Wazuh (with `logall` off) only indexes events that match an existing rule, and no built-in rule recognized this specific command-line pattern, the event never became a visible alert, even though the raw data had reached the server.

## Custom detection

Wrote a rule matching the process image and command-line pattern together:

    <rule id="100003" level="12">
      <if_group>sysmon_event1</if_group>
      <field name="win.eventdata.image" type="pcre2">(?i)rundll32\.exe</field>
      <field name="win.eventdata.commandLine" type="pcre2">(?i)comsvcs\.dll.*minidump</field>
      <description>Possible LSASS memory dump via comsvcs.dll (credential dumping)</description>
      <mitre>
        <id>T1003.001</id>
      </mitre>
    </rule>

After adding this rule and restarting `wazuh-manager`, re-running the same Atomic Red Team test produced a clear alert.

## Detection

Custom Wazuh rule, in [`detections/local_rules.xml`](../../detections/local_rules.xml) (rule 100003, alongside rule 100002 from scenario 3).

## Screenshots

![Dashboard: LSASS dump alert](dashboard.png)
![Alert details](details.png)

## Takeaways

A layered gap, found by working backward from "nothing alerted": the expected detection method (ProcessAccess monitoring) wasn't even enabled, and the fallback signal (process creation) was logged but unmatched by any rule. Modern OS hardening (LSA Protection) and detection engineering are separate layers — the attack failing to extract credentials doesn't mean the attempt should go unnoticed, so the rule intentionally fires on the attempt itself, not on a successful dump. Known limitation: this rule matches one specific LOLBin path (`rundll32.exe` + `comsvcs.dll`); Atomic Red Team lists over a dozen other T1003.001 variants (ProcDump, NanoDump, direct syscalls, Mimikatz, pypykatz, etc.), each of which would need its own detection logic.
