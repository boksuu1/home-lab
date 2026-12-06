# Incident Report: Simulated Attack Chain

**Date range:** 2026-11-25 to 2026-12-06
**Environment:** home lab (UTM VMs: siem, win11, kali; Wazuh 4.14 + Suricata 8 on siem)

## Summary

Four scenarios in this lab (06, 03, 02, 07) were built separately but line up into a believable attack path: break into a web app, get persistence on the Windows box behind it, grab admin rights, then go after credentials. This is that path, in order, instead of four unrelated tests.

Two of the four stages needed a rule I wrote myself, because nothing built-in covered them.

## Stage 1: in through the web app

T1190, Exploit Public-Facing Application. Full details: [`scenarios/06-sqli/`](../scenarios/06-sqli/)

Found a SQL injection in DVWA and pulled the user table:

    1' UNION SELECT user, password FROM users-- -

Dumped every account: `admin`, `gordonb`, `1337`, `pablo`, `smithy`, all with their MD5 hashes.

Suricata's built-in ET rule caught it — sid 2010963, "SELECT USER SQL Injection Attempt in URI" — but only after I fixed two things in `suricata.yaml`: `HTTP_PORTS` was just `"80"` (DVWA runs on 8080), and `EXTERNAL_NET` was the default `!$HOME_NET`, which meant the attacker's own subnet didn't count as external. Before those fixes, `eve.json` showed the HTTP request going through fine (`event_type: http`, full URL logged, `UNION SELECT` and all) — Suricata clearly saw the traffic — it just had no rule scoped to check it.

## Stage 2: staying on the box

T1053.005, Scheduled Task/Job. Full details: [`scenarios/03-scheduled-task/`](../scenarios/03-scheduled-task/)

    schtasks /create /tn "LabTest" /tr "C:\Windows\System32\cmd.exe" /sc onlogon /ru SYSTEM /f

a task that runs as SYSTEM on every logon. No built-in rule matched this, so custom rule 100002 (level 10) does: Sysmon process creation, image `schtasks.exe`, command line containing `/create`.

## Stage 3: admin rights, and this one's not even close

T1136.001 / T1098. Full details: [`scenarios/02-local-admin/`](../scenarios/02-local-admin/)

    net user labtest <password> /add
    net localgroup administrators labtest /add

Rule 60109 fires the moment the account is created (level 8), rule 60154 fires when it lands in Administrators (level 12) — and later, 60111 when the account gets deleted during cleanup. All three, in order, with no custom work at all. Compare that to stages 2 and 4, where nothing fired until I wrote something.

## Stage 4: credential theft that didn't actually work

T1003.001, OS Credential Dumping: LSASS Memory. Full details: [`scenarios/07-lsass-dump/`](../scenarios/07-lsass-dump/)

Used Atomic Red Team instead of a hand-written command here (test T1003.001-2):

    rundll32.exe C:\windows\System32\comsvcs.dll, MiniDump (Get-Process lsass).id $env:TEMP\lsass-comsvcs.dmp full

`Test-Path $env:TEMP\lsass-comsvcs.dmp` came back `False` every single time, Defender on or off. The dump just doesn't work on this Windows 11 build — almost certainly LSA Protection (RunAsPPL) blocking the memory access outright, even as admin.

What's more interesting is what happened trying to figure out why nothing alerted. Checking Sysmon's own event log directly:

    Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -FilterXPath "*[System[(EventID=10)]]"
    # No events were found

ProcessAccess isn't logged at all — not a forwarding problem, Sysmon itself just never generates it. But Event ID 1 (process creation) was there, full command line and all, timestamped 2026-12-05 14:07:56, right when the test ran. It just never showed up in Wazuh, because no rule matched it and `logall` is off, so an unmatched event doesn't get indexed even when the raw log reached the server. (Searching for it only turned up the generic "Powershell process spawned powershell instance" alert — rule 92027 — which is true but tells you nothing about what actually happened.)

Rule 100003 (level 12) now matches on `rundll32.exe` plus a command line containing `comsvcs.dll` and `MiniDump`.

## What caught what

| Stage | Technique | Built-in or mine | Rule(s) |
|---|---|---|---|
| Web app | T1190 | Built-in, after config fix | Suricata sid 2010963 |
| Persistence | T1053.005 | Mine | Wazuh 100002 |
| Admin rights | T1136.001 / T1098 | Built-in | Wazuh 60109, 60154, 60111 |
| Credentials | T1003.001 | Mine | Wazuh 100003 |

## Notes

Stage 3 worked out of the box and stages 2 and 4 didn't, same product, same agent, same host even for 2 and 4. The difference isn't maturity of the tooling, it's whether someone already wrote a signature for that exact command line. `schtasks /create ... SYSTEM` and `comsvcs.dll MiniDump` aren't obscure — they're both in plenty of ATT&CK writeups — but Wazuh's default ruleset just doesn't have everything.

Stage 1's problem and scenario 05 (port scan, not part of this chain) are basically the same mistake from two different angles: default rules assuming the attacker is "outside," or assuming there's content to match against. Worth checking `EXTERNAL_NET` and `HTTP_PORTS` on any real Suricata box, not just here.

The LSASS failure is the one result I didn't expect going in. I assumed the gap would be detection coverage, and it partly was, but the bigger surprise was that the technique itself just doesn't work on this build. Good reminder that the attack not landing and the attack not being seen are two different things, and the rule still needs to catch the attempt either way.

## Other scenarios

[01 Encoded PowerShell](../scenarios/01-encoded-powershell/), [04 SSH brute force](../scenarios/04-ssh-bruteforce/), and [05 Port scan detection](../scenarios/05-port-scan-detection/) aren't part of this chain — they stood on their own.
