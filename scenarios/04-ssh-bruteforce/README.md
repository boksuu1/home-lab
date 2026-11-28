# Scenario 4: SSH Brute Force

| | |
|---|---|
| Date | 2026-11-28 |
| MITRE ATT&CK | T1110 (Brute Force), T1110.001 (Password Guessing) |
| Target | siem (Ubuntu Server 26.04, OpenSSH) |
| Attacker | kali (192.168.64.2) |
| Detection | Built-in Wazuh rules |
| Rule IDs, levels | 2502 (level 10), 5758 (level 8), 5710/5503 (level 5, individual failures) |

## What I did
From Kali, I ran Hydra against the siem VM's SSH service with a wordlist of common passwords, targeting a non-existent username to force repeated authentication failures from a single source IP.

```bash
hydra -l svc_backup -P /tmp/passlist2.txt ssh://192.168.64.200 -t 1
```

12 password attempts ran sequentially in about 40 seconds.

## What Wazuh showed
Each failed attempt generated a low-level alert (rule 5710 "Attempt to login using a non-existent user", rule 5503 "PAM: User login failed"). Once the number of failures from the same source exceeded Wazuh's threshold, two higher-severity alerts fired:
- **2502** "syslog: User missed the password more than one time" (level 10)
- **5758** "Maximum authentication attempts exceeded" (level 8)

Both alerts show `data.srcip: 192.168.64.2` (the Kali VM) and are tagged with MITRE T1110.

## Detection
All alerts are built-in Wazuh rules. No custom rule was needed; Wazuh's default correlation already escalates repeated SSH failures from one IP into a higher-severity alert.

## Screenshots
![Alert list](alerts.png)
![Alert details](details.png)

## Takeaways
A single failed login is low severity, but Wazuh's built-in correlation turns a burst of them from the same source into a clear, higher-priority brute-force alert. Known limitation: a slow, low-and-slow brute force (one attempt every few minutes) would likely stay under this threshold and not trigger rule 2502/5758.
