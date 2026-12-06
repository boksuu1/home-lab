# Home Lab

Virtualized security lab: attack simulation, log collection, and detection engineering mapped to MITRE ATT&CK.

## Architecture

* Kali Linux (attacker)
* Ubuntu Server + Wazuh (SIEM)
* Windows 11 ARM + Sysmon (victim)
* Dockerized vulnerable targets (DVWA, Juice Shop)
* Suricata (network IDS)

Everything runs in UTM and OrbStack on a MacBook Air M5, on an isolated lab network.

## Scenarios

* [01 Encoded PowerShell](scenarios/01-encoded-powershell/) (T1059.001): built-in Wazuh rule 92057
* [02 Local admin account creation](scenarios/02-local-admin/) (T1136.001, T1098): built-in rules 60109, 60154
* [03 Persistence via scheduled task](scenarios/03-scheduled-task/) (T1053.005): **custom rule 100002**, see [`detections/local_rules.xml`](detections/local_rules.xml)
* [04 SSH brute force](scenarios/04-ssh-bruteforce/) (T1110): built-in rules 2502, 5758
* [05 Port scan detection](scenarios/05-port-scan-detection/) (T1046): **custom Suricata rule**, see [`detections/suricata_local.rules`](detections/suricata_local.rules)
* [06 SQL injection](scenarios/06-sqli/) (T1190): built-in Suricata/ET rule, see scenario for a Suricata config fix
* [07 LSASS dump (Atomic Red Team)](scenarios/07-lsass-dump/) (T1003.001): **custom Wazuh rule**, see scenario for Sysmon coverage gaps found

## Repository

* `architecture/` network diagrams
* `setup/` configs and install scripts
* `scenarios/` attacks and what they look like in the logs. Each folder has the MITRE technique, the alert, the rule (built-in or custom) and screenshots
* `detections/` my detection rules (Wazuh custom rules)
* `writeups/` incident-style reports

