# Home Lab

Virtualized security lab: attack simulation, log collection, and detection engineering mapped to MITRE ATT&CK.

## Architecture

* Kali Linux (attacker)
* Ubuntu Server + Wazuh (SIEM)
* Windows 11 ARM + Sysmon (victim)
* Dockerized vulnerable targets (DVWA, Juice Shop)
* Suricata (network IDS)

Everything runs in UTM and OrbStack on a MacBook Air M5, on an isolated lab network.

## Repository

* `architecture/` network diagrams
* `аsetup/` configs and install scripts
* `scenarios/` attacks and what they look like in the logs. Each write-up has the MITRE technique, the alert, the rule (built-in or custom) and screenshots
* `detections/` my detection rules (Wazuh custom rules)
* `writeups/` incident-style reports

