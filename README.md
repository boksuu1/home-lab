# Home Lab

Virtualized security lab: attack simulation,
log collection, and detection engineering mapped to MITRE ATT&CK.

## Architecture
- Kali Linux (attacker)
- Ubuntu Server + Wazuh (SIEM)
- Windows 11 ARM + Sysmon (victim)
- Dockerized vulnerable targets (DVWA, Juice Shop)
- Suricata (network IDS)

## Repository
- `architecture/` network diagrams
- `setup/` configs and install scripts
- `scenarios/` attacks and what they look like in the logs
- `detections/` my detection rules
- `writeups/` incident-style reports

