# Lab Architecture

All VMs run in UTM on a MacBook Air M5, on one shared network (192.168.64.0/24). The Mac itself sits on that network too, as `192.168.64.1` — relevant in scenario 06, where DVWA had to move off the Mac and onto siem because Suricata couldn't see traffic between the Mac and kali.

```mermaid
flowchart TB
    subgraph Mac["MacBook Air M5 (host, 192.168.64.1)"]
        subgraph kali["kali — 192.168.64.2"]
            K[Attacker tools: nmap, hydra, Firefox]
        end

        subgraph siem["siem — 192.168.64.200"]
            WM[Wazuh manager + indexer + dashboard]
            SU[Suricata, sniffing enp0s1]
            DV[DVWA, Docker container port 8080]
            SU -->|eve dot json| WM
            DV -->|HTTP traffic| SU
        end

        subgraph win11["win11 — 192.168.64.5"]
            SY[Sysmon]
            WA[Wazuh agent]
            SY -->|Sysmon log| WA
        end
    end

    K -->|SSH brute force, port scan| siem
    K -->|SQL injection| DV
    K -->|LSASS dump, persistence, local admin| win11
    WA -->|forwards events| WM
```

## Components

* **kali** — attacker VM, runs nmap, hydra; Atomic Red Team's own tooling lives on win11 instead (PowerShell module, not run from here)
* **siem** — Wazuh manager, indexer and dashboard all on one host, plus Suricata (network IDS) and, since scenario 06, a DVWA container
* **win11** — the monitored endpoint: Wazuh agent + Sysmon (SwiftOnSecurity config)

## Log flow

1. **Host-based (win11 to siem):** Sysmon writes to the Windows event log, the Wazuh agent reads it, forwards to the Wazuh manager on siem, it gets indexed and shows up in the dashboard.
2. **Network-based (siem, local):** Suricata sniffs the `enp0s1` interface directly on siem, writes `eve.json`, and the Wazuh agent *on siem itself* reads that file as a `localfile` — same manager, same dashboard.

Both paths end up in the same Wazuh dashboard, but they see different things — see scenario 05 for what Suricata catches that Sysmon can't, and vice versa.
