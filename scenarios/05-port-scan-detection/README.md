# Scenario 5: Port Scan Detection (Before/After Suricata)

| | |
|---|---|
| Date | 2026-12-02/03 |
| MITRE ATT&CK | T1046 (Network Service Scanning) |
| Target | siem (Ubuntu Server, Wazuh host) |
| Attacker | kali (192.168.64.2) |
| Detection | Custom Suricata rule, forwarded into Wazuh |
| Rule ID, level | 86601 (Wazuh, Suricata group), level 3 |

## What I did

From Kali, a full TCP SYN port scan against every port on the siem VM:

    sudo nmap -sS -p- 192.168.64.200

## Before: no detection

Wazuh is a host-based agent: it reads OS/application logs, not raw network traffic. A SYN scan completes no SSH handshake and triggers no authentication attempt, so sshd logs nothing, and Wazuh showed no alert at all for the scan (see `nmap-before-terminal.png`, `nmap-before-dashboard.png`).

## Installing Suricata

Installed Suricata (network IDS) on the siem VM, configured it to listen on the lab interface (`enp0s1`), and loaded the Emerging Threats Open ruleset via `suricata-update`.

Even with Suricata running, the default ruleset still missed the scan: ET Open is signature-based (it matches packet content), and a bare SYN packet carries no distinguishing payload to match against. A default install logged the traffic but raised zero alerts.

## Custom detection

Wrote a custom Suricata rule using the `threshold` keyword to catch the scan behaviorally, by rate, not by content:

    alert tcp any any -> $HOME_NET any (msg:"CUSTOM Possible TCP port scan detected"; flags:S; threshold: type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)

`type both` means: after seeing 20 SYN packets from the same source within 10 seconds, raise exactly one alert and suppress further matches for the rest of that window. The first attempt used `type threshold` instead, which fired repeatedly, flooding thousands of duplicate alerts for a single scan.

Suricata alerts are forwarded to Wazuh by pointing the agent at Suricata's `eve.json`:

    <localfile>
      <log_format>json</log_format>
      <location>/var/log/suricata/eve.json</location>
    </localfile>

Wazuh's built-in Suricata ruleset picks this up as rule 86601 ("Suricata: Alert - ..."), under the `suricata` rule group.

## After: detected

Re-running the same scan now produces exactly one Wazuh alert (`after-dashboard.png`, `after-details.png`), showing the source IP (kali, 192.168.64.2) and the custom rule's message.

## Detection

Custom Suricata rule in [`detections/suricata_local.rules`](../../detections/suricata_local.rules). Wazuh's rule 86601 is built-in (it just relays any Suricata alert); the actual detection logic is mine.

## Screenshots

![Before: scan output](nmap-before-terminal.png)
![Before: empty dashboard](nmap-before-dashboard.png)
![After: single alert](after-dashboard.png)
![After: alert details](after-details.png)

## Takeaways

Host-based monitoring (Wazuh agent + Sysmon/auth logs) and network-based monitoring (Suricata) cover different things: a stealthy network scan is invisible to the former and needs the latter. Even a dedicated NIDS needs behavior-based rules for content-less traffic like a SYN scan; default signature rulesets aren't enough. Known limitation: the threshold (20 SYNs/10s) is tuned for a fast full-port scan; a slow scan (one port every few seconds) would stay under it and go undetected, the same class of limitation as the SSH brute-force rule in scenario 4.
