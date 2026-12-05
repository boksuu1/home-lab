# Scenario 6: SQL Injection Against DVWA

| | |
|---|---|
| Date | 2026-12-04 |
| MITRE ATT&CK | T1190 (Exploit Public-Facing Application) |
| Target | DVWA (vulnerable web app), running as a Docker container on siem |
| Attacker | kali (192.168.64.2), via Firefox |
| Detection | Built-in Suricata rule (ET Open), forwarded into Wazuh |
| Rule ID, level | 86601 (Wazuh, Suricata group); Suricata sid 2010963 |

## What I did

Deployed DVWA (Damn Vulnerable Web Application) as a Docker container directly on the siem VM (see "Where DVWA runs" below for why), set security level to Low, and exploited the classic SQL injection page.

First confirmed the injection bypassed input filtering:

    1' OR '1'='1

Then used a UNION-based injection to dump user credentials from the database:

    1' UNION SELECT user, password FROM users-- -

This returned every DVWA user's username and password hash, including `admin`, `gordonb`, `1337`, `pablo`, `smithy`.

## Where DVWA runs

DVWA was originally tried on the Mac host via OrbStack, reachable from Kali through UTM's shared network (`192.168.64.1:8080`). A quick test confirmed Suricata on siem never saw that traffic at all (UTM's virtual switch delivers frames only to their destination, not to every port), so detection would have been impossible regardless of the attack. DVWA was moved onto the siem VM itself (as a Docker container, `vulnerables/web-dvwa`, amd64 image run under QEMU emulation via `tonistiigi/binfmt`), the same way every other scenario in this lab targets a monitored host directly.

## Two more configuration gaps found along the way

1. **Wrong port in `HTTP_PORTS`.** Suricata parsed the HTTP traffic fine (visible in `eve.json` as `event_type: http`), but ET's web-attack rules are scoped to the `$HTTP_PORTS` variable, which defaulted to `"80"` only. DVWA runs on 8080, so no rule ever evaluated against it. Fixed in `/etc/suricata/suricata.yaml`:

       HTTP_PORTS: "[80,8080]"

2. **`$EXTERNAL_NET` excluded the attacker.** Nearly all of ET Open's SQL-injection rules are written as `$EXTERNAL_NET -> $HOME_NET` (attacks from outside the network). By default `EXTERNAL_NET` is `!$HOME_NET`, and Kali's IP (192.168.64.2) is itself inside `$HOME_NET`, so it was never treated as "external" and those rules never matched internal-to-internal lab traffic. Fixed by setting:

       EXTERNAL_NET: "any"

   This is a known, documented quirk of running an "attacks from the internet" ruleset against an all-internal lab network.

## What Wazuh showed

After both fixes, re-running the UNION-based injection triggered **ET WEB_SERVER SELECT USER SQL Injection Attempt in URI** (Suricata sid 2010963), forwarded into Wazuh as rule 86601. The alert's metadata already tags it with MITRE `T1190`/`Exploit_Public_Facing_Application` — no custom rule needed this time, since the content itself (`UNION`, `SELECT`, literal quotes) gives signature-based detection something concrete to match, unlike the content-less SYN packets in scenario 5.

## Detection

Built-in Suricata/ET Open rule. The real work here was configuration, not rule-writing: making an out-of-the-box ruleset actually see and evaluate lab-internal traffic on a non-standard port.

## Screenshots

![Dashboard: SQLi alert](dashboard.png)
![Alert details](details.png)

## Takeaways

A signature-based IDS is only as good as its configuration: default `HTTP_PORTS` and `EXTERNAL_NET` values assume a classic "internet attacker vs. internal network" topology, which doesn't hold in an all-internal lab (or in real internal/lateral-movement traffic on a live network, where the same gap would apply). Both defaults are worth checking on any real Suricata deployment, not just a lab. Known limitation: DVWA's "Low" security setting has no input sanitization at all; a "Medium" or "High" setting, or a web app with even basic filtering, would need different (often encoded or blind) injection techniques, which may or may not match the same signatures.
