# Scenario 2: Local Administrator Account Creation

| | |
|---|---|
| Date | 2026-11-25 |
| MITRE ATT&CK | T1136.001 (Create Account: Local Account), T1098 (Account Manipulation) |
| Target | win11 (Windows 11 ARM64, Sysmon + Wazuh agent) |
| Detection | Built-in Wazuh rules |
| Rule IDs, levels | 60109 (level 8), 60154 (level 12), 60111 (level 8) |

## What I did
On win11, from an elevated PowerShell session, I created a local user and added it to the Administrators group, then deleted the account. This simulates an attacker creating a backdoor account for persistence.

```powershell
net user labtest <password> /add
net localgroup administrators labtest /add
net user labtest /delete
```

## What Wazuh showed
- **60109**: user account created (level 8)
- **60154**: Administrators group changed (level 12)
- **60111**: user account removed (level 8)
- Lower-severity related alerts: 60170, 60160, 60110, 92039, 92033

The group change (60154) is the most important one: it is rated level 12 because adding a user to Administrators is a strong sign of privilege escalation or persistence.

## Detection
All alerts come from built-in Wazuh rules. No custom rule was needed.

## Screenshots
![Alert list](02-local-admin-alerts.png)
![Alert details](02-local-admin-details.png)

## Takeaways
Wazuh covers account creation and group changes out of the box. A realistic alert chain is 60109 followed by 60154 for the same account within a short time.
