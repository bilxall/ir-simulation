# MITRE ATT&CK Mapping — IR-2025-001

Full technique mapping for the simulated incident across all 6 attack phases.

## Tactic Coverage

| Tactic | ID | Techniques Observed |
|---|---|---|
| Initial Access | TA0001 | T1110 Brute Force |
| Execution | TA0002 | T1059 Command & Scripting, T1059.001 PowerShell |
| Persistence | TA0003 | T1053.005 Scheduled Task, T1543.003 Windows Service |
| Privilege Escalation | TA0004 | T1078 Valid Accounts |
| Defense Evasion | TA0005 | T1140 Deobfuscate/Decode (certutil) |
| Credential Access | TA0006 | T1003 OS Cred Dumping, T1003.001 LSASS, T1550.002 PTH |
| Discovery | TA0007 | T1033 System Owner, T1016 Network Config, T1087 Account Discovery, T1046 Network Scan |
| Lateral Movement | TA0008 | T1021 Remote Services, T1021.002 SMB/Admin Shares |
| Exfiltration | TA0010 | T1041 Exfil Over C2 Channel |

## Detection Coverage

| Technique | Detected? | Event ID | Notes |
|---|---|---|---|
| T1110 Brute Force | ✅ Yes | 4625 | Fired after 16 failures in 60s |
| T1059 PowerShell | ❌ No | 4688 | No alert rule for PowerShell execution |
| T1053 Scheduled Task | ✅ Yes | 4698 | Logged but no alert triggered |
| T1078 Valid Accounts | ❌ No | 4672 | Privilege assignment not alerted |
| T1003 Mimikatz | ✅ Yes | 4688 | Process name match — CRITICAL alert |
| T1021 Lateral Movement | ✅ Yes | 4624 | Multi-host correlation fired |
| T1550.002 Pass-the-Hash | ✅ Yes | 4776 | NTLM from external IP flagged |
| T1041 C2 Exfil | ❌ No | 5156 | Outbound to Tor not blocked/alerted |

**Detection rate: 5/8 techniques (62.5%)**  
**Gap areas: PowerShell execution, privilege escalation, outbound C2**
