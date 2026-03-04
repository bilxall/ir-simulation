# Incident Response Simulation

This one came out of a question I kept running into when studying for my Security+ — what does an analyst actually *do* during an active incident? The textbooks talk about phases and frameworks, but I wanted to build something that walked through a real attack chain from first alert to full post-incident report.

I simulated a multi-stage intrusion — brute force into a workstation, internal recon, lateral movement to a domain controller, credential dumping via Mimikatz, and C2 exfiltration — then built Python tools to reconstruct the timeline, extract IOCs, and produce a formal incident report. The whole chain maps to MITRE ATT&CK across 3+ attack phases.

---

## What I Built

- **Timeline reconstruction engine** — ingests Windows event artifacts and rebuilds the attack chronologically, grouped by MITRE tactic
- **IOC extractor** — scans artifacts for malicious IPs, processes, accounts, and cross-references against threat intel
- **Simulated attack artifacts** — 249 events across 6 attack phases with realistic background noise
- **Formal incident report** — IR-2025-001, written the way a real analyst would document it

---

## Attack Scenario

A threat actor brute-forced a domain user account (`jdoe`) and achieved full domain compromise in under 22 minutes. The attack chain:

```
Brute Force → Initial Access → Discovery → Privilege Escalation
     → Lateral Movement → Credential Dumping → Persistence → C2
```

| Phase | MITRE Tactic | Technique | Host |
|---|---|---|---|
| Brute-force (23 attempts) | Initial Access | T1110 | WS-ACCT01 |
| whoami, ipconfig, net.exe | Discovery | T1087, T1033 | WS-ACCT01 |
| Token impersonation | Privilege Escalation | T1078 | WS-ACCT01 |
| SMB/RDP hop x3 | Lateral Movement | T1021 | WS-HR03 → FILE02 → DC |
| mimikatz.exe on DC | Credential Access | T1003 | DC-CORP01 |
| Scheduled task + service | Persistence | T1053, T1543 | DC-CORP01 |
| Beacon to Tor exit node | Exfiltration | T1041 | DC-CORP01 |

**Dwell time:** 22 minutes  
**Blast radius:** 4 hosts, 2 accounts compromised (domain user + domain admin)

---

## Tools Used

- **Python 3** — timeline reconstruction, IOC extraction, artifact generation
- **Windows Event Logs** — Event IDs 4624, 4625, 4648, 4672, 4688, 4698, 4776, 5156, 7045
- **MITRE ATT&CK** — tactic/technique mapping across all 6 phases
- **Sysmon** — process creation and network connection telemetry (simulated)

---

## Project Structure

```
ir-simulation/
├── scripts/
│   ├── timeline_builder.py      # Reconstructs attack timeline from artifacts
│   ├── ioc_extractor.py         # Extracts and enriches IOCs
│   └── generate_artifacts.py    # Generates multi-stage attack artifacts
├── artifacts/
│   └── logs/
│       └── incident_events.json # 249 events across 6 attack phases
├── report/
│   └── IR-2025-001.md           # Full incident report
├── output/                      # Generated on run
│   ├── attack_timeline.json
│   ├── incident_summary.json
│   ├── timeline.csv
│   └── iocs.json
├── docs/
│   └── mitre_mapping.md
└── run.sh                       # One-command runner
```

---

## Quick Start

```bash
git clone https://github.com/bilxall/ir-simulation.git
cd ir-simulation
chmod +x run.sh && ./run.sh
```

---

## Sample Output

![Timeline Report – Part 1](docs/demo_output_1.png)

![Timeline Report – Part 2](docs/demo_output_2.png)

![IOC Extraction Report](docs/demo_output_3.png)

---

## Key Findings

**Detection gap — no account lockout policy:** The attacker submitted 23 failed login attempts over ~3 minutes with zero automated response. A standard lockout policy (5 attempts / 30 min) would have stopped the attack at the first phase.

**Discovery went undetected:** Eight recon commands (whoami, ipconfig, net, nltest, ping, tasklist, systeminfo) executed in sequence with no alert. Process creation logging (Event ID 4688) was enabled but no correlation rule existed for sequential recon tool execution.

**22 minutes from brute-force to domain admin:** The speed of this compromise is realistic — threat actors with Mimikatz on a DC can escalate from a single user account to full domain control in under 30 minutes if detection doesn't fire early in the chain.

---

## Incident Report

The full post-incident analysis is in [`report/IR-2025-001.md`](report/IR-2025-001.md), including:
- Executive summary
- Minute-by-minute timeline
- Root cause analysis
- Containment actions
- Remediation recommendations

---

## What I Learned

The part that stuck with me most was building the timeline reconstruction. When you look at raw event logs, the attack is buried — 249 events total, only ~50 are malicious, and they're spread across 4 hosts. Without correlating by source IP and username across time windows, it reads like noise.

I also found that the MITRE tactic grouping is more useful for *communication* than for detection. Grouping by tactic tells you the story — this is what the attacker was trying to do at each stage — while the raw Event IDs tell you what happened. Both matter, but they serve different audiences.

Writing the formal incident report at the end also made me think differently about what "evidence" means in this context. Every finding needs a timestamp, a source, and a technique ID before it means anything to anyone responding to it.

---

## Author

**Bilal Ansari** — M.S. Cybersecurity, University of South Florida  
CompTIA Security+ | Google Cybersecurity Professional  
[LinkedIn](https://linkedin.com/in/bilxall) · [GitHub](https://github.com/bilxall)
