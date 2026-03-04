#!/usr/bin/env python3
"""
generate_artifacts.py
Generates realistic incident artifacts simulating a multi-stage attack:
  Phase 1 — Initial Access via phishing + brute force
  Phase 2 — Execution & Discovery
  Phase 3 — Privilege Escalation
  Phase 4 — Lateral Movement to Domain Controller
  Phase 5 — Credential Dumping
  Phase 6 — Persistence & Exfiltration

Author: Bilal Ansari
Project: Incident Response Simulation — May 2025
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

BASE     = datetime(2025, 5, 14, 9, 30, 0)   # Incident start
ATTACKER = "192.168.1.99"
C2_IP    = "185.220.101.5"

USERS    = ["jdoe", "mwilson", "agarcia", "tpatel", "slee"]
HOSTS    = ["WS-ACCT01", "WS-HR03", "WS-DEV05", "SERVER-FILE02", "DC-CORP01"]

def ts(offset_sec):
    return (BASE + timedelta(seconds=offset_sec)).isoformat()

def rand_ts(a, b):
    return ts(random.uniform(a, b))

events = []

def ev(time, eid, user, ip, host, logon="N/A", proc=None, note=None):
    e = {"TimeCreated": time, "EventID": eid, "TargetUserName": user,
         "IpAddress": ip, "WorkstationName": host, "LogonType": logon}
    if proc:  e["ProcessName"] = proc
    if note:  e["_note"] = note
    return e

print("[*] Generating Phase 1: Initial Access...")
# 23 failed logins then success — brute force
for i in range(23):
    events.append(ev(ts(i * 8), 4625, "jdoe", ATTACKER, "WS-ACCT01", 3,
        note="Brute force attempt"))
events.append(ev(ts(190), 4624, "jdoe", ATTACKER, "WS-ACCT01", 3,
    note="Attacker gained access"))

print("[*] Generating Phase 2: Execution & Discovery...")
DISC_PROCS = [
    ("C:\\Windows\\System32\\whoami.exe",    310),
    ("C:\\Windows\\System32\\ipconfig.exe",  340),
    ("C:\\Windows\\System32\\net.exe",       370),
    ("C:\\Windows\\System32\\net.exe",       400),
    ("C:\\Windows\\System32\\nltest.exe",    430),
    ("C:\\Windows\\System32\\ping.exe",      460),
    ("C:\\Windows\\System32\\tasklist.exe",  490),
    ("C:\\Windows\\System32\\systeminfo.exe",520),
]
for proc, offset in DISC_PROCS:
    events.append(ev(ts(offset), 4688, "jdoe", ATTACKER, "WS-ACCT01",
        proc=proc, note="Discovery command"))

print("[*] Generating Phase 3: Privilege Escalation...")
events.append(ev(ts(600), 4672, "jdoe", ATTACKER, "WS-ACCT01", 3,
    note="Special privileges assigned — possible token impersonation"))
events.append(ev(ts(620), 4688, "jdoe", ATTACKER, "WS-ACCT01",
    proc="C:\\Windows\\System32\\cmd.exe", note="Elevated shell spawned"))
events.append(ev(ts(650), 4688, "jdoe", ATTACKER, "WS-ACCT01",
    proc="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    note="PowerShell execution — possible bypass"))

print("[*] Generating Phase 4: Lateral Movement...")
LATERAL = [
    ("WS-HR03",       760),
    ("SERVER-FILE02",  880),
    ("DC-CORP01",     1020),
]
for host, offset in LATERAL:
    events.append(ev(ts(offset), 4624, "jdoe", ATTACKER, host, 3,
        note=f"Lateral movement to {host}"))
    events.append(ev(ts(offset + 10), 4648, "jdoe", ATTACKER, host, 3,
        note="Explicit credential use"))

print("[*] Generating Phase 5: Credential Dumping...")
events.append(ev(ts(1100), 4688, "jdoe", ATTACKER, "DC-CORP01",
    proc="C:\\Users\\jdoe\\AppData\\Local\\Temp\\mimikatz.exe",
    note="CRITICAL: Mimikatz execution on DC"))
events.append(ev(ts(1115), 4688, "jdoe", ATTACKER, "DC-CORP01",
    proc="C:\\Windows\\System32\\procdump.exe",
    note="LSASS memory dump via procdump"))
events.append(ev(ts(1130), 4776, "jdoe",  ATTACKER, "DC-CORP01", 3,
    note="NTLM credential reuse — Pass-the-Hash"))
events.append(ev(ts(1145), 4776, "administrator", ATTACKER, "DC-CORP01", 3,
    note="Domain Admin credentials obtained and used"))

print("[*] Generating Phase 6: Persistence & Exfiltration...")
events.append(ev(ts(1260), 4698, "administrator", ATTACKER, "DC-CORP01",
    proc="C:\\Windows\\System32\\schtasks.exe",
    note="Scheduled task created for persistence"))
events.append(ev(ts(1280), 7045, "administrator", "N/A", "DC-CORP01",
    proc="C:\\Windows\\System32\\svchost_update.exe",
    note="Malicious service installed — persistence mechanism"))
events.append(ev(ts(1300), 5156, "SYSTEM", C2_IP, "DC-CORP01",
    note="Outbound C2 connection to known Tor exit node"))
events.append(ev(ts(1320), 5156, "SYSTEM", C2_IP, "DC-CORP01",
    note="Data exfiltration — sustained C2 beacon"))

# Background noise
print("[*] Adding background noise...")
for _ in range(200):
    events.append(ev(rand_ts(0, 1400), random.choice([4624, 4634, 4688, 4768]),
        random.choice(USERS), f"192.168.1.{random.randint(10,50)}",
        random.choice(HOSTS), 2,
        proc=random.choice([
            "C:\\Windows\\System32\\svchost.exe",
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "C:\\Windows\\explorer.exe",
        ])))

events.sort(key=lambda e: e["TimeCreated"])

Path("artifacts/logs").mkdir(parents=True, exist_ok=True)
with open("artifacts/logs/incident_events.json", "w") as f:
    json.dump({"events": events}, f, indent=2)

print(f"\n[+] Generated {len(events)} events → artifacts/logs/incident_events.json")
print(f"    Attack phases: Initial Access → Discovery → PrivEsc → Lateral → Dump → Persist")
print(f"    Attack duration: ~22 minutes (09:30 – 09:52)")
print(f"    Affected hosts: WS-ACCT01, WS-HR03, SERVER-FILE02, DC-CORP01")
