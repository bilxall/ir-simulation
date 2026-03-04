#!/usr/bin/env python3
"""
timeline_builder.py
Reconstructs an attack timeline from Windows event logs, Sysmon data,
and network artifacts. Maps each event to a MITRE ATT&CK phase.

Author: Bilal Ansari
Project: Incident Response Simulation — May 2025
"""

import json
import csv
from datetime import datetime
from pathlib import Path
from collections import defaultdict

# ── MITRE ATT&CK Phase Mapping ────────────────────────────────────────────────
MITRE_PHASES = {
    "initial_access":     {"id": "TA0001", "name": "Initial Access"},
    "execution":          {"id": "TA0002", "name": "Execution"},
    "persistence":        {"id": "TA0003", "name": "Persistence"},
    "privilege_escalation":{"id": "TA0004", "name": "Privilege Escalation"},
    "defense_evasion":    {"id": "TA0005", "name": "Defense Evasion"},
    "credential_access":  {"id": "TA0006", "name": "Credential Access"},
    "lateral_movement":   {"id": "TA0008", "name": "Lateral Movement"},
    "exfiltration":       {"id": "TA0010", "name": "Exfiltration"},
}

TECHNIQUE_MAP = {
    4625: ("initial_access",       "T1110",     "Brute Force"),
    4624: ("lateral_movement",     "T1021",     "Remote Services"),
    4648: ("lateral_movement",     "T1021.002", "SMB/Windows Admin Shares"),
    4688: ("execution",            "T1059",     "Command and Scripting Interpreter"),
    4698: ("persistence",          "TA0003",    "Scheduled Task/Job"),
    4720: ("persistence",          "T1136",     "Create Account"),
    4672: ("privilege_escalation", "T1078",     "Valid Accounts"),
    4776: ("credential_access",    "T1550.002", "Pass the Hash"),
    7045: ("persistence",          "T1543.003", "Windows Service"),
    5156: ("lateral_movement",     "T1021",     "Allowed Network Connection"),
}

SUSPICIOUS_PROCS = {
    "mimikatz.exe":   ("credential_access",  "T1003",     "OS Credential Dumping"),
    "procdump.exe":   ("credential_access",  "T1003.001", "LSASS Memory"),
    "psexec.exe":     ("lateral_movement",   "T1021.002", "SMB/Windows Admin Shares"),
    "wce.exe":        ("credential_access",  "T1003",     "OS Credential Dumping"),
    "net.exe":        ("discovery",          "T1087",     "Account Discovery"),
    "whoami.exe":     ("discovery",          "T1033",     "System Owner/User Discovery"),
    "ipconfig.exe":   ("discovery",          "T1016",     "System Network Configuration"),
    "nmap":           ("discovery",          "T1046",     "Network Service Discovery"),
    "certutil.exe":   ("defense_evasion",    "T1140",     "Deobfuscate/Decode Files"),
    "powershell.exe": ("execution",          "T1059.001", "PowerShell"),
}


class TimelineBuilder:
    def __init__(self, artifacts_dir: str = "artifacts", output_dir: str = "output"):
        self.artifacts_dir = Path(artifacts_dir)
        self.output_dir    = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.timeline = []
        self.iocs     = defaultdict(set)

    # ── Load ──────────────────────────────────────────────────────────────────

    def load_all(self):
        print("[*] Loading artifacts...")
        loaded = 0
        for f in self.artifacts_dir.rglob("*.json"):
            data = json.loads(f.read_text())
            events = data if isinstance(data, list) else data.get("events", [])
            for e in events:
                self._process_event(e)
                loaded += 1
        print(f"[+] Processed {loaded} events from {self.artifacts_dir}")

    def _process_event(self, e: dict):
        ts_raw = e.get("TimeCreated") or e.get("timestamp") or ""
        try:
            ts = datetime.fromisoformat(ts_raw)
        except Exception:
            ts = datetime.min

        eid      = int(e.get("EventID") or 0)
        user     = e.get("TargetUserName") or e.get("username") or "N/A"
        host     = e.get("WorkstationName") or e.get("hostname") or "N/A"
        src_ip   = e.get("IpAddress") or "N/A"
        proc     = e.get("ProcessName") or ""
        proc_low = Path(proc).name.lower() if proc else ""

        phase = technique_id = technique_name = None

        # Check process name first
        for keyword, (ph, tid, tname) in SUSPICIOUS_PROCS.items():
            if keyword in proc_low:
                phase, technique_id, technique_name = ph, tid, tname
                self.iocs["suspicious_processes"].add(proc)
                break

        # Fall back to event ID mapping
        if not phase and eid in TECHNIQUE_MAP:
            phase, technique_id, technique_name = TECHNIQUE_MAP[eid]

        if not phase:
            return  # skip uninteresting events

        # Track IOCs
        if src_ip not in ("N/A", "127.0.0.1", "-"):
            self.iocs["ip_addresses"].add(src_ip)
        if user not in ("N/A", "SYSTEM", "-"):
            self.iocs["usernames"].add(user)
        if host not in ("N/A", "-"):
            self.iocs["hostnames"].add(host)

        mitre = MITRE_PHASES.get(phase, {"id": "N/A", "name": phase})

        self.timeline.append({
            "timestamp":      ts.isoformat() if ts != datetime.min else "N/A",
            "event_id":       eid,
            "tactic":         mitre["name"],
            "tactic_id":      mitre["id"],
            "technique":      technique_name,
            "technique_id":   technique_id,
            "user":           user,
            "hostname":       host,
            "source_ip":      src_ip,
            "process":        proc or "N/A",
            "raw_event":      e,
        })

    # ── Analyze ───────────────────────────────────────────────────────────────

    def build_attack_phases(self) -> dict:
        """Group timeline events by MITRE tactic for phase analysis."""
        phases = defaultdict(list)
        for event in sorted(self.timeline, key=lambda x: x["timestamp"]):
            phases[event["tactic"]].append(event)
        return dict(phases)

    def get_attack_summary(self) -> dict:
        phases   = self.build_attack_phases()
        duration = self._calculate_duration()
        return {
            "total_events":    len(self.timeline),
            "attack_phases":   list(phases.keys()),
            "phase_count":     len(phases),
            "ioc_summary": {
                "unique_ips":       len(self.iocs["ip_addresses"]),
                "unique_users":     len(self.iocs["usernames"]),
                "unique_hosts":     len(self.iocs["hostnames"]),
                "malicious_procs":  len(self.iocs["suspicious_processes"]),
            },
            "attack_duration": duration,
            "iocs":            {k: list(v) for k, v in self.iocs.items()},
        }

    def _calculate_duration(self) -> str:
        timestamps = [e["timestamp"] for e in self.timeline if e["timestamp"] != "N/A"]
        if len(timestamps) < 2:
            return "N/A"
        timestamps.sort()
        start = datetime.fromisoformat(timestamps[0])
        end   = datetime.fromisoformat(timestamps[-1])
        delta = end - start
        h, rem = divmod(int(delta.total_seconds()), 3600)
        m, s   = divmod(rem, 60)
        return f"{h}h {m}m {s}s"

    # ── Report ────────────────────────────────────────────────────────────────

    def print_report(self):
        summary = self.get_attack_summary()
        phases  = self.build_attack_phases()

        print("\n" + "=" * 65)
        print("  INCIDENT RESPONSE — ATTACK TIMELINE REPORT")
        print("=" * 65)
        print(f"  Total timeline events : {summary['total_events']}")
        print(f"  Attack phases covered : {summary['phase_count']}")
        print(f"  Attack duration       : {summary['attack_duration']}")
        print(f"  Unique attacker IPs   : {summary['ioc_summary']['unique_ips']}")
        print(f"  Compromised accounts  : {summary['ioc_summary']['unique_users']}")
        print(f"  Affected hosts        : {summary['ioc_summary']['unique_hosts']}")
        print(f"  Malicious processes   : {summary['ioc_summary']['malicious_procs']}")
        print("=" * 65)

        for tactic, events in phases.items():
            print(f"\n── Phase: {tactic} ({'first event: ' + events[0]['timestamp'][:19]})")
            for ev in events[:3]:  # show first 3 per phase
                print(f"   [{ev['technique_id']}] {ev['technique']}")
                print(f"   User: {ev['user']}  |  Host: {ev['hostname']}  |  IP: {ev['source_ip']}")
                if ev['process'] != "N/A":
                    print(f"   Process: {ev['process']}")
            if len(events) > 3:
                print(f"   ... and {len(events) - 3} more events")

        print("\n── IOC Summary")
        for ioc_type, values in summary["iocs"].items():
            print(f"   {ioc_type}: {', '.join(list(values)[:5])}")

    def export(self):
        """Export full timeline and summary to output/."""
        timeline_path = self.output_dir / "attack_timeline.json"
        summary_path  = self.output_dir / "incident_summary.json"
        csv_path      = self.output_dir / "timeline.csv"

        with open(timeline_path, "w") as f:
            json.dump(self.timeline, f, indent=2)

        with open(summary_path, "w") as f:
            json.dump(self.get_attack_summary(), f, indent=2)

        if self.timeline:
            with open(csv_path, "w", newline="") as f:
                keys = [k for k in self.timeline[0].keys() if k != "raw_event"]
                writer = csv.DictWriter(f, fieldnames=keys)
                writer.writeheader()
                for row in self.timeline:
                    writer.writerow({k: row[k] for k in keys})

        print(f"\n[+] Exported:")
        print(f"    {timeline_path}")
        print(f"    {summary_path}")
        print(f"    {csv_path}")


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="IR Timeline Builder — Bilal Ansari")
    parser.add_argument("--artifacts", default="artifacts", help="Artifacts directory")
    parser.add_argument("--output",    default="output",    help="Output directory")
    args = parser.parse_args()

    builder = TimelineBuilder(args.artifacts, args.output)
    builder.load_all()
    builder.print_report()
    builder.export()
