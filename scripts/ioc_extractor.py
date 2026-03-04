#!/usr/bin/env python3
"""
ioc_extractor.py
Extracts Indicators of Compromise (IOCs) from incident artifacts.
Identifies malicious IPs, hashes, domains, usernames, and processes.

Author: Bilal Ansari
Project: Incident Response Simulation — May 2025
"""

import json
import re
import hashlib
from pathlib import Path
from collections import defaultdict

# ── Known malicious indicators (simulated threat intel) ──────────────────────
KNOWN_BAD_IPS = {
    "192.168.1.99":  "Internal attacker pivot host",
    "10.0.0.254":    "C2 beacon source",
    "185.220.101.5": "Known Tor exit node",
}

KNOWN_BAD_PROCS = {
    "mimikatz.exe", "procdump.exe", "wce.exe", "gsecdump.exe",
    "pwdump.exe", "fgdump.exe", "psexec.exe", "psexesvc.exe",
    "meterpreter", "cobalt", "beacon.exe",
}

LOLBINS = {
    "certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
    "rundll32.exe", "wscript.exe", "cscript.exe", "msiexec.exe",
}

# Regex patterns for IOC extraction from raw text/logs
PATTERNS = {
    "ipv4":   re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
    "md5":    re.compile(r'\b[a-fA-F0-9]{32}\b'),
    "sha256": re.compile(r'\b[a-fA-F0-9]{64}\b'),
    "domain": re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|gov|edu|ru|cn)\b'),
    "url":    re.compile(r'https?://[^\s"\'<>]+'),
}


class IOCExtractor:
    def __init__(self, artifacts_dir: str = "artifacts", output_dir: str = "output"):
        self.artifacts_dir = Path(artifacts_dir)
        self.output_dir    = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.iocs = defaultdict(dict)   # type -> {value: context}
        self.stats = defaultdict(int)

    def run(self):
        print("[*] Scanning artifacts for IOCs...")
        for f in self.artifacts_dir.rglob("*"):
            if f.suffix in (".json", ".log", ".txt", ".csv"):
                self._scan_file(f)
        self._enrich()
        self._print_report()
        self._export()

    def _scan_file(self, path: Path):
        text = path.read_text(errors="ignore")
        source = path.name

        # Regex-based extraction
        for ioc_type, pattern in PATTERNS.items():
            for match in pattern.findall(text):
                if ioc_type == "ipv4" and self._is_private_noise(match):
                    continue
                self.iocs[ioc_type][match] = {"source": source, "enriched": False}
                self.stats[ioc_type] += 1

        # Structured JSON extraction
        try:
            data = json.loads(text)
            events = data if isinstance(data, list) else data.get("events", [])
            for e in events:
                self._extract_from_event(e, source)
        except Exception:
            pass

    def _extract_from_event(self, e: dict, source: str):
        proc = (e.get("ProcessName") or "").lower()
        proc_name = Path(proc).name if proc else ""
        user = e.get("TargetUserName") or ""
        ip   = e.get("IpAddress") or ""

        if proc_name in KNOWN_BAD_PROCS:
            self.iocs["malicious_process"][proc_name] = {
                "source": source, "type": "known_bad", "full_path": proc}
            self.stats["malicious_process"] += 1

        if proc_name in LOLBINS:
            self.iocs["lolbin"][proc_name] = {
                "source": source, "type": "living_off_the_land"}
            self.stats["lolbin"] += 1

        if ip and ip not in ("N/A", "127.0.0.1", "-", "::1"):
            context = KNOWN_BAD_IPS.get(ip, "observed in logs")
            self.iocs["ipv4"][ip] = {"source": source, "context": context}

        if user and user not in ("N/A", "SYSTEM", "-", "ANONYMOUS LOGON"):
            self.iocs["username"][user] = {"source": source}

    def _is_private_noise(self, ip: str) -> bool:
        """Filter out common internal/noise IPs."""
        noise = ("0.0.0.0", "255.255.255.255", "127.0.0.1")
        return ip in noise

    def _enrich(self):
        """Cross-reference extracted IOCs against known bad list."""
        for ip in self.iocs["ipv4"]:
            if ip in KNOWN_BAD_IPS:
                self.iocs["ipv4"][ip]["threat_intel"] = KNOWN_BAD_IPS[ip]
                self.iocs["ipv4"][ip]["enriched"] = True

        for proc in self.iocs["malicious_process"]:
            self.iocs["malicious_process"][proc]["mitre"] = "T1003 - Credential Dumping"
            self.iocs["malicious_process"][proc]["enriched"] = True

    def _print_report(self):
        print("\n" + "=" * 65)
        print("  IOC EXTRACTION REPORT")
        print("=" * 65)
        total = sum(len(v) for v in self.iocs.values())
        print(f"  Total unique IOCs     : {total}")
        for ioc_type, items in self.iocs.items():
            enriched = sum(1 for v in items.values() if v.get("enriched"))
            print(f"  {ioc_type:<22}: {len(items):>3}  ({enriched} enriched)")
        print("=" * 65)

        if self.iocs.get("malicious_process"):
            print("\n[!] MALICIOUS PROCESSES DETECTED:")
            for proc, ctx in self.iocs["malicious_process"].items():
                print(f"    {proc}")
                if ctx.get("full_path"):
                    print(f"    Path  : {ctx['full_path']}")
                if ctx.get("mitre"):
                    print(f"    MITRE : {ctx['mitre']}")

        if self.iocs.get("ipv4"):
            print("\n[!] ATTACKER IP ADDRESSES:")
            for ip, ctx in self.iocs["ipv4"].items():
                intel = ctx.get("threat_intel", ctx.get("context", ""))
                print(f"    {ip:<18} — {intel}")

    def _export(self):
        out = {ioc_type: dict(items) for ioc_type, items in self.iocs.items()}
        path = self.output_dir / "iocs.json"
        with open(path, "w") as f:
            json.dump(out, f, indent=2)
        print(f"\n[+] IOCs exported to {path}")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="IOC Extractor — Bilal Ansari")
    parser.add_argument("--artifacts", default="artifacts")
    parser.add_argument("--output",    default="output")
    args = parser.parse_args()

    extractor = IOCExtractor(args.artifacts, args.output)
    extractor.run()
