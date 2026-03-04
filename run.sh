#!/bin/bash
# ============================================================
# run.sh — Incident Response Simulation: One-shot runner
# Author: Bilal Ansari
#
# Usage: chmod +x run.sh && ./run.sh
# No pip install needed — uses Python standard library only.
# ============================================================

set -e

GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'

echo ""
echo -e "${CYAN}=================================================${NC}"
echo -e "${CYAN}   Incident Response Simulation Lab${NC}"
echo -e "${CYAN}   github.com/bilxall/ir-simulation${NC}"
echo -e "${CYAN}=================================================${NC}"
echo ""

echo -e "${YELLOW}[1/5] Checking Python 3...${NC}"
if ! command -v python3 &>/dev/null; then
    echo -e "${RED}[!] Python 3 not found. Install from python.org${NC}"; exit 1
fi
echo -e "${GREEN}[+] $(python3 --version) found${NC}"

echo ""
echo -e "${YELLOW}[2/5] Creating directories...${NC}"
mkdir -p artifacts/logs artifacts/memory output docs
echo -e "${GREEN}[+] Ready${NC}"

echo ""
echo -e "${YELLOW}[3/5] Generating incident artifacts (multi-stage attack)...${NC}"
python3 scripts/generate_artifacts.py

echo ""
echo -e "${YELLOW}[4/5] Reconstructing attack timeline...${NC}"
echo ""
python3 scripts/timeline_builder.py

echo ""
echo -e "${YELLOW}[5/5] Extracting IOCs...${NC}"
echo ""
python3 scripts/ioc_extractor.py

echo ""
echo -e "${CYAN}=================================================${NC}"
echo -e "${GREEN}  Done! Output files:${NC}"
echo -e "${GREEN}    output/attack_timeline.json  — full event timeline${NC}"
echo -e "${GREEN}    output/incident_summary.json — attack summary + IOCs${NC}"
echo -e "${GREEN}    output/timeline.csv          — import into Splunk${NC}"
echo -e "${GREEN}    output/iocs.json             — extracted indicators${NC}"
echo -e "${GREEN}    report/IR-2025-001.md        — full incident report${NC}"
echo -e "${CYAN}=================================================${NC}"
echo ""
echo -e "${YELLOW}  SCREENSHOT THIS OUTPUT for GitHub README${NC}"
echo ""
