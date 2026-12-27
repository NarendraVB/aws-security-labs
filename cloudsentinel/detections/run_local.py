#!/usr/bin/env python3
"""Run CloudSentinel detections over logs pulled from S3.

    aws s3 sync s3://<logs_bucket> ./logs
    python run_local.py ./logs --var VICTIM_IPS=<victim public ip>,<victim private ip>

Writes alerts.json and prints a timeline. The same parsers/engine will run inside
Lambda in Phase 2; this lets you develop and test rules on your laptop first.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from engine import SEVERITY_ORDER, Engine, load_rules
from parsers import detect_source, parse_bytes

COLORS = {"low": "\033[36m", "medium": "\033[33m", "high": "\033[31m", "critical": "\033[1;41m"}
RESET = "\033[0m"


def collect(paths):
    events, counts = [], {}
    for root in paths:
        root = Path(root)
        files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
        for f in files:
            src = detect_source(str(f))
            if not src or f.name.endswith(".digest.json.gz") or "CloudTrail-Digest" in str(f):
                continue
            try:
                evs = parse_bytes(str(f), f.read_bytes(), src)
            except Exception as exc:  # keep going on one bad file
                print(f"[warn] {f}: {exc}", file=sys.stderr)
                continue
            events.extend(evs)
            counts[src] = counts.get(src, 0) + len(evs)
    return events, counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+", help="log folders or files")
    ap.add_argument("--rules", default=str(Path(__file__).parent / "rules"))
    ap.add_argument("--var", action="append", default=[], help="NAME=value (repeatable)")
    ap.add_argument("--out", default="alerts.json")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()

    variables = dict(v.split("=", 1) for v in args.var)
    if "VICTIM_IPS" not in variables:
        print("[warn] VICTIM_IPS not set - CLOUD-001 will flag the instance's own API calls too", file=sys.stderr)

    rules = load_rules(args.rules)
    events, counts = collect(args.paths)
    alerts = Engine(rules, variables).process(events)

    print(f"Parsed {len(events)} events: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    print(f"Loaded {len(rules)} rules, {len(alerts)} alerts\n")
    for a in sorted(alerts, key=lambda x: x["ts"]):
        when = datetime.fromtimestamp(a["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        sev = a["severity"].upper()
        if not args.no_color:
            sev = f"{COLORS.get(a['severity'], '')}{sev}{RESET}"
        grp = " ".join(f"{k}={v}" for k, v in a.get("group", {}).items())
        print(f"{when}Z  {sev:<8}  {a['rule_id']:<9} {a['title']}  {grp}  [{', '.join(a['attack'])}]")

    Path(args.out).write_text(json.dumps(alerts, indent=2, default=str))
    worst = max((SEVERITY_ORDER[a["severity"]] for a in alerts), default=0)
    print(f"\nWrote {args.out}")
    sys.exit(0 if worst < 4 else 2)


if __name__ == "__main__":
    main()
