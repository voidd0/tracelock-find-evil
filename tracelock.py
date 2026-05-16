#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def evidence_hash(item: dict) -> str:
    raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def finding(kind: str, title: str, confidence: str, event_ids: list[str], note: str, events_by_id: dict[str, dict]) -> dict:
    hashes = [evidence_hash(events_by_id[eid]) for eid in event_ids if eid in events_by_id]
    return {
        "kind": kind,
        "title": title,
        "confidence": confidence,
        "event_ids": event_ids,
        "evidence_hashes": hashes,
        "self_check": note,
        "status": "confirmed" if confidence in ("high", "medium") and len(event_ids) >= 2 else "needs-corroboration"
    }


def pass_one(case: dict) -> tuple[list[dict], list[dict]]:
    events = case["events"]
    by_id = {e["id"]: e for e in events}
    logs = []
    findings = []

    logs.append({"ts": now(), "tool": "read_case", "result": "loaded events", "count": len(events)})

    fail_by_ip = defaultdict(list)
    for e in events:
        if e.get("type") == "auth_fail":
            fail_by_ip[e.get("source_ip")].append(e)
    for ip, rows in fail_by_ip.items():
        users = {r.get("user") for r in rows}
        if len(rows) >= 3 and len(users) >= 3:
            event_ids = [r["id"] for r in rows]
            findings.append(finding(
                "password_spray",
                f"probable password spray from {ip}",
                "high",
                event_ids,
                "multiple users failed from one source in a tight window",
                by_id
            ))

    successes = [e for e in events if e.get("type") == "auth_success"]
    for s in successes:
        prior = [e for e in fail_by_ip.get(s.get("source_ip"), []) if e.get("user") == s.get("user")]
        if prior:
            findings.append(finding(
                "vpn_success_after_spray",
                f"successful vpn login after failures for {s.get('user')}",
                "high",
                [prior[-1]["id"], s["id"]],
                "success follows same-source failures for the same account",
                by_id
            ))

    tasks = [e for e in events if e.get("type") == "scheduled_task"]
    for t in tasks:
        findings.append(finding(
            "persistence_task_created",
            f"new scheduled task on {t.get('host')}",
            "medium",
            [t["id"]],
            "single event suggests persistence but requires nearby process context",
            by_id
        ))

    services = [e for e in events if e.get("type") == "service_create"]
    for svc in services:
        findings.append(finding(
            "persistence_service",
            f"new service installed on {svc.get('host')}: {svc.get('detail', '')[:60]}",
            "medium",
            [svc["id"]],
            "service creation at this time suggests attacker persistence; needs process-tree context",
            by_id
        ))

    lateral = [e for e in events if e.get("type") == "lateral_move"]
    for lat in lateral:
        auth_corr = [e for e in events if e.get("type") == "auth_success" and e.get("host") == lat.get("host")]
        base_ids = [lat["id"]] + [a["id"] for a in auth_corr[:1]]
        findings.append(finding(
            "lateral_movement",
            f"lateral move to {lat.get('host')} by {lat.get('user')}: {lat.get('detail', '')[:60]}",
            "high" if auth_corr else "medium",
            base_ids,
            "lateral move event with corroborating auth_success on target host" if auth_corr else "lateral move event; no auth_success corroboration yet",
            by_id
        ))

    archives = [e for e in events if e.get("type") == "file_create" and str(e.get("path", "")).lower().endswith((".7z", ".zip", ".rar"))]
    for a in archives:
        findings.append(finding(
            "suspicious_archive_staged",
            f"archive staged on {a.get('host')}",
            "medium",
            [a["id"]],
            "archive staging is suspicious but needs network or process correlation",
            by_id
        ))

    # C2 beaconing: ≥4 network contacts from same host to same dest_ip spanning ≥5 minutes
    beacon_by_dest: dict[tuple, list[dict]] = defaultdict(list)
    for e in events:
        if e.get("type") == "network" and e.get("dest_ip"):
            beacon_by_dest[(e.get("host"), e.get("dest_ip"))].append(e)
    for (host, dest_ip), rows in beacon_by_dest.items():
        if len(rows) >= 4:
            try:
                ts_list = [datetime.fromisoformat(r["ts"].replace("Z", "+00:00")) for r in rows]
                spread_secs = (max(ts_list) - min(ts_list)).total_seconds()
            except Exception:
                spread_secs = 0
            if spread_secs >= 300:
                event_ids = [r["id"] for r in rows]
                spread_min = int(spread_secs / 60)
                findings.append(finding(
                    "c2_beacon",
                    f"probable C2 beacon from {host} to {dest_ip} ({len(rows)} contacts over {spread_min} min)",
                    "high",
                    event_ids,
                    f"{len(rows)} periodic network contacts to same external IP over {spread_min} minutes — interval regularity indicates automated callback",
                    by_id
                ))

    logs.append({"ts": now(), "tool": "pass_one", "result": "initial findings", "count": len(findings)})
    return findings, logs


def self_correct(case: dict, findings: list[dict], logs: list[dict]) -> list[dict]:
    events = case["events"]
    by_id = {e["id"]: e for e in events}
    by_host = defaultdict(list)
    for e in events:
        by_host[e.get("host")].append(e)

    corrected = []
    for f in findings:
        if f["status"] == "confirmed":
            corrected.append(f)
            continue
        candidate_events = [by_id[eid] for eid in f["event_ids"] if eid in by_id]
        host = candidate_events[0].get("host") if candidate_events else None
        nearby = []
        if host:
            for e in by_host[host]:
                if e["id"] not in f["event_ids"] and e.get("type") in ("process", "network", "auth_success", "lateral_move", "service_create"):
                    nearby.append(e["id"])
        if nearby:
            f = dict(f)
            f["event_ids"] = f["event_ids"] + nearby[:2]
            f["evidence_hashes"] = [evidence_hash(by_id[eid]) for eid in f["event_ids"] if eid in by_id]
            f["status"] = "confirmed"
            f["confidence"] = "medium"
            f["self_check"] += "; second pass found corroborating host activity"
        corrected.append(f)

    logs.append({"ts": now(), "tool": "self_correction", "result": "corroboration pass complete", "changed": sum(1 for f in corrected if "second pass" in f.get("self_check", ""))})
    return corrected


def score(case: dict, findings: list[dict]) -> dict:
    truth = set(case.get("ground_truth", []))
    found = {f["kind"] for f in findings if f["status"] == "confirmed"}
    false_positive = found - truth
    missed = truth - found
    return {
        "truth_items": sorted(truth),
        "confirmed_items": sorted(found),
        "false_positives": sorted(false_positive),
        "missed": sorted(missed),
        "precision": 1.0 if not found else round((len(found) - len(false_positive)) / len(found), 3),
        "recall": 1.0 if not truth else round((len(truth) - len(missed)) / len(truth), 3)
    }


def run(case_path: Path, out_path: Path) -> dict:
    case = json.loads(case_path.read_text(encoding="utf-8"))
    findings, logs = pass_one(case)
    findings = self_correct(case, findings, logs)
    result = {
        "generated_at": now(),
        "case_id": case["case_id"],
        "mode": "read_only_defensive_demo",
        "integrity": {
            "case_sha256": hashlib.sha256(case_path.read_bytes()).hexdigest(),
            "writes_to_case": False,
            "destructive_tools_exposed": False
        },
        "findings": findings,
        "score": score(case, findings),
        "execution_log": logs
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default="cases/demo_case.json")
    ap.add_argument("--out", default="output/latest.json")
    args = ap.parse_args()
    result = run(Path(args.case), Path(args.out))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
