#!/usr/bin/env python3
"""Run accuracy suite across all TraceLock Ops fixture cases."""
from __future__ import annotations

import json
from pathlib import Path
from datetime import datetime, timezone

import tracelock_ops

CASES = [
    ("cases/demo_incident.json", "output/case-demo.json"),
    ("cases/ransomware_staging_case.json", "output/case-ransomware.json"),
    ("cases/insider_exfil_case.json", "output/case-insider.json"),
]

def main() -> int:
    results = []
    all_perfect = True
    for case_path_str, out_path_str in CASES:
        case_path = Path(case_path_str)
        out_path = Path(out_path_str)
        result = tracelock_ops.run(case_path, out_path)
        s = result["score"]
        perfect = s["precision"] == 1.0 and s["recall"] == 1.0 and not s["missed"] and not s["false_positives"]
        if not perfect:
            all_perfect = False
        results.append({
            "incident_id": result["incident_id"],
            "precision": s["precision"],
            "recall": s["recall"],
            "confirmed_count": len(s["confirmed_items"]),
            "missed": s["missed"],
            "false_positives": s["false_positives"],
            "perfect": perfect,
        })
        status = "PERFECT" if perfect else "FAIL"
        print(f"[{status}] {result['incident_id']}: P={s['precision']} R={s['recall']} confirmed={len(s['confirmed_items'])}")

    accuracy_report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "suite": "splunk-agentic-ops",
        "total_cases": len(results),
        "perfect_cases": sum(1 for r in results if r["perfect"]),
        "all_perfect": all_perfect,
        "mean_precision": round(sum(r["precision"] for r in results) / len(results), 3),
        "mean_recall": round(sum(r["recall"] for r in results) / len(results), 3),
        "cases": results,
    }

    out = Path("output/accuracy_report.json")
    out.write_text(json.dumps(accuracy_report, indent=2), encoding="utf-8")
    print(f"\nSuite: {accuracy_report['perfect_cases']}/{accuracy_report['total_cases']} perfect — mean P={accuracy_report['mean_precision']} R={accuracy_report['mean_recall']}")
    print("all_perfect:", all_perfect)
    return 0 if all_perfect else 1


if __name__ == "__main__":
    raise SystemExit(main())
