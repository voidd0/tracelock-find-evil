#!/usr/bin/env python3
"""
Tracelock accuracy suite — runs every case in cases/ and produces
a JSON accuracy report and a human-readable summary.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from datetime import datetime, timezone

import tracelock


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_suite(cases_dir: Path, out_dir: Path) -> dict:
    cases_dir = Path(cases_dir)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    case_files = sorted(cases_dir.glob("*.json"))
    results = []

    for cf in case_files:
        out_path = out_dir / f"{cf.stem}.json"
        r = tracelock.run(cf, out_path)
        s = r["score"]
        results.append({
            "case_id": r["case_id"],
            "case_file": cf.name,
            "precision": s["precision"],
            "recall": s["recall"],
            "truth_items": s["truth_items"],
            "confirmed_items": s["confirmed_items"],
            "false_positives": s["false_positives"],
            "missed": s["missed"],
            "findings_count": len(r["findings"]),
            "log_steps": len(r["execution_log"]),
        })

    n = len(results)
    avg_p = round(sum(r["precision"] for r in results) / n, 4) if n else 0
    avg_r = round(sum(r["recall"] for r in results) / n, 4) if n else 0
    perfect = sum(1 for r in results if r["precision"] == 1.0 and r["recall"] == 1.0)

    report = {
        "generated_at": now(),
        "agent": "Tracelock Evidence Ladder",
        "version": "1.2.0",
        "mode": "read_only_defensive",
        "summary": {
            "total_cases": n,
            "perfect_score_cases": perfect,
            "mean_precision": avg_p,
            "mean_recall": avg_r,
            "all_perfect": perfect == n,
        },
        "cases": results,
    }

    report_path = out_dir / "accuracy_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    # human-readable summary
    lines = [
        "# Tracelock Accuracy Report",
        f"Generated: {report['generated_at']}",
        f"Agent: {report['agent']} v{report['version']}",
        "",
        f"## Summary",
        f"- Cases run: {n}",
        f"- Perfect (P=1.0 R=1.0): {perfect}/{n}",
        f"- Mean precision: {avg_p}",
        f"- Mean recall: {avg_r}",
        "",
        "## Per-Case Results",
    ]
    for r in results:
        status = "✅ PASS" if r["precision"] == 1.0 and r["recall"] == 1.0 else "⚠️ PARTIAL"
        lines.append(f"### {r['case_id']} — {status}")
        lines.append(f"- File: `{r['case_file']}`")
        lines.append(f"- Precision: {r['precision']} | Recall: {r['recall']}")
        lines.append(f"- Truth items: {r['truth_items']}")
        lines.append(f"- Confirmed: {r['confirmed_items']}")
        if r["false_positives"]:
            lines.append(f"- False positives: {r['false_positives']}")
        if r["missed"]:
            lines.append(f"- Missed: {r['missed']}")
        lines.append("")

    md_path = out_dir / "accuracy_report.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")

    return report


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default="cases")
    ap.add_argument("--out", default="output/suite")
    args = ap.parse_args()
    report = run_suite(Path(args.cases), Path(args.out))
    s = report["summary"]
    print(f"Ran {s['total_cases']} cases — {s['perfect_score_cases']} perfect — mean P={s['mean_precision']} R={s['mean_recall']}")
    print(f"Report: {Path(args.out) / 'accuracy_report.md'}")
    return 0 if report["summary"]["all_perfect"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
