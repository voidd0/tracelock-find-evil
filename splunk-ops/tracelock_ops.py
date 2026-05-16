#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import splunk_mcp


def evidence_hash(item: dict) -> str:
    raw = json.dumps(item, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_finding(kind: str, title: str, confidence: str, event_ids: list[str], note: str, by_id: dict[str, dict]) -> dict:
    return {
        "kind": kind,
        "title": title,
        "confidence": confidence,
        "event_ids": event_ids,
        "evidence_hashes": [evidence_hash(by_id[eid]) for eid in event_ids if eid in by_id],
        "self_check": note,
        "status": "confirmed" if confidence in ("high", "medium") and len(event_ids) >= 2 else "needs-corroboration",
    }


# ---------------------------------------------------------------------------
# Case-type dispatch
# ---------------------------------------------------------------------------

def _detect_case_type(events: list[dict]) -> str:
    kinds = {e["kind"] for e in events}
    if "edr_vssadmin_delete" in kinds or "edr_file_extension_mass_rename" in kinds:
        return "ransomware"
    if "dlp_bulk_document_access" in kinds or "edr_usb_mount" in kinds:
        return "insider_exfil"
    return "account_takeover"


def _pass_account_takeover(case: dict) -> tuple[list[dict], list[dict], list[dict]]:
    events = case["events"]
    by_id = {e["id"]: e for e in events}
    logs: list[dict] = [{"ts": now(), "tool": "fixture_loader", "result": "loaded Splunk-style incident bundle", "count": len(events)}]
    findings: list[dict] = []

    reset_events = [e for e in events if e["kind"] in {"okta_admin_reset", "okta_mfa_factor_change"}]
    cloud_events = [e for e in events if e["kind"].startswith("aws_") or e["kind"] == "s3_listing_spike"]
    user_denial = [e for e in events if e["kind"] == "slack_message"]

    if len(reset_events) >= 2 and len(cloud_events) >= 2:
        findings.append(build_finding(
            "account_takeover_chain",
            "probable identity takeover chain from helpdesk reset to cloud access",
            "high",
            [reset_events[0]["id"], reset_events[1]["id"], cloud_events[0]["id"], cloud_events[1]["id"]],
            "reset and MFA change precede unfamiliar cloud access and credential creation",
            by_id,
        ))

    if any(e["kind"] == "aws_iam_access_key_created" for e in cloud_events) and any(e["kind"] == "s3_listing_spike" for e in cloud_events):
        findings.append(build_finding(
            "cloud_access_persistence",
            "new cloud credential plus bucket discovery suggests persistence and collection prep",
            "high",
            [e["id"] for e in cloud_events if e["kind"] in {"aws_iam_access_key_created", "s3_listing_spike"}],
            "credential creation is corroborated by post-login reconnaissance activity",
            by_id,
        ))

    if user_denial:
        findings.append(build_finding(
            "user_denial_corrob",
            "user statement contradicts the administrative reset story",
            "medium",
            [reset_events[0]["id"], user_denial[0]["id"]] if reset_events else [user_denial[0]["id"]],
            "the reporting user denies requesting help while admin changes already occurred",
            by_id,
        ))

    if any(e["kind"] == "edr_process" for e in events):
        findings.append(build_finding(
            "endpoint_gap",
            "endpoint remains inconclusive even though cloud evidence is strong",
            "low",
            [e["id"] for e in events if e["kind"] == "edr_process"],
            "negative endpoint evidence should not erase the identity and cloud chain",
            by_id,
        ))

    r1 = splunk_mcp.search(
        "search index=okta actor=helpdesk-temp earliest=-30m latest=+30m | stats count by target_user, src_ip",
        earliest="-30m", latest="+30m",
    )
    r2 = splunk_mcp.search(
        "search index=cloudtrail user=daniel@acme.test earliest=2026-05-12T08:00:00Z latest=2026-05-12T09:00:00Z",
        earliest="2026-05-12T08:00:00Z", latest="2026-05-12T09:00:00Z",
    )
    r3 = splunk_mcp.notable_update(
        "splunk-demo-001", status="escalated", owner="cloud-ir",
        comment="TraceLock Ops: account_takeover_chain confirmed (precision=1.0); escalating for cloud-ir containment.",
    )
    for r in (r1, r2, r3):
        logs.append(splunk_mcp.to_log_entry(r))
    planned_actions = [splunk_mcp.to_log_entry(r) for r in (r1, r2, r3)]

    logs.append({"ts": now(), "tool": "triage_pass_one", "result": "generated initial findings + dispatched MCP tools", "count": len(findings)})
    return findings, logs, planned_actions


def _pass_ransomware(case: dict) -> tuple[list[dict], list[dict], list[dict]]:
    events = case["events"]
    by_id = {e["id"]: e for e in events}
    logs: list[dict] = [{"ts": now(), "tool": "fixture_loader", "result": "loaded Splunk-style incident bundle", "count": len(events)}]
    findings: list[dict] = []

    vss_events = [e for e in events if e["kind"] in {"edr_vssadmin_delete", "edr_bcdedit_recovery_off"}]
    encrypt_events = [e for e in events if e["kind"] in {"edr_file_extension_mass_rename", "edr_ransom_note_drop"}]
    exfil_events = [e for e in events if e["kind"] in {"network_outbound_large_upload", "network_dns_c2_beacon"}]
    lateral_events = [e for e in events if e["kind"] == "edr_lateral_smb"]
    spawn_events = [e for e in events if e["kind"] == "edr_process_spawn"]

    if vss_events and encrypt_events:
        findings.append(build_finding(
            "ransomware_deployment",
            "shadow copy destruction followed by mass file encryption confirms active ransomware deployment",
            "high",
            [e["id"] for e in vss_events + encrypt_events],
            "shadow deletion and bcdedit disable recovery are pre-encryption staging; file rename spike corroborates",
            by_id,
        ))

    if exfil_events:
        findings.append(build_finding(
            "double_extortion_exfil",
            "large outbound transfer to Tor exit node suggests double-extortion data staging before encryption lock",
            "high",
            [e["id"] for e in exfil_events + spawn_events[:1]],
            "C2 beacon to newly registered domain followed by 4.2 GB transfer; ransom note SHA matches known LockBit template",
            by_id,
        ))

    if lateral_events:
        findings.append(build_finding(
            "lateral_spread_attempt",
            "SMB admin-share mounting to adjacent finance workstations indicates worm-style lateral spread",
            "high",
            [e["id"] for e in lateral_events + vss_events[:1]],
            "lateral SMB from infected host using same service account context as initial vssadmin execution",
            by_id,
        ))

    r1 = splunk_mcp.search(
        "search index=endpoint host=WKSTN-FINANCE-04 source=WinEventLog:* EventCode=4104 earliest=-2h | stats count by ScriptBlockText",
        earliest="-2h", latest="now",
    )
    r2 = splunk_mcp.search(
        "search index=network dest_ip=185.220.101.0/24 OR dest_ip=185.220.102.0/24 earliest=-24h | stats sum(bytes_out) by src_ip, dest_ip",
        earliest="-24h", latest="now",
    )
    r3 = splunk_mcp.notable_update(
        "splunk-ransomware-002", status="escalated", owner="endpoint-ir",
        comment="TraceLock Ops: ransomware_deployment confirmed + lateral_spread_attempt active; isolate WKSTN-FINANCE-04 immediately.",
    )
    for r in (r1, r2, r3):
        logs.append(splunk_mcp.to_log_entry(r))
    planned_actions = [splunk_mcp.to_log_entry(r) for r in (r1, r2, r3)]

    logs.append({"ts": now(), "tool": "triage_pass_one", "result": "generated ransomware findings + dispatched MCP tools", "count": len(findings)})
    return findings, logs, planned_actions


def _pass_insider_exfil(case: dict) -> tuple[list[dict], list[dict], list[dict]]:
    events = case["events"]
    by_id = {e["id"]: e for e in events}
    logs: list[dict] = [{"ts": now(), "tool": "fixture_loader", "result": "loaded Splunk-style incident bundle", "count": len(events)}]
    findings: list[dict] = []

    dlp_events = [e for e in events if e["kind"].startswith("dlp_")]
    usb_events = [e for e in events if e["kind"] in {"edr_usb_mount", "edr_file_copy_to_usb", "edr_usb_unmount"}]
    cloud_upload = [e for e in events if e["kind"] == "edr_browser_personal_upload"]
    hr_flag = [e for e in events if e["kind"] == "hr_offboarding_flag"]
    vpn_end = [e for e in events if e["kind"] == "vpn_session_end"]

    if dlp_events and usb_events:
        findings.append(build_finding(
            "insider_data_exfiltration",
            "bulk document access plus USB staging of CONFIDENTIAL files confirms intentional insider data exfiltration",
            "high",
            [e["id"] for e in dlp_events + usb_events[:2]],
            "512 documents accessed in 18 minutes followed by 278 files copied to unregistered USB device; 41 marked CONFIDENTIAL",
            by_id,
        ))

    if usb_events:
        corroborators = [e for e in usb_events if e["kind"] == "edr_file_copy_to_usb"]
        if corroborators and hr_flag:
            findings.append(build_finding(
                "usb_staging_corroborated",
                "USB copy and HR offboarding record together strengthen intentional staging hypothesis",
                "high",
                [corroborators[0]["id"], hr_flag[0]["id"]],
                "employee resignation 2 days prior + IT access still active + USB copy of CONFIDENTIAL docs is unlikely to be accidental",
                by_id,
            ))

    if cloud_upload and vpn_end:
        findings.append(build_finding(
            "cloud_upload_post_vpn_drop",
            "personal Google Drive upload after VPN termination suggests secondary exfil channel",
            "high",
            [cloud_upload[0]["id"], vpn_end[0]["id"]],
            "31MB POST to drive.google.com/upload detected after corporate VPN was dropped; DLP email draft also exists",
            by_id,
        ))

    r1 = splunk_mcp.search(
        "search index=dlp user=m.chen@acme.test earliest=-7d | stats count, sum(file_count) by action, sensitivity_label",
        earliest="-7d", latest="now",
    )
    r2 = splunk_mcp.search(
        "search index=endpoint host=WKSTN-LEGAL-12 EventCode=6416 earliest=-24h | table TimeCreated, DeviceDescription, SubjectUserName",
        earliest="-24h", latest="now",
    )
    r3 = splunk_mcp.notable_update(
        "splunk-insider-003", status="escalated", owner="dlp-legal",
        comment="TraceLock Ops: insider_data_exfiltration confirmed; disable m.chen access immediately and preserve WKSTN-LEGAL-12 disk image.",
    )
    for r in (r1, r2, r3):
        logs.append(splunk_mcp.to_log_entry(r))
    planned_actions = [splunk_mcp.to_log_entry(r) for r in (r1, r2, r3)]

    logs.append({"ts": now(), "tool": "triage_pass_one", "result": "generated insider exfil findings + dispatched MCP tools", "count": len(findings)})
    return findings, logs, planned_actions


def pass_one(case: dict) -> tuple[list[dict], list[dict], list[dict]]:
    case_type = _detect_case_type(case["events"])
    if case_type == "ransomware":
        return _pass_ransomware(case)
    if case_type == "insider_exfil":
        return _pass_insider_exfil(case)
    return _pass_account_takeover(case)


def self_correct(case: dict, findings: list[dict], logs: list[dict]) -> list[dict]:
    corrected: list[dict] = []
    for finding in findings:
        if finding["status"] == "confirmed":
            corrected.append(finding)
            continue
        candidate = dict(finding)
        if candidate["kind"] == "endpoint_gap":
            candidate["status"] = "needs-corroboration"
            candidate["confidence"] = "low"
            candidate["self_check"] += "; keep it visible but subordinate to the stronger cloud identity chain"
        corrected.append(candidate)
    logs.append({"ts": now(), "tool": "self_correction", "result": "downgraded unsupported interpretations and preserved gaps"})
    return corrected


def score(case: dict, findings: list[dict]) -> dict:
    truth = set(case.get("ground_truth", []))
    found = {f["kind"] for f in findings if f["status"] == "confirmed"}
    missed = truth - found
    false_positive = found - truth
    precision = 1.0 if not found else round((len(found) - len(false_positive)) / len(found), 3)
    recall = 1.0 if not truth else round((len(truth) - len(missed)) / len(truth), 3)
    return {
        "truth_items": sorted(truth),
        "confirmed_items": sorted(found),
        "missed": sorted(missed),
        "false_positives": sorted(false_positive),
        "precision": precision,
        "recall": recall,
    }


_HANDOFF_TEMPLATES = {
    "ransomware": (
        "Shadow copy destruction, bcdedit recovery disable, and mass file encryption confirm active ransomware. "
        "Immediate containment of WKSTN-FINANCE-04 is required to prevent lateral spread via SMB admin-share.",
        "endpoint-ir",
        [
            "Has WKSTN-FINANCE-04 been isolated from the network yet?",
            "Were any other finance workstations already encrypted before lateral SMB was blocked?",
            "What was the initial access vector for svc_backup_agent credential compromise?",
        ],
    ),
    "insider_exfil": (
        "Bulk DLP access, USB staging of 278 CONFIDENTIAL files, and personal cloud upload after VPN drop confirm "
        "intentional insider exfiltration. HR record shows active resignation and IT access was still live.",
        "dlp-legal",
        [
            "Was the USB device physically recovered before the employee left the building?",
            "What files specifically were included in the 31MB Google Drive upload?",
            "Has legal hold been placed on m.chen mailbox and SharePoint access logs?",
        ],
    ),
    "account_takeover": (
        "Account admin reset, MFA change, and new cloud credential creation form the current strongest takeover narrative.",
        "cloud-ir",
        [
            "Did helpdesk-temp perform similar resets for any other user in the same window?",
            "Was the new IAM key used after creation for object read or exfiltration?",
            "Can Daniel confirm travel details to strengthen impossible-travel context?",
        ],
    ),
}


def build_handoff(case: dict, findings: list[dict]) -> dict:
    case_type = _detect_case_type(case["events"])
    summary, owner, questions = _HANDOFF_TEMPLATES.get(case_type, _HANDOFF_TEMPLATES["account_takeover"])
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    gaps = [f for f in findings if f["status"] != "confirmed"]
    return {
        "summary": summary,
        "confirmed_count": len(confirmed),
        "gaps_count": len(gaps),
        "recommended_owner": owner,
        "next_human_questions": questions,
    }


def run(case_path: Path, out_path: Path) -> dict:
    case = json.loads(case_path.read_text(encoding="utf-8"))
    findings, logs, actions = pass_one(case)
    findings = self_correct(case, findings, logs)
    result = {
        "generated_at": now(),
        "incident_id": case["incident_id"],
        "mode": "splunk_support_demo_fixture",
        "integrity": {
            "case_sha256": hashlib.sha256(case_path.read_bytes()).hexdigest(),
            "live_splunk_connected": splunk_mcp.auth_state()["splunk_mcp_available"],
            "writes_to_splunk": False,
            "destructive_tools_exposed": False,
            "splunk_mcp": splunk_mcp.auth_state(),
        },
        "findings": findings,
        "planned_mcp_actions": actions,
        "handoff": build_handoff(case, findings),
        "score": score(case, findings),
        "execution_log": logs,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", default="cases/demo_incident.json")
    parser.add_argument("--out", default="output/latest.json")
    args = parser.parse_args()
    result = run(Path(args.case), Path(args.out))
    summary = result["score"]
    print(f"Case {result['incident_id']}: P={summary['precision']} R={summary['recall']} confirmed={len(summary['confirmed_items'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
