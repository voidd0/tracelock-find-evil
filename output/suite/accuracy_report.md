# Tracelock Accuracy Report
Generated: 2026-05-16T11:48:31+00:00
Agent: Tracelock Evidence Ladder v1.1.0

## Summary
- Cases run: 4
- Perfect (P=1.0 R=1.0): 4/4
- Mean precision: 1.0
- Mean recall: 1.0

## Per-Case Results
### ir-c2-004 — ✅ PASS
- File: `c2_beacon_case.json`
- Precision: 1.0 | Recall: 1.0
- Truth items: ['c2_beacon']
- Confirmed: ['c2_beacon']

### demo-ir-001 — ✅ PASS
- File: `demo_case.json`
- Precision: 1.0 | Recall: 1.0
- Truth items: ['password_spray', 'persistence_task_created', 'suspicious_archive_staged', 'vpn_success_after_spray']
- Confirmed: ['password_spray', 'persistence_task_created', 'suspicious_archive_staged', 'vpn_success_after_spray']

### ir-exfil-003 — ✅ PASS
- File: `exfil_case.json`
- Precision: 1.0 | Recall: 1.0
- Truth items: ['suspicious_archive_staged']
- Confirmed: ['suspicious_archive_staged']

### ir-lateral-002 — ✅ PASS
- File: `lateral_movement_case.json`
- Precision: 1.0 | Recall: 1.0
- Truth items: ['lateral_movement', 'password_spray', 'persistence_service', 'suspicious_archive_staged', 'vpn_success_after_spray']
- Confirmed: ['lateral_movement', 'password_spray', 'persistence_service', 'suspicious_archive_staged', 'vpn_success_after_spray']
