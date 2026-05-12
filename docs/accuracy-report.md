# TraceLock Accuracy Report

## Dataset

`cases/demo_case.json` is a synthetic defensive training case with eight events:

- VPN authentication failures across multiple users.
- A successful VPN login from the same source.
- Encoded PowerShell execution.
- Scheduled task creation.
- Archive staging.
- A short outbound network event after archive creation.

Ground truth:

- `password_spray`
- `vpn_success_after_spray`
- `persistence_task_created`
- `suspicious_archive_staged`

## Expected behavior

The first pass should identify obvious patterns. Single-event findings should not be treated as fully confirmed until the self-correction loop finds nearby host/user/network corroboration.

## Current demo result

The local harness currently reaches:

- precision: `1.0`
- recall: `1.0`
- destructive tools exposed: `false`
- writes to case: `false`

## Integrity approach

TraceLock uses architectural guardrails, not only prompt wording:

- no shell tool is exposed in the demo harness,
- source case is read only,
- every finding points to specific event ids,
- every evidence event has a short SHA-256 hash,
- unsupported claims remain `needs-corroboration` or are rejected.

## Known limitation

This initial package proves the evidence loop on structured demo data. Final FIND EVIL submission needs a SIFT/Protocol SIFT run against case material, a terminal demo video, and execution logs from that run.
