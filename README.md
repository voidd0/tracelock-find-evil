# TraceLock

TraceLock is a defensive FIND EVIL! build: a read-only incident-response agent harness that turns case events into evidence-backed findings, catches weak claims, and re-runs a focused second pass when the first analysis leaves gaps.

It is intentionally small, reproducible, and audit-heavy. Every finding has:

- a source event id,
- a tool name,
- a confidence level,
- a SHA-256 evidence hash,
- a self-check note,
- and a final status of confirmed, needs-corroboration, or rejected.

Public support demo: https://voiddo.com/devpost/find-evil/
Public repository: https://github.com/voidd0/tracelock-find-evil

## Why this fits FIND EVIL!

FIND EVIL! asks for autonomous defensive analysis that behaves more like a senior analyst and less like a chatbot. TraceLock focuses on three qualities:

1. **Evidence integrity:** the harness never writes into the case file and logs every tool result with a hash.
2. **Self-correction:** if a finding lacks a corroborating event, the agent launches a targeted second pass instead of pretending the first answer is enough.
3. **Audit trail quality:** the output can be traced from summary to finding to exact input event.

## Run locally

```bash
python3 tracelock.py --case cases/demo_case.json --out output/latest.json
```

Then open `index.html` or serve it:

```bash
python3 -m http.server 8098
```

## Current scope

This first package uses structured demo case data and a deterministic local agent loop. The next required FIND EVIL step is to run against SIFT/Protocol SIFT case material and attach terminal video evidence.

Built by vøiddo — a small studio shipping AI-flavoured products, free dev tools, Chrome extensions and weird browser games.
