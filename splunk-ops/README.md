# TraceLock Ops

TraceLock Ops is a defensive Splunk Agentic Ops prep build: a deterministic incident triage room that converts a Splunk-style alert bundle into evidence-backed findings, explicit uncertainty markers, and a responder handoff pack.

This first slice is intentionally honest:

- it uses a local fixture instead of pretending a live Splunk tenant is connected,
- it models the future Splunk MCP calls as planned actions,
- and it keeps every conclusion tied to event ids and evidence hashes.

## Why this fits the Splunk Agentic Ops Hackathon

TraceLock Ops targets the `Security` track and the `Best Use of Splunk MCP Server` side prize by focusing on a real ops problem:

1. an analyst gets an alert with partial evidence,
2. the system proposes only evidence-linked hypotheses,
3. the next query plan stays explicit,
4. and unsupported claims are downgraded instead of polished into false certainty.

## Run locally

```bash
python3 tracelock_ops.py --case cases/demo_incident.json --out output/latest.json
python3 -m http.server 8099
```

Then open `http://127.0.0.1:8099/`.

## Current scope

- deterministic Splunk-style fixture
- evidence-ledger triage harness
- MCP action plan placeholders
- local support-demo shell for submission prep

## Next required step

Before any public submission claim, run a real authenticated Splunk path and log at least one genuine query or MCP action result.

---

Built by [vøiddo](https://voiddo.com/) — a small studio shipping AI-flavoured products, free dev tools, Chrome extensions and weird browser games.
