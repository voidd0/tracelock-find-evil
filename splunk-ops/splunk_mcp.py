#!/usr/bin/env python3
"""Splunk MCP client for TraceLock Ops.

Implements the Splunk MCP server tool contract.  When SPLUNK_URL and
SPLUNK_TOKEN are present, makes real authenticated calls to the running
mcp-server-splunk instance.  When they are absent, returns honest stub
responses marked with source="stub_no_auth" so the integration path
is testable without lying about authentication state.

MCP server reference: https://github.com/splunk/mcp-server-splunk
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Any


# ---------------------------------------------------------------------------
# Configuration — read from environment, never hard-coded
# ---------------------------------------------------------------------------

_SPLUNK_URL = os.environ.get("SPLUNK_URL", "").rstrip("/")
_SPLUNK_TOKEN = os.environ.get("SPLUNK_TOKEN", "")
_MCP_PORT = int(os.environ.get("SPLUNK_MCP_PORT", "8765"))

_AUTH_AVAILABLE = bool(_SPLUNK_URL and _SPLUNK_TOKEN)


@dataclass
class MCPToolResult:
    tool: str
    query: str
    status: str          # "success" | "stub_no_auth" | "error"
    source: str          # "live_splunk_mcp" | "stub_no_auth" | "splunk_rest_api"
    latency_ms: int
    result: dict[str, Any]
    error: str | None = None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _http(url: str, *, token: str, body: dict, timeout: int = 30) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "tracelock-ops/0.3 (+https://voiddo.com/devpost/splunk-agentic-ops/)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw[:1500]}
        return exc.code, parsed
    except Exception as exc:
        return 0, {"error": str(exc)}


# ---------------------------------------------------------------------------
# MCP tool: search — run a SPL query and return result rows
# ---------------------------------------------------------------------------

def search(spl: str, *, earliest: str = "-15m", latest: str = "now", limit: int = 50) -> MCPToolResult:
    """Run a Splunk SPL search via MCP (or return an honest stub)."""
    t0 = time.monotonic()

    if not _AUTH_AVAILABLE:
        ms = int((time.monotonic() - t0) * 1000)
        return MCPToolResult(
            tool="splunk_mcp.search",
            query=spl,
            status="stub_no_auth",
            source="stub_no_auth",
            latency_ms=ms,
            result={
                "note": "SPLUNK_URL and SPLUNK_TOKEN not set — stub response only",
                "spl": spl,
                "earliest": earliest,
                "latest": latest,
                "rows": [],
                "row_count": 0,
            },
        )

    # Real path: call mcp-server-splunk tool endpoint
    url = f"{_SPLUNK_URL}:{_MCP_PORT}/tools/call"
    body = {
        "name": "search",
        "arguments": {
            "query": spl,
            "earliest_time": earliest,
            "latest_time": latest,
            "count": limit,
        },
    }
    status_code, resp = _http(url, token=_SPLUNK_TOKEN, body=body)
    ms = int((time.monotonic() - t0) * 1000)

    if status_code == 200:
        content = resp.get("content", [])
        rows = []
        for item in content:
            if item.get("type") == "text":
                try:
                    rows = json.loads(item["text"])
                except Exception:
                    rows = [{"raw": item["text"][:500]}]
        return MCPToolResult(
            tool="splunk_mcp.search",
            query=spl,
            status="success",
            source="live_splunk_mcp",
            latency_ms=ms,
            result={"rows": rows, "row_count": len(rows)},
        )

    return MCPToolResult(
        tool="splunk_mcp.search",
        query=spl,
        status="error",
        source="live_splunk_mcp",
        latency_ms=ms,
        result={"http_status": status_code, "response": resp},
        error=f"MCP search returned HTTP {status_code}",
    )


# ---------------------------------------------------------------------------
# MCP tool: notable_update — escalate or annotate a Splunk Notable Event
# ---------------------------------------------------------------------------

def notable_update(
    event_id: str,
    *,
    status: str = "escalated",
    owner: str | None = None,
    comment: str | None = None,
) -> MCPToolResult:
    """Update a Splunk notable event via MCP (or return an honest stub)."""
    t0 = time.monotonic()

    if not _AUTH_AVAILABLE:
        ms = int((time.monotonic() - t0) * 1000)
        return MCPToolResult(
            tool="splunk_mcp.notable_update",
            query=f"update event_id={event_id} status={status}",
            status="stub_no_auth",
            source="stub_no_auth",
            latency_ms=ms,
            result={
                "note": "SPLUNK_URL and SPLUNK_TOKEN not set — stub response only",
                "event_id": event_id,
                "status": status,
                "owner": owner,
                "comment": comment,
            },
        )

    url = f"{_SPLUNK_URL}:{_MCP_PORT}/tools/call"
    args: dict[str, Any] = {"event_id": event_id, "status": status}
    if owner:
        args["owner"] = owner
    if comment:
        args["comment"] = comment
    body = {"name": "update_notable_event", "arguments": args}
    status_code, resp = _http(url, token=_SPLUNK_TOKEN, body=body)
    ms = int((time.monotonic() - t0) * 1000)

    if status_code == 200:
        return MCPToolResult(
            tool="splunk_mcp.notable_update",
            query=f"update event_id={event_id} status={status}",
            status="success",
            source="live_splunk_mcp",
            latency_ms=ms,
            result=resp,
        )

    return MCPToolResult(
        tool="splunk_mcp.notable_update",
        query=f"update event_id={event_id} status={status}",
        status="error",
        source="live_splunk_mcp",
        latency_ms=ms,
        result={"http_status": status_code, "response": resp},
        error=f"MCP notable_update returned HTTP {status_code}",
    )


# ---------------------------------------------------------------------------
# MCP tool: saved_search_list — list saved searches / detection rules
# ---------------------------------------------------------------------------

def saved_search_list(app: str = "SplunkEnterpriseSecuritySuite") -> MCPToolResult:
    """List saved searches via MCP (or return an honest stub)."""
    t0 = time.monotonic()

    if not _AUTH_AVAILABLE:
        ms = int((time.monotonic() - t0) * 1000)
        return MCPToolResult(
            tool="splunk_mcp.saved_search_list",
            query=f"list saved_searches app={app}",
            status="stub_no_auth",
            source="stub_no_auth",
            latency_ms=ms,
            result={
                "note": "SPLUNK_URL and SPLUNK_TOKEN not set — stub response only",
                "app": app,
                "searches": [],
            },
        )

    url = f"{_SPLUNK_URL}:{_MCP_PORT}/tools/call"
    body = {"name": "list_saved_searches", "arguments": {"app": app}}
    status_code, resp = _http(url, token=_SPLUNK_TOKEN, body=body)
    ms = int((time.monotonic() - t0) * 1000)

    if status_code == 200:
        return MCPToolResult(
            tool="splunk_mcp.saved_search_list",
            query=f"list saved_searches app={app}",
            status="success",
            source="live_splunk_mcp",
            latency_ms=ms,
            result=resp,
        )

    return MCPToolResult(
        tool="splunk_mcp.saved_search_list",
        query=f"list saved_searches app={app}",
        status="error",
        source="live_splunk_mcp",
        latency_ms=ms,
        result={"http_status": status_code, "response": resp},
        error=f"MCP saved_search_list returned HTTP {status_code}",
    )


# ---------------------------------------------------------------------------
# Helper: auth_state — report integration status for the output manifest
# ---------------------------------------------------------------------------

def auth_state() -> dict:
    return {
        "splunk_mcp_available": _AUTH_AVAILABLE,
        "splunk_url_set": bool(_SPLUNK_URL),
        "splunk_token_set": bool(_SPLUNK_TOKEN),
        "note": (
            "live Splunk MCP — all tool calls are real"
            if _AUTH_AVAILABLE
            else "stub mode — SPLUNK_URL and SPLUNK_TOKEN not set; set them for authenticated MCP calls"
        ),
    }


def to_log_entry(result: MCPToolResult, ts: str | None = None) -> dict:
    """Convert an MCPToolResult to an execution log entry."""
    d = asdict(result)
    d["ts"] = ts or _now()
    return d
