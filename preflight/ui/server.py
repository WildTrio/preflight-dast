"""Control-room UI: reads the run state from ``out/`` and lets a human decide.

The human-only actions live here (approve/deny reserved actions and check-plan approvals, confirm
invariants, kill switch),
which is why ``ui/`` is allowed to call them. Serve with:
``PREFLIGHT_OUT=out uvicorn preflight.ui.server:app --port 8001``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

from preflight.discovery.rulebook import Rulebook
from preflight.orchestrator.hooks import router as deploy_hooks
from preflight.reporting.tickets import TicketStore
from preflight.safety.approval import ApprovalQueue, PlanApprovals
from preflight.safety.killswitch import KillSwitch

from . import decisions

STATIC = Path(__file__).parent / "static"
app = FastAPI(title="Preflight control room", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(deploy_hooks)  # POST /api/hooks/deploy (signed CI/CD deploy events)

_AUDIT_KEYS = ("approval_id", "plan", "method", "url", "status", "reason", "rule", "purpose",
               "by", "action", "used", "budget", "template", "from", "to", "detail", "wait_s", "channel")
_SAFETY_CORE = frozenset({
    "refused", "rate_change", "backoff", "backoff_wait", "killswitch",
    "policy_refused", "recovered_torn_line",
})
_SAFETY_ROUTINE = frozenset({"human_decision", "plan_approval_requested", "plan_approval_closed"})
_SAFETY_CORE_KEEP = 100
_SAFETY_ROUTINE_KEEP = 50
_SAFETY_CACHE: dict[str, dict[str, Any]] = {}
_TICKET_HEAVY = ("evidence", "curl", "repro")
_STATE_FILES = ("state.json", "score.json", "approvals.json", "plan_approvals.json", "rulebook.json",
                "audit.jsonl", "tickets.json", "plan.json", "inventory.json", "metrics.json",
                "knowledge_graph.json", "KILL")
_TAIL_CHUNK = 65536


def out_dir() -> Path:
    return Path(os.environ.get("PREFLIGHT_OUT", "out"))


_FILE_CACHE: dict[tuple[str, int, int], Any] = {}


def _json(name: str, default: Any) -> Any:
    path = out_dir() / name
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
        if key in _FILE_CACHE:
            return _FILE_CACHE[key]
        val = json.loads(path.read_text(encoding="utf-8"))
        # Keep the cache bounded across many temporary test directories.
        if len(_FILE_CACHE) > 64:
            _FILE_CACHE.clear()
        _FILE_CACHE[key] = val
        return val
    except (OSError, ValueError):
        return default


def _state_etag(base: Path) -> str:
    h = hashlib.blake2b(digest_size=12)
    for name in _STATE_FILES:
        try:
            st = (base / name).stat()
            h.update(f"{name}:{st.st_mtime_ns}:{st.st_size}\n".encode())
        except OSError:
            h.update(f"{name}:-\n".encode())
    return f'"{h.hexdigest()}"'


def _tail_lines_with_offsets(path: Path, n: int, before_bytes: int | None = None
                             ) -> tuple[list[tuple[int, bytes]], int | None, bool]:
    """Read up to ``n`` lines ending before ``before_bytes`` (or EOF) using backward seeks.

    Returns ``(items, next_before, has_more)`` where each item is ``(line_start_byte, raw_bytes)``.
    Never loads the whole file into memory.
    """
    if n <= 0:
        return [], before_bytes, False
    try:
        with path.open("rb") as f:
            f.seek(0, os.SEEK_END)
            file_size = f.tell()
            end = file_size if before_bytes is None else max(0, min(file_size, before_bytes))
            if end == 0:
                return [], None, False
            pos = end
            buf = b""
            # Stop once we have enough newline-delimited lines for this page + 1 extra.
            while pos > 0:
                step = min(_TAIL_CHUNK, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + buf
                if buf.count(b"\n") > n + 2:
                    break
            # Build exact (start_offset, line_bytes) pairs inside buf[0:end-pos].
            items: list[tuple[int, bytes]] = []
            offset = pos
            raw_parts = buf.splitlines(keepends=True)
            for part in raw_parts:
                items.append((offset, part.rstrip(b"\r\n")))
                offset += len(part)
            # If we stopped mid-file, drop the potentially partial leading line.
            if pos > 0 and items:
                items = items[1:]
            # Keep only non-empty lines when selecting the last n rows.
            non_empty = [(off, ln) for off, ln in items if ln.strip()]
            page = non_empty[-n:]
            if not page:
                return [], None, False
            oldest_offset = page[0][0]
            has_more = oldest_offset > 0
            return page, (oldest_offset if has_more else None), has_more
    except OSError:
        return [], None, False


def _format_audit_row(entry: dict[str, Any]) -> dict[str, Any]:
    d = entry.get("data") if isinstance(entry.get("data"), dict) else {}
    return {
        "seq": entry["seq"],
        "ts": entry["ts"],
        "event": entry["event"],
        "summary": " ".join(str(d[k]) for k in _AUDIT_KEYS if d.get(k) not in (None, "")),
        "data": d,
    }


def _audit_tail_with_meta(n: int = 25, before_bytes: int | None = None
                          ) -> tuple[list[dict[str, Any]], int | None, bool, bool]:
    """Return ``(rows_oldest_first, next_before, has_more, torn_last_line)`` from ``audit.jsonl``."""
    p = out_dir() / "audit.jsonl"
    if not p.exists():
        return [], None, False, False
    # Fetch one extra line at EOF so a torn tail line doesn't short-change the page size.
    fetch = n + (1 if before_bytes is None else 0)
    page_raw, _, _ = _tail_lines_with_offsets(p, fetch, before_bytes=before_bytes)
    parsed: list[tuple[int, dict[str, Any]]] = []
    torn = False
    last_idx = len(page_raw) - 1
    for idx, (off, raw) in enumerate(page_raw):
        try:
            entry = json.loads(raw.decode("utf-8"))
            if not isinstance(entry, dict) or not {"seq", "ts", "event"} <= entry.keys():
                raise ValueError("missing required audit keys")
            parsed.append((off, _format_audit_row(entry)))
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            if before_bytes is None and idx == last_idx:
                torn = True
            continue
    selected = parsed[-n:]
    if not selected:
        return [], None, False, torn
    next_before = selected[0][0] if selected[0][0] > 0 else None
    return [row for _, row in selected], next_before, (next_before is not None), torn


def _audit_tail(n: int = 25) -> list[dict[str, Any]]:
    rows, _, _, _ = _audit_tail_with_meta(n)
    return rows


def _safety_events_scan(path: Path) -> tuple[list[dict[str, Any]], float | None]:
    """Incrementally scan ``audit.jsonl`` from byte 0 for safety events.

    Reads only bytes appended since the previous call (O(delta)), resets if truncated/rotated,
    and leaves an incomplete trailing line untouched until finished.
    """
    key = str(path)
    try:
        st = path.stat()
    except OSError:
        _SAFETY_CACHE.pop(key, None)
        return [], None
    cache = _SAFETY_CACHE.get(key)
    if (cache is None or st.st_size < cache["offset"]
            or (st.st_size == cache["offset"] and st.st_mtime_ns != cache.get("mtime_ns"))
            or st.st_ino != cache.get("ino")):
        cache = {"offset": 0, "ino": st.st_ino, "mtime_ns": st.st_mtime_ns,
                 "core": [], "routine": [], "current_rate": None}
        if len(_SAFETY_CACHE) > 32:
            _SAFETY_CACHE.clear()
        _SAFETY_CACHE[key] = cache
    if st.st_size > cache["offset"]:
        try:
            with path.open("rb") as f:
                f.seek(cache["offset"])
                chunk = f.read()
        except OSError:
            merged = sorted(cache["core"] + cache["routine"], key=lambda r: r["seq"])
            return merged, cache["current_rate"]
        # Do not advance past a torn trailing line without a newline.
        last_nl = chunk.rfind(b"\n")
        if last_nl != -1:
            complete = chunk[:last_nl + 1]
            cache["offset"] += len(complete)
            cache["mtime_ns"] = st.st_mtime_ns
            for raw in complete.splitlines():
                if not raw.strip():
                    continue
                try:
                    entry = json.loads(raw.decode("utf-8"))
                    if not isinstance(entry, dict):
                        continue
                except (UnicodeDecodeError, ValueError):
                    continue
                ev_name = entry.get("event")
                d = entry.get("data") if isinstance(entry.get("data"), dict) else {}
                if ev_name == "rate_change" and d.get("to") is not None:
                    try:
                        cache["current_rate"] = float(d["to"])
                    except (TypeError, ValueError):
                        pass
                action = d.get("action")
                is_kill = ev_name == "human_decision" and action in ("kill_engage", "kill_release")
                if ev_name in _SAFETY_CORE or is_kill:
                    cache["core"].append(_format_audit_row(entry))
                elif ev_name in _SAFETY_ROUTINE:
                    cache["routine"].append(_format_audit_row(entry))
            if len(cache["core"]) > _SAFETY_CORE_KEEP:
                cache["core"] = cache["core"][-_SAFETY_CORE_KEEP:]
            if len(cache["routine"]) > _SAFETY_ROUTINE_KEEP:
                cache["routine"] = cache["routine"][-_SAFETY_ROUTINE_KEEP:]
    merged = sorted(cache["core"] + cache["routine"], key=lambda r: r["seq"])
    return merged, cache["current_rate"]


def _ticket_summary(t: dict[str, Any]) -> dict[str, Any]:
    ev = t.get("evidence") if isinstance(t.get("evidence"), dict) else {}
    summary = {k: v for k, v in t.items() if k not in _TICKET_HEAVY}
    summary["has_evidence"] = bool(ev.get("control") or ev.get("proof") or t.get("curl"))
    return summary


def _knowledge_summary(kg: dict[str, Any]) -> dict[str, Any]:
    """Compact endpoint -> roles -> workflow view from ``knowledge_graph.json``."""
    nodes = kg.get("nodes") or {}
    edges = kg.get("edges") or []
    roles_by_ep: dict[str, set[str]] = {}
    wf_by_ep: dict[str, set[str]] = {}
    step_wf: dict[str, str] = {}
    step_ep: dict[str, str] = {}
    intro_by_ep: dict[str, str] = {}
    for e in edges:
        rel = e.get("kind") or e.get("rel")
        src, dst = str(e.get("src", "")), str(e.get("dst", ""))
        if rel in ("can_call", "allowed") and src.startswith("role:") and dst.startswith("endpoint:"):
            roles_by_ep.setdefault(dst.removeprefix("endpoint:"), set()).add(src.removeprefix("role:"))
        elif rel == "has_step" and src.startswith("workflow:") and dst.startswith("step:"):
            step_wf[dst] = src.removeprefix("workflow:")
        elif rel == "maps_to" and src.startswith("step:") and dst.startswith("endpoint:"):
            step_ep[src] = dst.removeprefix("endpoint:")
        elif rel == "introduced_in" and src.startswith("endpoint:") and dst.startswith("deployment:"):
            intro_by_ep[src.removeprefix("endpoint:")] = dst.removeprefix("deployment:")
    for step, ep in step_ep.items():
        if wf := step_wf.get(step):
            wf_by_ep.setdefault(ep, set()).add(wf)
    rows = []
    for nid, n in nodes.items():
        if not nid.startswith("endpoint:") or not isinstance(n, dict):
            continue
        key = nid.removeprefix("endpoint:")
        roles = set(roles_by_ep.get(key, set())) | set(n.get("roles_allowed") or [])
        rows.append({
            "endpoint": key,
            "roles": sorted(roles),
            "workflows": sorted(wf_by_ep.get(key, set())),
            "auth": n.get("auth") if n.get("auth") is not None else n.get("needs_auth"),
            "present": n.get("present", True),
            "introduced_in": intro_by_ep.get(key) or n.get("first_seen") or n.get("introduced_in"),
        })
    rows.sort(key=lambda r: r["endpoint"])
    deployments = kg.get("deployments") or []
    return {
        "endpoints": rows,
        "deployments": deployments[-10:],
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def _inventory_view(inv_doc: dict[str, Any], state_inv: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(inv_doc.get("endpoints"), list) and inv_doc["endpoints"]:
        return inv_doc["endpoints"]
    return state_inv


class Who(BaseModel):
    by: str
    reason: str = ""


@app.get("/api/state", response_model=None)
def state(request: Request, response: Response) -> dict[str, Any] | Response:
    base = out_dir()
    etag = _state_etag(base)
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers={"ETag": etag})
    response.headers["ETag"] = etag
    queue = ApprovalQueue(base / "approvals.json")
    book = Rulebook(base / "rulebook.json")
    run = _json("state.json", {})
    tickets = _json("tickets.json", [])
    inv_doc = _json("inventory.json", {})
    metrics = _json("metrics.json", {})
    kg = _json("knowledge_graph.json", {})
    audit_tail, audit_next_before, audit_has_more, audit_torn = _audit_tail_with_meta(25)
    safety_events, current_rate = _safety_events_scan(base / "audit.jsonl")
    events = run.get("events") or []
    archived_exists = (base / "events.jsonl").exists()
    # Keep recent events in /api/state; older events load via /api/events.
    run_view = {**run, "events": events[-60:], "events_total": len(events),
                "has_older_events": archived_exists or len(events) > 60}
    return {
        "version_tag": etag.strip('"'),
        "run": run_view,
        "score": _json("score.json", {}),
        "metrics": metrics,
        "pending_approvals": queue.pending(),
        "pending_plan_approvals": PlanApprovals(base / "plan_approvals.json").pending(),
        "awaiting_confirmation": book.awaiting_confirmation(),
        "low_confidence": book.low_confidence_queue(),
        "audit_tail": audit_tail,
        "audit_next_before": audit_next_before,
        "audit_has_more": audit_has_more,
        "audit_torn_line": audit_torn,
        "safety_events": safety_events,
        "current_rate_rps": current_rate,
        "tickets": [_ticket_summary(t) for t in tickets if isinstance(t, dict)],
        "plan": _json("plan.json", {}),
        "inventory_detail": _inventory_view(inv_doc, run.get("inventory") or []),
        "inventory_hosts": inv_doc.get("hosts") or [],
        "knowledge_summary": _knowledge_summary(kg),
    }


@app.get("/api/tickets/{ticket_id}")
def ticket_detail(ticket_id: str) -> dict[str, Any]:
    tickets = _json("tickets.json", [])
    for t in tickets:
        if isinstance(t, dict) and t.get("id") == ticket_id:
            return t
    raise HTTPException(404, f"no ticket {ticket_id}")


@app.get("/api/events")
def all_events(limit: int = Query(200, ge=1, le=2000),
               before_bytes: int | None = Query(None, ge=0)) -> dict[str, Any]:
    """Return events newest-first using backward byte-offset paging over ``events.jsonl``."""
    base = out_dir()
    events: list[dict[str, Any]] = []
    if before_bytes is None:
        run = _json("state.json", {})
        cur = [e for e in (run.get("events") or []) if isinstance(e, dict)]
        cur.reverse()  # newest first
        events.extend(cur[:limit])
    remaining = max(0, limit - len(events))
    arch = base / "events.jsonl"
    next_before: int | None = None
    has_more = False
    if remaining > 0 and arch.exists():
        raw_page, next_before, has_more = _tail_lines_with_offsets(arch, remaining, before_bytes=before_bytes)
        arch_rows: list[dict[str, Any]] = []
        for _, raw in raw_page:
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict):
                    arch_rows.append(obj)
            except (UnicodeDecodeError, ValueError):
                continue
        arch_rows.reverse()  # newest first
        events.extend(arch_rows)
    elif arch.exists() and before_bytes is None:
        try:
            sz = arch.stat().st_size
            next_before = sz if sz > 0 else None
            has_more = next_before is not None
        except OSError:
            pass
    return {"events": events, "count": len(events), "next_before": next_before, "has_more": has_more}


@app.get("/api/audit")
def audit_page(limit: int = Query(50, ge=1, le=500),
               before_bytes: int | None = Query(None, ge=0)) -> dict[str, Any]:
    rows, next_before, has_more, torn = _audit_tail_with_meta(limit, before_bytes=before_bytes)
    return {
        "entries": rows,
        "torn_last_line": torn,
        "next_before": next_before,
        "has_more": has_more,
        "oldest_seq": rows[0]["seq"] if rows else None,
        "count": len(rows),
    }


def _human(who: Who) -> str:
    if not who.by.strip():
        raise HTTPException(422, "enter your name")
    return who.by.strip()


@app.post("/api/approvals/{approval_id}/approve")
def approve(approval_id: str, who: Who) -> dict[str, Any]:
    try:
        return ApprovalQueue(out_dir() / "approvals.json").approve(approval_id, _human(who))
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/approvals/{approval_id}/deny")
def deny(approval_id: str, who: Who) -> dict[str, Any]:
    try:
        return ApprovalQueue(out_dir() / "approvals.json").deny(approval_id, _human(who), who.reason)
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/plan-approvals/{approval_id}/approve")
def approve_plan(approval_id: str, who: Who) -> dict[str, Any]:
    try:
        return PlanApprovals(out_dir() / "plan_approvals.json").approve(approval_id, _human(who))
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/plan-approvals/{approval_id}/deny")
def deny_plan(approval_id: str, who: Who) -> dict[str, Any]:
    try:
        return PlanApprovals(out_dir() / "plan_approvals.json").deny(approval_id, _human(who), who.reason)
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/invariants/confirm")
def confirm(who: Who) -> dict[str, Any]:
    try:
        return {"confirmed": decisions.confirm_invariants(Rulebook(out_dir() / "rulebook.json"), _human(who))}
    except PermissionError as exc:
        raise HTTPException(400, str(exc)) from exc


@app.post("/api/invariants/{inv_id}/confirm")
def confirm_one(inv_id: str, who: Who) -> dict[str, str]:
    try:
        decisions.confirm_low_confidence(Rulebook(out_dir() / "rulebook.json"), inv_id, _human(who))
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"confirmed": inv_id}


@app.post("/api/invariants/{inv_id}/reject")
def reject_one(inv_id: str, who: Who) -> dict[str, str]:
    try:
        decisions.reject_invariant(Rulebook(out_dir() / "rulebook.json"), inv_id, _human(who))
    except (PermissionError, KeyError) as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"rejected": inv_id}


def _finding_decision(ticket_id: str, by: str, reason: str, decide: Any) -> dict[str, Any]:
    if not reason.strip():
        raise HTTPException(422, "give a reason")
    try:
        t = decide(TicketStore(out_dir()), ticket_id, by, reason.strip())
    except (PermissionError, ValueError) as exc:
        raise HTTPException(400, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, f"no ticket {exc}") from exc
    return {"id": t["id"], "status": t["status"]}


@app.post("/api/findings/{ticket_id}/confirm")
def confirm_finding(ticket_id: str, who: Who) -> dict[str, Any]:
    return _finding_decision(ticket_id, _human(who), who.reason,
                             lambda s, i, by, r: decisions.review_finding(s, i, "confirm", by, r))


@app.post("/api/findings/{ticket_id}/reject")
def reject_finding(ticket_id: str, who: Who) -> dict[str, Any]:
    return _finding_decision(ticket_id, _human(who), who.reason,
                             lambda s, i, by, r: decisions.review_finding(s, i, "reject", by, r))


@app.post("/api/findings/{ticket_id}/accept-risk")
def accept_finding_risk(ticket_id: str, who: Who) -> dict[str, Any]:
    return _finding_decision(ticket_id, _human(who), who.reason, decisions.accept_risk)


@app.post("/api/kill")
def kill(who: Who) -> dict[str, bool]:
    by = _human(who)
    KillSwitch(out_dir() / "KILL").engage(f"operator {by} pressed the kill switch", by=by)
    return {"engaged": True}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})
