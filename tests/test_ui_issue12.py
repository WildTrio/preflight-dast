"""Tests for Issue #12: fast control room, ETag, tail seek, torn audit line, on-demand evidence, 7 views."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from preflight.safety.approval import ApprovalQueue
from preflight.ui.server import app


@pytest.fixture
def ui(tmp_path, monkeypatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    return TestClient(app), tmp_path


def _write_audit(path, count: int, torn_tail: str = "") -> None:
    lines = []
    for i in range(count):
        lines.append(json.dumps({
            "seq": i,
            "ts": 1700000000.0 + i,
            "event": "request" if i % 2 else "response",
            "data": {"method": "GET", "url": f"http://127.0.0.1:8000/api/v1/item/{i}", "status": 200},
        }))
    payload = "\n".join(lines) + "\n" + torn_tail
    path.write_text(payload, encoding="utf-8")


def test_state_uses_etag_and_returns_304(ui):
    client, out = ui
    (out / "state.json").write_text(json.dumps({"state": "IDLE", "events": []}), encoding="utf-8")
    r1 = client.get("/api/state")
    assert r1.status_code == 200
    etag = r1.headers.get("ETag")
    assert etag and r1.json()["version_tag"]
    r2 = client.get("/api/state", headers={"If-None-Match": etag})
    assert r2.status_code == 304
    (out / "state.json").write_text(json.dumps({"state": "CHECKING", "events": []}), encoding="utf-8")
    r3 = client.get("/api/state", headers={"If-None-Match": etag})
    assert r3.status_code == 200 and r3.headers["ETag"] != etag


def test_torn_last_audit_line_still_renders(ui):
    client, out = ui
    _write_audit(out / "audit.jsonl", 5, torn_tail='{"seq": 5, "ts": 1700000005.0, "ev')
    r = client.get("/api/state")
    assert r.status_code == 200
    data = r.json()
    assert data["audit_torn_line"] is True
    assert [row["seq"] for row in data["audit_tail"]] == [0, 1, 2, 3, 4]
    p = client.get("/api/audit?limit=10").json()
    assert p["torn_last_line"] is True and p["count"] == 5


def test_audit_tail_100k_lines_under_50ms_p95(ui):
    client, out = ui
    _write_audit(out / "audit.jsonl", 100_000)
    # Warm up once
    assert client.get("/api/state").status_code == 200
    samples = []
    for _ in range(15):
        t0 = time.perf_counter()
        # Bypass 304 with no If-None-Match so the tail seek actually executes every call.
        r = client.get("/api/state")
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert r.status_code == 200
        tail = r.json()["audit_tail"]
        assert len(tail) == 25 and tail[-1]["seq"] == 99_999
        samples.append(elapsed_ms)
    samples.sort()
    p95 = samples[max(0, -(-95 * len(samples) // 100) - 1)]
    assert p95 < 50.0, f"GET /api/state p95 on 100k audit log was {p95:.1f} ms (>= 50 ms)"


def test_ticket_summaries_and_on_demand_evidence(ui):
    client, out = ui
    ticket = {
        "id": "FIND-INV-01",
        "severity": "critical",
        "status": "Ticketed",
        "title": "refund bound",
        "evidence": {"control": [{"status": 200}], "proof": [{"status": 200}]},
        "curl": "curl http://127.0.0.1:8000/x",
        "repro": {"steps": []},
    }
    (out / "tickets.json").write_text(json.dumps([ticket]), encoding="utf-8")
    summary = client.get("/api/state").json()["tickets"][0]
    assert summary["id"] == "FIND-INV-01" and summary["has_evidence"] is True
    assert "evidence" not in summary and "curl" not in summary and "repro" not in summary
    full = client.get("/api/tickets/FIND-INV-01")
    assert full.status_code == 200 and full.json()["curl"] == ticket["curl"]
    assert full.json()["evidence"] == ticket["evidence"]
    assert client.get("/api/tickets/MISSING").status_code == 404


def test_events_and_audit_pagination(ui):
    client, out = ui
    (out / "events.jsonl").write_text(
        "\n".join(json.dumps({"ts": i, "state": "CHECKING", "msg": f"arch-{i}"}) for i in range(10)) + "\n",
        encoding="utf-8",
    )
    (out / "state.json").write_text(
        json.dumps({"events": [{"ts": 10 + i, "state": "MONITORING", "msg": f"cur-{i}"} for i in range(65)]}),
        encoding="utf-8",
    )
    st = client.get("/api/state").json()
    assert len(st["run"]["events"]) == 60 and st["run"]["has_older_events"] is True
    ev_page = client.get("/api/events?limit=30").json()
    assert ev_page["count"] == 30 and ev_page["events"][0]["msg"] == "cur-64"
    ev_page2 = client.get(f"/api/events?limit=30&before_bytes={ev_page['next_before']}").json()
    assert ev_page2["count"] == 10 and ev_page2["events"][0]["msg"] == "arch-9"
    assert ev_page2["events"][-1]["msg"] == "arch-0" and ev_page2["next_before"] is None

    _write_audit(out / "audit.jsonl", 80)
    page1 = client.get("/api/audit?limit=20").json()
    assert page1["count"] == 20 and page1["entries"][-1]["seq"] == 79
    page2 = client.get(f"/api/audit?limit=20&before_bytes={page1['next_before']}").json()
    assert page2["count"] == 20 and page2["entries"][-1]["seq"] == 59


def test_audit_byte_paging_fast_on_100k_and_reaches_seq_0_on_150k(ui):
    client, out = ui
    _write_audit(out / "audit.jsonl", 100_000)
    first = client.get("/api/audit?limit=50").json()
    assert first["count"] == 50 and first["next_before"] is not None
    samples = []
    before = first["next_before"]
    for _ in range(10):
        t0 = time.perf_counter()
        p = client.get(f"/api/audit?limit=50&before_bytes={before}").json()
        samples.append((time.perf_counter() - t0) * 1000)
        assert p["count"] == 50
        before = p["next_before"]
    samples.sort()
    p95 = samples[max(0, -(-95 * len(samples) // 100) - 1)]
    assert p95 < 50.0, f"older audit page p95 was {p95:.1f} ms (>= 50 ms)"

    # Walk all pages of a 150k-line log down to seq 0 with zero gaps or duplicates.
    _write_audit(out / "audit.jsonl", 150_000)
    seen: list[int] = []
    before = None
    while True:
        q = f"/api/audit?limit=500&before_bytes={before}" if before is not None else "/api/audit?limit=500"
        pg = client.get(q).json()
        seen.extend(row["seq"] for row in pg["entries"])
        if pg["next_before"] is None:
            break
        before = pg["next_before"]
    assert len(seen) == 150_000 and len(set(seen)) == 150_000 and min(seen) == 0 and max(seen) == 149_999


def test_safety_events_scans_entire_audit_log_with_real_names(ui):
    client, out = ui
    rows = [
        {"seq": 0, "ts": 1700000000.0, "event": "refused",
         "data": {"method": "GET", "url": "http://203.0.113.10/x", "reason": "ScopeViolation"}},
        {"seq": 1, "ts": 1700000001.0, "event": "rate_change",
         "data": {"from": 6.0, "to": 7.0, "reason": "healthy window", "channel": "target"}},
        {"seq": 2, "ts": 1700000002.0, "event": "human_decision",
         "data": {"action": "kill_engage", "by": "Priya Shah", "reason": "test"}},
    ]
    for i in range(3, 35):
        rows.append({"seq": i, "ts": 1700000000.0 + i, "event": "request",
                     "data": {"method": "GET", "url": f"http://127.0.0.1:8000/x/{i}"}})
    (out / "audit.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    st = client.get("/api/state").json()
    ev_names = [e["event"] for e in st["safety_events"]]
    assert ev_names == ["refused", "rate_change", "human_decision"]
    assert st["current_rate_rps"] == 7.0
    assert st["safety_events"][1]["data"]["reason"] == "healthy window"


def test_events_archive_200k_lines_under_50ms(ui):
    client, out = ui
    lines = [json.dumps({"ts": 1700000000.0 + i, "state": "CHECKING", "msg": f"e-{i}"})
             for i in range(200_000)]
    (out / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "state.json").write_text(json.dumps({"events": []}), encoding="utf-8")
    # Warm up
    first = client.get("/api/events?limit=200").json()
    assert first["count"] == 200 and first["events"][0]["msg"] == "e-199999"
    samples = []
    for _ in range(10):
        t0 = time.perf_counter()
        p = client.get("/api/events?limit=200").json()
        samples.append((time.perf_counter() - t0) * 1000)
        assert p["count"] == 200
    samples.sort()
    p95 = samples[max(0, -(-95 * len(samples) // 100) - 1)]
    assert p95 < 50.0, f"/api/events p95 on 200k archive was {p95:.1f} ms (>= 50 ms)"


def test_deny_accepts_reason(ui):
    client, out = ui
    q = ApprovalQueue(out / "approvals.json")
    rec = q.request("refund", "POST", "http://127.0.0.1:8000/b/1/refunds", "fp", "agent", "test")
    r = client.post(f"/api/approvals/{rec['id']}/deny", json={"by": "Priya Shah", "reason": "unsafe"})
    assert r.status_code == 200 and r.json()["status"] == "denied"
    assert q.get(rec["id"])["reason"] == "unsafe"


def test_ui_html_contract_accessibility_and_views(ui):
    client, _ = ui
    html = client.get("/").text
    assert "innerHTML" not in html
    for needle in (
        'role="tablist"',
        'role="tab"',
        "Overview",
        "Deployment timeline",
        "API inventory",
        "Findings",
        "Safety",
        "Retest",
        "Evidence and audit",
        "lbl-zombie",
        "lbl-shadow",
        "If-None-Match",
        "inFlight",
        "server unreachable",
        "render error",
        "action failed",
        "syncHumanQueue",
        "/api/tickets/",
        "/api/events",
        "/api/audit",
        "Reason for denying",
    ):
        assert needle in html, needle


def test_knowledge_summary_uses_edge_kind_and_first_seen(ui):
    client, out = ui
    ep = "endpoint:POST /api/v1/bookings"
    (out / "knowledge_graph.json").write_text(json.dumps({
        "nodes": {ep: {"kind": "endpoint", "first_seen": "v1.0.0", "needs_auth": True}},
        "edges": [
            {"src": "role:agent", "dst": ep, "kind": "can_call"},
            {"src": "workflow:booking_lifecycle", "dst": "step:booking_lifecycle.book", "kind": "has_step"},
            {"src": "step:booking_lifecycle.book", "dst": ep, "kind": "maps_to"},
            {"src": ep, "dst": "deployment:v1.0.0", "kind": "introduced_in"},
        ],
        "deployments": [{"version": "v1.0.0"}],
    }), encoding="utf-8")
    kg = client.get("/api/state").json()["knowledge_summary"]
    assert kg["endpoints"] == [{
        "endpoint": "POST /api/v1/bookings",
        "roles": ["agent"],
        "workflows": ["booking_lifecycle"],
        "auth": True,
        "present": True,
        "introduced_in": "v1.0.0",
    }]


def test_index_disables_browser_caching(ui):
    client, _ = ui
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers.get("cache-control") == "no-store"
