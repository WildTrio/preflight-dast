"""Browser test for Issue #12 (GitHub #12): approve 20 items in a row while live refreshes run.

Requires optional Playwright + Chromium:
    pip install playwright && python -m playwright install chromium
"""

from __future__ import annotations

import json
import socket
import threading
import time
from pathlib import Path

import pytest
import uvicorn

sync_playwright = pytest.importorskip(
    "playwright.sync_api",
    reason="playwright is an optional dev dependency (install playwright + chromium to run browser tests)",
)

from preflight.safety.approval import ApprovalQueue, PlanApprovals  # noqa: E402
from preflight.ui.server import app  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_server(port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"UI server on port {port} did not start within {timeout_s}s")


@pytest.fixture
def live_ui(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PREFLIGHT_OUT", str(tmp_path))
    (tmp_path / "state.json").write_text(json.dumps({"state": "CHECKING", "version": "v1.0.0", "events": []}),
                                         encoding="utf-8")
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_server(port)
    try:
        yield f"http://127.0.0.1:{port}", tmp_path
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def test_approve_20_times_during_live_refreshes_and_button_node_stays_stable(live_ui):
    url, out = live_ui
    queue = ApprovalQueue(out / "approvals.json")

    with sync_playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover - environment without chromium binary
            pytest.skip(f"chromium binary unavailable: {exc}")
        page = browser.new_page()
        page.goto(url, wait_until="networkidle")
        page.fill("#who", "Priya Shah")

        # 1. Prove the Approve button DOM node is NOT rebuilt across a live 1s refresh cycle.
        first = queue.request("refund", "POST", "http://127.0.0.1:8000/api/v1/bookings/BK-0/refunds",
                              "fp-stability", "acme_agent", "stability check")
        approve_btn = page.locator("#human button.primary", has_text="Approve").first
        approve_btn.wait_for(state="visible", timeout=5000)
        page.evaluate("window.__savedApproveBtn = document.querySelector('#human button.primary')")
        # Touch state.json so the next poll returns HTTP 200 (not 304) and re-runs syncHumanQueue.
        (out / "state.json").write_text(
            json.dumps({"state": "CHECKING", "version": "v1.0.0",
                        "events": [{"ts": time.time(), "state": "CHECKING", "msg": "refresh tick"}]}),
            encoding="utf-8",
        )
        page.wait_for_timeout(1400)
        same_node = page.evaluate(
            "window.__savedApproveBtn === document.querySelector('#human button.primary')"
        )
        assert same_node is True, "Approve button DOM node was rebuilt during refresh"
        approve_btn.click()
        page.wait_for_timeout(300)
        rec0 = queue.get(first["id"])
        assert rec0["status"] == "approved" and rec0["decided_by"] == "Priya Shah"

        # 2. Approve 20 queued requests in a row while live refreshes keep firing.
        approved_ids: list[str] = []
        for i in range(1, 21):
            rec = queue.request(
                "refund",
                "POST",
                f"http://127.0.0.1:8000/api/v1/bookings/BK-{i}/refunds",
                f"fp-{i}",
                "acme_agent",
                f"playwright click {i}/20",
            )
            # Trigger a state change on every other click to exercise non-304 redraws mid-loop.
            if i % 2 == 0:
                (out / "state.json").write_text(
                    json.dumps({"state": "CHECKING", "version": "v1.0.0",
                                "events": [{"ts": time.time(), "state": "CHECKING", "msg": f"tick {i}"}]}),
                    encoding="utf-8",
                )
            btn = page.locator("#human button.primary", has_text="Approve").first
            btn.wait_for(state="visible", timeout=5000)
            btn.click()
            # Wait until the approval actually persists on disk (not just UI fade).
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                cur = queue.get(rec["id"])
                if cur and cur["status"] == "approved":
                    break
                time.sleep(0.05)
            cur = queue.get(rec["id"])
            assert cur["status"] == "approved", f"Click {i}/20 lost: {cur}"
            assert cur["decided_by"] == "Priya Shah"
            approved_ids.append(rec["id"])

        assert len(approved_ids) == 20
        assert page.locator("#err-banner").is_hidden()
        browser.close()


def test_render_error_recovers_on_next_poll_without_caching_bad_etag(live_ui):
    url, _ = live_ui
    with sync_playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover
            pytest.skip(f"chromium binary unavailable: {exc}")
        page = browser.new_page()
        calls = {"n": 0}

        def handle_state(route):
            calls["n"] += 1
            if calls["n"] == 1:
                route.fulfill(
                    status=200,
                    headers={"Content-Type": "application/json", "ETag": '"bad-etag"'},
                    body=json.dumps({"run": {"state": "CHECKING"}, "tickets": "not-a-list"}),
                )
            else:
                route.continue_()

        page.route("**/api/state", handle_state)
        page.goto(url, wait_until="domcontentloaded")
        page.wait_for_selector("#err-banner:not([hidden])", timeout=5000)
        assert "render error" in page.locator("#err-banner").inner_text()
        # Next poll must NOT send bad-etag and must recover and draw Overview tiles.
        page.wait_for_timeout(2500)
        assert page.locator("#err-banner").is_hidden()
        assert page.locator("#tiles .tile").count() >= 1
        browser.close()


def test_action_failed_banner_persists_across_polls_until_dismissed(live_ui):
    url, out = live_ui
    queue = ApprovalQueue(out / "approvals.json")
    rec = queue.request("refund", "POST", "http://127.0.0.1:8000/api/v1/bookings/BK-9/refunds",
                        "fp-persist", "acme_agent", "persist test")
    with sync_playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover
            pytest.skip(f"chromium binary unavailable: {exc}")
        page = browser.new_page()
        page.goto(url, wait_until="networkidle")
        # 1. Missing name -> action failed must persist past 3s of live polls.
        page.fill("#who", "")
        btn = page.locator("#human button.primary", has_text="Approve").first
        btn.wait_for(state="visible", timeout=5000)
        btn.click()
        page.wait_for_timeout(3000)
        assert page.locator("#action-err-banner").is_visible()
        assert "Enter your name" in page.locator("#action-err-text").inner_text()
        page.locator("#action-err-close").click()
        assert page.locator("#action-err-banner").is_hidden()

        # 2. Already decided by someone else (HTTP 400) -> action failed persists past 3s.
        page.fill("#who", "Priya Shah")
        queue.approve(rec["id"], "Other Person")
        btn.click()
        page.wait_for_timeout(3000)
        assert page.locator("#action-err-banner").is_visible()
        assert "action failed:" in page.locator("#action-err-text").inner_text()
        browser.close()


def test_http_500_shows_server_error_distinct_from_unreachable(live_ui):
    url, _ = live_ui
    with sync_playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover
            pytest.skip(f"chromium binary unavailable: {exc}")
        page = browser.new_page()
        mode = {"v": "500"}

        def handle_state(route):
            if mode["v"] == "500":
                route.fulfill(status=500, body="boom")
            else:
                route.abort("connectionrefused")

        page.route("**/api/state", handle_state)
        page.goto(url, wait_until="domcontentloaded")
        page.wait_for_selector("#err-banner:not([hidden])", timeout=5000)
        assert "server error: HTTP 500" in page.locator("#err-banner").inner_text()

        mode["v"] = "abort"
        page.wait_for_timeout(1500)
        assert "server unreachable" in page.locator("#err-banner").inner_text()
        browser.close()


def test_human_queue_reserves_fixed_height_with_zero_layout_shift(live_ui):
    url, out = live_ui
    queue = ApprovalQueue(out / "approvals.json")
    plans = PlanApprovals(out / "plan_approvals.json")

    with sync_playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover
            pytest.skip(f"chromium binary unavailable: {exc}")
        for width, height in ((1440, 900), (1024, 768)):
            page = browser.new_page(viewport={"width": width, "height": height})
            page.goto(url, wait_until="networkidle")
            page.locator("#human .human-empty").wait_for(state="visible", timeout=5000)
            before = page.evaluate("""() => ({
                humanH: document.getElementById('human-section').getBoundingClientRect().height,
                tilesTop: document.getElementById('tiles').getBoundingClientRect().top,
                checksTop: document.getElementById('checks').getBoundingClientRect().top,
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
            })""")
            assert before["humanH"] == 260.0
            assert before["overflowX"] <= 1

            # Enqueue a wide plan approval + 4 single approvals.
            p_rec = plans.request(
                {
                    "plan": "INV-14 on v1.0.0",
                    "version": "v1.0.0",
                    "check": "INV-14",
                    "label": "Cumulative refunds cannot exceed captured total",
                    "budget": 6,
                    "ttl_s": 600,
                    "rules": ["refund", "cancel"],
                    "personas": ["acme_agent", "sub_agent"],
                    "variations": ["partial refund"],
                    "endpoints": [
                        {
                            "method": "POST",
                            "template": "/api/v1/bookings/{id}/refunds",
                            "rule": "refund",
                            "amount": 5000,
                            "example_body": {"booking_id": "BK-1000", "amount": 5000, "reason": "partial"},
                        }
                    ],
                },
                "acme_agent",
            )
            a_ids = [
                queue.request(
                    "refund",
                    "POST",
                    f"http://127.0.0.1:8000/api/v1/bookings/BK-{i}/refunds",
                    f"fp-shift-{width}-{i}",
                    "acme_agent",
                    f"shift test {i}",
                )["id"]
                for i in range(4)
            ]
            page.wait_for_function(
                "() => document.querySelectorAll('#human .human-card').length === 5",
                timeout=5000,
            )
            during = page.evaluate("""() => ({
                humanH: document.getElementById('human-section').getBoundingClientRect().height,
                tilesTop: document.getElementById('tiles').getBoundingClientRect().top,
                checksTop: document.getElementById('checks').getBoundingClientRect().top,
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
            })""")
            assert during["humanH"] == 260.0, during
            assert during["tilesTop"] == before["tilesTop"], (before, during)
            assert during["checksTop"] == before["checksTop"], (before, during)
            assert during["overflowX"] <= 1, (width, during)

            # Clear all approvals and confirm zero shift returning to empty state.
            plans.deny(p_rec["id"], "tester", "done")
            for aid in a_ids:
                queue.deny(aid, "tester", "done")
            page.locator("#human .human-empty").wait_for(state="visible", timeout=5000)
            after = page.evaluate("""() => ({
                humanH: document.getElementById('human-section').getBoundingClientRect().height,
                tilesTop: document.getElementById('tiles').getBoundingClientRect().top,
                checksTop: document.getElementById('checks').getBoundingClientRect().top,
            })""")
            assert after["humanH"] == 260.0, after
            assert after["tilesTop"] == before["tilesTop"], (before, after)
            assert after["checksTop"] == before["checksTop"], (before, after)
            page.close()
        browser.close()
