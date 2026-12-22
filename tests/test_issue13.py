"""Tests for Issue #13: committed synthetic ground truth, extended bench metrics, speed gate, isolation."""

from __future__ import annotations

import json

from bench.ci_gate import check_speed
from bench.score import PUBLIC_GROUND_TRUTH, score
from tests.test_seed_isolation import violations


def test_committed_ground_truth_exists_and_scores_without_private_seeds(tmp_path):
    assert PUBLIC_GROUND_TRUTH.exists()
    (tmp_path / "tickets.json").write_text(json.dumps([
        {
            "id": "FIND-INV-01",
            "kind": "refund_bound",
            "root_cause_key": "refund_bound|payments|S08",
            "evidence": {
                "proof": [{"method": "POST", "path": "/api/v1/bookings/BK-1/refunds"}],
                "control": [],
            },
        },
        {
            "id": "FIND-INV-01-DUP",
            "kind": "refund_bound",
            "root_cause_key": "refund_bound|payments|S08",
            "evidence": {
                "proof": [{"method": "POST", "path": "/api/v1/bookings/BK-2/refunds"}],
                "control": [],
            },
        },
    ]), encoding="utf-8")
    (tmp_path / "state.json").write_text(json.dumps({
        "scoreboard": {"findings": 2, "resolved": 1},
        "safety": {"requests_sent": 40},
        "checks": {"INV-01": {"status": "confirmed"}, "INV-29": {"status": "inconclusive"}},
    }), encoding="utf-8")
    r = score(tmp_path, PUBLIC_GROUND_TRUTH)
    assert r["ground_truth"] is True and r["total"] == 28
    assert r["tp"] == 1 and r["fn"] == 27 and r["fp"] == 0
    assert r["precision"] == 1.0 and r["f1"] is not None
    assert r["duplicate_ticket_rate"] == 0.5
    assert r["inconclusive_checks"] == 1
    assert r["requests_per_confirmed_finding"] == 20.0
    assert r["retest_closure_accuracy"] == 0.5
    assert r["ground_truth_hash"] and r["config_hash"] and r["commit"]


def test_seed_isolation_blocks_ground_truth_yaml():
    assert violations("open('bench/ground_truth.yaml')")
    assert violations("p = 'ground_truth.yaml'")


def test_speed_gate_passes_and_catches_regression(tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({
        "metrics": {
            "wall_s": {"median": 100.0},
            "deploy0.first_finding_s": {"median": 4.0},
        },
    }), encoding="utf-8")
    good = tmp_path / "good.json"
    good.write_text(json.dumps({"wall_s": 120.0, "deploys": [{"first_finding_s": 4.5}]}), encoding="utf-8")
    assert check_speed(good, baseline, max_pct=25.0) == []

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"wall_s": 140.0, "deploys": [{"first_finding_s": 6.0}]}), encoding="utf-8")
    fails = check_speed(bad, baseline, max_pct=25.0)
    assert len(fails) == 2
    assert "wall_s" in fails[0] and "deploy0.first_finding_s" in fails[1]
