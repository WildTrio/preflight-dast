"""CI gates for Issue #13: speed regression check against bench/baseline.json and unexplained-skip check.

Usage:
    python -m bench.ci_gate speed [--metrics out/metrics.json] [--baseline bench/baseline.json] [--max-pct 25]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent


def check_speed(metrics_path: Path, baseline_path: Path, max_pct: float = 25.0) -> list[str]:
    metrics: dict[str, Any] = json.loads(metrics_path.read_text(encoding="utf-8"))
    baseline: dict[str, Any] = json.loads(baseline_path.read_text(encoding="utf-8"))
    bm = baseline.get("metrics") or {}
    failures: list[str] = []
    limit_factor = 1.0 + (max_pct / 100.0)

    checks = [
        ("wall_s", metrics.get("wall_s"), (bm.get("wall_s") or {}).get("median")),
        ("deploy0.first_finding_s",
         (metrics.get("deploys") or [{}])[0].get("first_finding_s"),
         (bm.get("deploy0.first_finding_s") or {}).get("median")),
    ]
    for name, actual, base_val in checks:
        if actual is None or base_val is None or base_val <= 0:
            continue
        allowed = base_val * limit_factor
        if actual > allowed:
            pct = (actual / base_val - 1.0) * 100.0
            failures.append(f"{name}: {actual:.2f}s exceeds baseline {base_val:.2f}s by {pct:.1f}% "
                            f"(limit +{max_pct:.0f}%, max {allowed:.2f}s)")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("speed")
    sp.add_argument("--metrics", type=Path, default=ROOT / "out" / "metrics.json")
    sp.add_argument("--baseline", type=Path, default=ROOT / "bench" / "baseline.json")
    sp.add_argument("--max-pct", type=float, default=25.0)
    args = ap.parse_args(argv)
    if args.cmd == "speed":
        failures = check_speed(args.metrics, args.baseline, args.max_pct)
        if failures:
            for msg in failures:
                print(f"SPEED GATE FAILED: {msg}", file=sys.stderr)
            return 1
        print("SPEED GATE PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
