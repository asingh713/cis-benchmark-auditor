"""JSON report serializer."""
from __future__ import annotations

import json
import os
from datetime import datetime

from cis_auditor.checks.base import CheckResult, Status, Severity, SEVERITY_WEIGHTS


def render(results: list[CheckResult], system_info: dict, score: float, grade: str, report_dir: str) -> str:
    """Write a JSON report and return the file path."""
    payload = {
        "meta": {
            **system_info,
            "score": round(score, 2),
            "grade": grade,
            "tool": "cis-benchmark-auditor",
            "version": "1.0.0",
        },
        "summary": _summary(results),
        "checks": [_serialise(r) for r in results],
    }

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(report_dir, f"cis_report_{ts}.json")
    with open(path, "w") as fh:
        json.dump(payload, fh, indent=2)
    return path


def _summary(results: list[CheckResult]) -> dict:
    """Build a summary dict broken down by status and severity."""
    by_sev: dict[str, dict[str, int]] = {s.value: {"pass": 0, "fail": 0} for s in Severity}
    counts: dict[str, int] = {}
    for r in results:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
        if r.status.value in ("PASS", "FAIL"):
            by_sev[r.severity.value][r.status.value.lower()] += 1
    return {
        "total":       len(results),
        "passed":      counts.get("PASS",  0),
        "failed":      counts.get("FAIL",  0),
        "errored":     counts.get("ERROR", 0),
        "skipped":     counts.get("SKIP",  0),
        "by_severity": by_sev,
    }


def _serialise(r: CheckResult) -> dict:
    """Serialise a single CheckResult to a plain dict."""
    return {
        "check_id":    r.check_id,
        "title":       r.title,
        "severity":    r.severity.value,
        "status":      r.status.value,
        "description": r.description,
        "details":     r.details,
        "remediation": r.remediation,
        "duration_ms": r.duration_ms,
    }
