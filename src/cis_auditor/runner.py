"""Platform detection, check dispatch, and score calculation for the CIS Benchmark Auditor."""
from __future__ import annotations

import platform
import sys

from cis_auditor.checks.base import CheckResult, Severity, Status, SEVERITY_WEIGHTS


def detect_platform() -> str:
    """Return 'macos', 'linux', or 'windows'. Raises SystemExit on unsupported OS."""
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "linux":
        return "linux"
    if system == "windows":
        return "windows"
    print(f"[ERROR] Unsupported platform: {platform.system()}", file=sys.stderr)
    sys.exit(1)


def run_checks(platform_name: str, check_ids: list[str] | None = None) -> list[CheckResult]:
    """Import and run checks for the given platform.

    If check_ids is provided, only checks whose check_id is in that list are executed.
    """
    if platform_name == "macos":
        from cis_auditor.checks import macos as mod
    elif platform_name == "linux":
        from cis_auditor.checks import linux as mod
    elif platform_name == "windows":
        from cis_auditor.checks import windows as mod
    else:
        print(f"[ERROR] Unknown platform: {platform_name}", file=sys.stderr)
        sys.exit(1)

    checks = mod.CHECKS
    if check_ids:
        ids_upper = {cid.upper() for cid in check_ids}
        checks = [cls for cls in checks if cls.check_id.upper() in ids_upper]

    return [cls().run() for cls in checks]


def calculate_score(results: list[CheckResult]) -> tuple[float, str]:
    """Return (score_0_to_100, grade_letter) based on weighted severity pass/fail counts.

    SKIP and ERROR results are excluded from both numerator and denominator.
    Weights: CRITICAL=40, HIGH=20, MEDIUM=10, LOW=5.
    Grades: A>=90, B>=75, C>=60, D>=40, F<40.
    """
    earned = 0
    possible = 0

    for r in results:
        if r.status in (Status.SKIP, Status.ERROR):
            continue
        weight = SEVERITY_WEIGHTS.get(r.severity, 5)
        possible += weight
        if r.status == Status.PASS:
            earned += weight

    score = (earned / possible * 100) if possible > 0 else 0.0

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return round(score, 2), grade
