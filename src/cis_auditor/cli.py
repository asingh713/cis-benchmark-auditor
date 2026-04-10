"""Command-line interface for the CIS Benchmark Auditor."""
from __future__ import annotations

import argparse
import os
import sys

from cis_auditor import __version__
from cis_auditor import runner
from cis_auditor import sysinfo


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cis-auditor",
        description="Cross-platform CIS Benchmark security auditor for macOS, Linux, and Windows.",
    )
    parser.add_argument(
        "--output", "-o",
        choices=["terminal", "json", "html", "all"],
        default="terminal",
        help="Output format (default: terminal).",
    )
    parser.add_argument(
        "--report-dir", "-d",
        default="./reports",
        metavar="DIR",
        help="Directory to save json/html reports (default: ./reports).",
    )
    parser.add_argument(
        "--check-id",
        nargs="+",
        metavar="ID",
        help="Run only specific checks by ID (e.g. MAC-001 LIN-003).",
    )
    parser.add_argument(
        "--list-checks",
        action="store_true",
        help="Print all check IDs and titles for this platform and exit.",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"cis-auditor {__version__}",
    )
    return parser


def _list_checks(platform_name: str) -> None:
    """Print all check IDs and titles for the detected platform, then exit."""
    if platform_name == "macos":
        from cis_auditor.checks import macos as mod
    elif platform_name == "linux":
        from cis_auditor.checks import linux as mod
    elif platform_name == "windows":
        from cis_auditor.checks import windows as mod
    else:
        print(f"Unknown platform: {platform_name}", file=sys.stderr)
        sys.exit(1)

    print(f"\nAvailable checks for platform: {platform_name.upper()}\n")
    print(f"  {'ID':<12} {'Severity':<10} Title")
    print(f"  {'-'*10:<12} {'-'*8:<10} {'-'*40}")
    for cls in mod.CHECKS:
        print(f"  {cls.check_id:<12} {cls.severity.value:<10} {cls.title}")
    print()


def main() -> None:
    """Parse arguments, run checks, render reports, and exit with an appropriate code."""
    parser = _build_parser()
    args = parser.parse_args()

    platform_name = runner.detect_platform()

    if args.list_checks:
        _list_checks(platform_name)
        sys.exit(0)

    # Collect system metadata
    info = sysinfo.get_system_info()

    # Run checks
    results = runner.run_checks(platform_name, check_ids=args.check_id)

    # Calculate score
    score, grade = runner.calculate_score(results)

    # Ensure report directory exists when needed
    output = args.output
    report_dir = args.report_dir
    if output in ("json", "html", "all"):
        os.makedirs(report_dir, exist_ok=True)

    # Dispatch reporters
    if output in ("terminal", "all"):
        from cis_auditor.reporters import terminal
        terminal.render(results, info, score, grade)

    if output in ("json", "all"):
        from cis_auditor.reporters import json_reporter
        path = json_reporter.render(results, info, score, grade, report_dir)
        print(f"JSON report written to: {path}")

    if output in ("html", "all"):
        from cis_auditor.reporters import html_reporter
        path = html_reporter.render(results, info, score, grade, report_dir)
        print(f"HTML report written to: {path}")

    # CI-friendly exit code
    sys.exit(0 if score >= 60 else 1)
