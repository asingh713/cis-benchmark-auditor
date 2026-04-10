"""Colored terminal output reporter."""
from __future__ import annotations

from cis_auditor.checks.base import CheckResult, Severity, Status

try:
    from colorama import Fore, Style, init as _colorama_init
    _colorama_init(autoreset=True)
    _HAS_COLOR = True
    _RESET = Style.RESET_ALL
    _STATUS_COLOR = {
        Status.PASS:  Fore.GREEN,
        Status.FAIL:  Fore.RED,
        Status.ERROR: Fore.YELLOW,
        Status.SKIP:  Fore.CYAN,
    }
    _SEVERITY_COLOR = {
        Severity.CRITICAL: Fore.RED,
        Severity.HIGH:     Fore.YELLOW,
        Severity.MEDIUM:   Fore.CYAN,
        Severity.LOW:      Fore.WHITE,
    }
    _GRADE_COLOR = {
        "A": Fore.GREEN, "B": Fore.GREEN, "C": Fore.YELLOW,
        "D": Fore.RED, "F": Fore.RED,
    }
except ImportError:
    _HAS_COLOR = False
    _RESET = ""
    _STATUS_COLOR = {}
    _SEVERITY_COLOR = {}
    _GRADE_COLOR = {}


def _c(text: str, code: str) -> str:
    if not _HAS_COLOR or not code:
        return text
    return f"{code}{text}{_RESET}"


def render(results: list[CheckResult], system_info: dict, score: float, grade: str) -> None:
    """Print a formatted check report to stdout."""
    sep = "─" * 62

    # Header
    print(f"\n{'═' * 62}")
    print(f"  CIS Benchmark Auditor")
    print(f"  Platform : {system_info['os_version']}")
    print(f"  Hostname : {system_info['hostname']}")
    print(f"  User     : {system_info['user']}")
    print(f"  Scanned  : {system_info['scan_time']}")
    print(f"{'═' * 62}\n")

    # Check results
    for r in results:
        status_label = f"[{r.status.value:<5}]"
        colored_status = _c(status_label, _STATUS_COLOR.get(r.status, ""))
        sev = _c(f"({r.severity.value})", _SEVERITY_COLOR.get(r.severity, ""))
        prefix = "‼ " if r.status == Status.FAIL and r.severity == Severity.CRITICAL else "  "
        print(f"{prefix}{colored_status} {r.check_id}: {r.title} {sev}")

        if r.status in (Status.FAIL, Status.ERROR):
            print(f"           Finding    : {r.details}")
            print(f"           Remediation: {r.remediation}")
        elif r.status == Status.SKIP:
            print(f"           Skipped    : {r.details}")
        print()

    # Summary
    by_status: dict[Status, int] = {}
    for r in results:
        by_status[r.status] = by_status.get(r.status, 0) + 1

    pass_n  = by_status.get(Status.PASS,  0)
    fail_n  = by_status.get(Status.FAIL,  0)
    warn_n  = by_status.get(Status.ERROR, 0)
    skip_n  = by_status.get(Status.SKIP,  0)

    print(sep)
    print(
        f"  {_c(f'PASS: {pass_n}', _STATUS_COLOR.get(Status.PASS, ''))}  "
        f"{_c(f'FAIL: {fail_n}', _STATUS_COLOR.get(Status.FAIL, ''))}  "
        f"{_c(f'ERROR: {warn_n}', _STATUS_COLOR.get(Status.ERROR, ''))}  "
        f"SKIP: {skip_n}"
    )

    grade_color = _GRADE_COLOR.get(grade, "")
    print(f"  Score: {score:.1f}%  |  Grade: {_c(grade, grade_color)}")

    if fail_n:
        print(f"\n  {_c(f'{fail_n} issue(s) found.', _STATUS_COLOR.get(Status.FAIL, ''))} Run with --output html for full remediation details.")
    print(f"{'═' * 62}\n")
