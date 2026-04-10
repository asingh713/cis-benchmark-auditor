"""Base classes and shared utilities for CIS benchmark checks."""
from __future__ import annotations

import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Status(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    SKIP = "SKIP"


# Weighted scoring — higher severity failures carry more weight
SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
}


@dataclass
class CheckResult:
    check_id: str
    title: str
    severity: Severity
    status: Status
    description: str
    details: str
    remediation: str
    duration_ms: int = 0


class BaseCheck(ABC):
    check_id: str = ""
    title: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""
    remediation: str = ""

    @abstractmethod
    def execute(self) -> tuple[Status, str]:
        """Run the check. Returns (Status, details_string)."""
        ...

    def run(self) -> CheckResult:
        start = time.time()
        try:
            status, details = self.execute()
        except Exception as exc:  # noqa: BLE001
            status = Status.ERROR
            details = f"Unexpected error: {exc}"
        duration_ms = int((time.time() - start) * 1000)
        return CheckResult(
            check_id=self.check_id,
            title=self.title,
            severity=self.severity,
            status=status,
            description=self.description,
            details=details,
            remediation=self.remediation,
            duration_ms=duration_ms,
        )


# ── Helpers ──────────────────────────────────────────────────────────────────

def run_cmd(args: list[str], timeout: int = 10) -> tuple[int, str, str]:
    """Run a subprocess and return (returncode, stdout, stderr)."""
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.returncode, result.stdout.strip(), result.stderr.strip()
    except FileNotFoundError:
        return -1, "", f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return -1, "", str(exc)


def run_powershell(command: str, timeout: int = 15) -> tuple[int, str, str]:
    """Run a PowerShell command and return (returncode, stdout, stderr)."""
    return run_cmd(
        ["powershell", "-NonInteractive", "-NoProfile", "-Command", command],
        timeout=timeout,
    )


def read_file(path: str) -> str | None:
    """Read a file, returning None if missing or unreadable."""
    try:
        with open(path) as fh:
            return fh.read()
    except (OSError, PermissionError):
        return None
