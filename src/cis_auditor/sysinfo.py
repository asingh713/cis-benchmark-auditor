"""System information collector for CIS Benchmark Auditor reports."""
from __future__ import annotations

import os
import platform
from datetime import datetime


def get_system_info() -> dict:
    """Collect and return basic system metadata as a plain dict."""
    return {
        "os_type":    _detect_os_type(),
        "os_version": platform.platform(),
        "hostname":   platform.node(),
        "user":       os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
        "scan_time":  datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _detect_os_type() -> str:
    """Return 'macos', 'linux', or 'windows' based on the current platform."""
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    if system == "linux":
        return "linux"
    if system == "windows":
        return "windows"
    return system
