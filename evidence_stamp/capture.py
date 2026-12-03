"""Capture a selected Windows application window to a PNG file."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional


SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "capture-window.ps1"


def capture_window(out_path: str, process: str = "", title: str = "",
                   hwnd: Optional[int] = None, flags: int = 2) -> Dict[str, Any]:
    """Capture a target window using Windows PowerShell and return metadata."""
    output = Path(out_path).expanduser().resolve()
    if not out_path:
        raise ValueError("out is required")
    script = SCRIPT
    if not script.is_file():
        installed_script = Path(sys.prefix) / "Scripts" / "capture-window.ps1"
        if installed_script.is_file():
            script = installed_script
        else:
            raise RuntimeError("capture script is missing")
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        "powershell.exe", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-File", str(script),
        "-OutPath", str(output), "-ProcessName", process or "",
        "-WindowTitle", title or "", "-WindowHandle", str(hwnd or 0),
        "-Flags", str(flags),
    ]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "window capture failed")
    if not output.is_file():
        raise RuntimeError("capture completed without creating output")
    try:
        metadata = json.loads(proc.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError):
        metadata = {"window_title": title or "", "window_handle": hwnd or 0}
    metadata["file"] = str(output)
    return metadata
