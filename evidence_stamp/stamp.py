"""Hash files, request an optional RFC3161 token, and append the custody chain."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.error import URLError
from urllib.request import Request, urlopen

from evidence_stamp.ledger import append_record


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _timestamp_request(path: Path, tsa_url: Optional[str]) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "timestamp_status": "TSA_FAILED",
        "timestamp_time": None,
        "tsr_path": None,
        "tsr_bytes": 0,
        "detail": None,
    }
    if not tsa_url:
        result["detail"] = "TSA URL not configured; no network request was made."
        return result
    openssl = shutil.which("openssl")
    if openssl is None:
        result["timestamp_status"] = "NO_OPENSSL"
        result["detail"] = "OpenSSL is required to create an RFC3161 request."
        return result

    tsq = path.with_name(path.name + ".tsq")
    tsr = path.with_name(path.name + ".tsr")
    try:
        query = subprocess.run(
            [openssl, "ts", "-query", "-data", str(path), "-sha256", "-cert", "-out", str(tsq)],
            capture_output=True, text=True, timeout=30,
        )
        if query.returncode != 0:
            result["detail"] = (query.stderr or query.stdout).strip()
            return result
        request = Request(
            tsa_url, data=tsq.read_bytes(),
            headers={"Content-Type": "application/timestamp-query",
                     "Accept": "application/timestamp-reply"},
            method="POST",
        )
        with urlopen(request, timeout=20) as response:
            reply = response.read()
        if not reply:
            result["detail"] = "TSA returned an empty response."
            return result
        tsr.write_bytes(reply)
        result.update({"timestamp_status": "PASS", "tsr_path": tsr.name,
                       "tsr_bytes": len(reply)})
        inspection = subprocess.run(
            [openssl, "ts", "-reply", "-in", str(tsr), "-text"],
            capture_output=True, text=True, timeout=15,
        )
        match = re.search(r"Time stamp:\s*(.+)", inspection.stdout)
        if match:
            result["timestamp_time"] = match.group(1).strip()
        result["detail"] = "RFC3161 response received; offline trust validation occurs during verify."
        return result
    except (URLError, TimeoutError, OSError, subprocess.SubprocessError) as exc:
        result["timestamp_status"] = "TSA_FAILED"
        result["detail"] = str(exc)
        return result


def stamp_file(path: str, note: str = "", tsa_url: Optional[str] = None) -> Dict[str, Any]:
    """Create EvidenceRecord data and append it; TSA failures remain explicit."""
    evidence = Path(path).expanduser().resolve()
    if not evidence.is_file():
        raise FileNotFoundError("evidence file not found")
    if evidence.name.endswith((".forensic.json", ".tsr", ".tsq")):
        raise ValueError("path must be the evidence file, not a sidecar")

    metadata_path = evidence.with_name(evidence.name + ".forensic.json")
    metadata: Dict[str, Any] = {}
    if metadata_path.exists():
        try:
            loaded = json.loads(metadata_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded, dict):
                metadata = loaded
        except (OSError, ValueError):
            metadata = {}

    timestamp = _timestamp_request(evidence, tsa_url or os.environ.get("EVIDENCE_STAMP_TSA_URL"))
    captured_at = metadata.get("captured_at") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    record = {
        "file": evidence.name,
        "sha256": _sha256(evidence),
        "size": evidence.stat().st_size,
        "captured_at": captured_at,
        "window_title": metadata.get("window_title", ""),
        "host": metadata.get("host") or socket.gethostname(),
        "note": note or metadata.get("note", ""),
        "tsr_path": timestamp["tsr_path"],
        "prev_record_hash": None,
    }
    appended = append_record(evidence.parent / "custody.log", record)
    metadata_path.write_text(
        json.dumps(appended, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    exit_code = 0 if timestamp["timestamp_status"] == "PASS" else 2
    return {
        "sha256": appended["sha256"],
        "timestamp_status": timestamp["timestamp_status"],
        "timestamp_time": timestamp["timestamp_time"],
        "tsr_bytes": timestamp["tsr_bytes"],
        "record_path": str(evidence.parent / "custody.log"),
        "custody_record": appended,
        "detail": timestamp["detail"],
        "exit_code": exit_code,
    }
