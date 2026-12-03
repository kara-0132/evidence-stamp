"""Append-only custody ledger with a previous-line hash chain."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict

RECORD_FIELDS = (
    "file", "sha256", "size", "captured_at", "window_title", "host",
    "note", "tsr_path", "prev_record_hash",
)


def _line_hash(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8")).hexdigest()


def verify_ledger(path: str | Path) -> Dict[str, Any]:
    """Validate field order and prev_record_hash links; report first bad line."""
    ledger_path = Path(path)
    if not ledger_path.exists():
        return {"valid": False, "records": 0, "broken_at_line": 1,
                "error": "ledger missing"}
    try:
        text = ledger_path.read_text(encoding="utf-8")
    except OSError as exc:
        return {"valid": False, "records": 0, "broken_at_line": 1,
                "error": "ledger unreadable: %s" % exc}

    lines = text.splitlines()
    expected_previous = None
    records = 0
    for line_no, line in enumerate(lines, start=1):
        if not line:
            return {"valid": False, "records": records,
                    "broken_at_line": line_no, "error": "blank ledger line"}
        try:
            record = json.loads(line)
        except (TypeError, ValueError) as exc:
            return {"valid": False, "records": records,
                    "broken_at_line": line_no, "error": "invalid JSON: %s" % exc}
        if not isinstance(record, dict) or tuple(record.keys()) != RECORD_FIELDS:
            return {"valid": False, "records": records,
                    "broken_at_line": line_no, "error": "record fields/order mismatch"}
        if record["prev_record_hash"] != expected_previous:
            return {"valid": False, "records": records,
                    "broken_at_line": line_no, "error": "prev_record_hash mismatch"}
        expected_previous = _line_hash(line)
        records += 1

    return {"valid": True, "records": records, "broken_at_line": None,
            "error": None}


def append_record(path: str | Path, record: Dict[str, Any]) -> Dict[str, Any]:
    """Append one exact-contract record; derive prev hash from the last line."""
    if tuple(record.keys()) != RECORD_FIELDS:
        # Accept caller mapping order differences but reject missing/extra fields.
        if set(record.keys()) != set(RECORD_FIELDS):
            raise ValueError("record fields must match EvidenceRecord contract")
    ledger_path = Path(path)
    if ledger_path.exists() and ledger_path.stat().st_size:
        status = verify_ledger(ledger_path)
        if not status["valid"]:
            raise ValueError("refusing to append to broken ledger at line %s" %
                             status["broken_at_line"])
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        previous_hash = _line_hash(lines[-1])
    else:
        previous_hash = None

    ordered = {field: record[field] for field in RECORD_FIELDS}
    ordered["prev_record_hash"] = previous_hash
    line = json.dumps(ordered, ensure_ascii=False, separators=(",", ":"))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    with ledger_path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(line + "\n")
    return ordered
