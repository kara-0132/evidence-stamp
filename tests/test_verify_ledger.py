import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evidence_stamp.ledger import append_record
from evidence_stamp.verify import verify_evidence


class VerifyLedgerTests(unittest.TestCase):
    def _prepare(self, root):
        evidence = root / "synthetic.txt"
        content = b"synthetic"
        evidence.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        record = {
            "file": evidence.name, "sha256": digest, "size": len(content),
            "captured_at": "2026-01-01T00:00:00Z", "window_title": "Synthetic",
            "host": "synthetic-host", "note": "", "tsr_path": None,
            "prev_record_hash": None,
        }
        evidence.with_name(evidence.name + ".forensic.json").write_text(
            json.dumps(record), encoding="utf-8"
        )
        append_record(root / "custody.log", record)
        (root / "synthetic.txt.tsr").write_bytes(b"synthetic timestamp response")
        return evidence

    def test_matching_sidecar_without_ledger_is_never_full_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = self._prepare(root)
            (root / "custody.log").unlink()
            with patch("evidence_stamp.verify.verify_timestamp", return_value={
                "timestamp": "PASS", "timestamp_time": None
            }):
                result, exit_code = verify_evidence(str(evidence))
            self.assertEqual(result["custody_status"], "未校验账本")
            self.assertEqual(exit_code, 2)

    def test_matching_valid_ledger_does_not_skip_missing_timestamp(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = self._prepare(root)
            with patch("evidence_stamp.verify.verify_timestamp", return_value={
                "timestamp": "SKIP", "timestamp_time": None
            }):
                result, exit_code = verify_evidence(str(evidence))
            self.assertEqual(result["custody_status"], "VALID_MATCH")
            self.assertEqual(result["timestamp"], "SKIP")
            self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()
