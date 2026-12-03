import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evidence_stamp.stamp import stamp_file
from evidence_stamp.ledger import verify_ledger


class StampTests(unittest.TestCase):
    def test_no_tsa_is_explicit_and_record_is_still_chained(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "synthetic.txt"
            evidence.write_text("synthetic evidence", encoding="utf-8")
            with patch.dict(os.environ, {"EVIDENCE_STAMP_TSA_URL": ""}):
                result = stamp_file(str(evidence), note="synthetic test")
            self.assertEqual(result["timestamp_status"], "TSA_FAILED")
            self.assertEqual(result["exit_code"], 2)
            self.assertIsNone(result["custody_record"]["tsr_path"])
            self.assertEqual(tuple(result["custody_record"].keys()), (
                "file", "sha256", "size", "captured_at", "window_title", "host",
                "note", "tsr_path", "prev_record_hash",
            ))
            self.assertTrue(verify_ledger(Path(tmp) / "custody.log")["valid"])
            sidecar = json.loads((Path(tmp) / "synthetic.txt.forensic.json").read_text(encoding="utf-8"))
            self.assertEqual(sidecar["prev_record_hash"], None)


if __name__ == "__main__":
    unittest.main()
