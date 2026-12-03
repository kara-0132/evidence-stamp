import tempfile
import unittest
from pathlib import Path

from evidence_stamp.verify import verify_evidence


class M1VerifyTests(unittest.TestCase):
    def test_verify_synthetic_case(self):
        file_path = Path(__file__).resolve().parents[1] / "examples" / "synthetic-case" / "sample.txt"
        result, exit_code = verify_evidence(str(file_path))
        self.assertTrue(result["hash_ok"])
        self.assertEqual(result["timestamp"], "SKIP")
        self.assertIsNone(result["timestamp_time"])
        self.assertEqual(result["verdict"], "⚠️ 未验证时间戳")
        self.assertEqual(exit_code, 2)

    def test_verify_missing_file(self):
        result, exit_code = verify_evidence(str(Path(__file__).resolve().parent / "missing-synthetic.txt"))
        self.assertEqual(exit_code, 2)
        self.assertTrue(result["verdict"].startswith("❌"))
        self.assertEqual(result["custody_status"], "未校验账本")

    def test_verify_bare_file_no_forensic(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "bare-synthetic.txt"
            evidence.write_text("test content without forensic record", encoding="utf-8")
            result, exit_code = verify_evidence(str(evidence))
        self.assertFalse(result["hash_ok"])
        self.assertIsNone(result["recorded_hash"])
        self.assertEqual(result["verdict"], "❌ 无哈希记录，无法证明完整性")
        self.assertEqual(exit_code, 2)
        self.assertEqual(result["custody_status"], "未校验账本")
