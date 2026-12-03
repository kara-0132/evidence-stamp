import json
import tempfile
import unittest
from pathlib import Path

from evidence_stamp.ledger import append_record, verify_ledger
from evidence_stamp.verify import compute_sha256, verify_evidence


FIELDS = (
    "file", "sha256", "size", "captured_at", "window_title", "host",
    "note", "tsr_path", "prev_record_hash",
)


def sample_record(name, content):
    import hashlib
    return {
        "file": name,
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "captured_at": "2026-01-01T00:00:00Z",
        "window_title": "Synthetic Window",
        "host": "synthetic-host",
        "note": "synthetic test data",
        "tsr_path": None,
        "prev_record_hash": None,
    }


class LedgerChainTests(unittest.TestCase):
    def test_append_uses_frozen_field_order_and_links_previous_line_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "custody.log"
            append_record(ledger, sample_record("one.txt", b"one"))
            append_record(ledger, sample_record("two.txt", b"two"))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            first, second = map(json.loads, lines)
            import hashlib
            self.assertEqual(tuple(first), FIELDS)
            self.assertEqual(tuple(second), FIELDS)
            self.assertEqual(second["prev_record_hash"], hashlib.sha256(lines[0].encode("utf-8")).hexdigest())
            self.assertTrue(verify_ledger(ledger)["valid"])

    def test_deleting_middle_record_is_reported_as_broken_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "custody.log"
            for name in ("one.txt", "two.txt", "three.txt"):
                append_record(ledger, sample_record(name, name.encode("utf-8")))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            ledger.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
            result = verify_ledger(ledger)
            self.assertFalse(result["valid"])
            self.assertEqual(result["broken_at_line"], 2)
    def test_verify_evidence_returns_exit_1_when_middle_ledger_record_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / "synthetic.txt"
            evidence.write_bytes(b"synthetic evidence")
            (root / "synthetic.txt.forensic.json").write_text(
                json.dumps({
                    "file": evidence.name,
                    "sha256": compute_sha256(str(evidence)),
                    "size": evidence.stat().st_size,
                    "captured_at": "2026-01-01T00:00:00Z",
                    "window_title": "Synthetic Window",
                    "host": "synthetic-host",
                    "note": "synthetic test data",
                    "tsr_path": None,
                    "prev_record_hash": None,
                }), encoding="utf-8"
            )
            ledger = root / "custody.log"
            for name in ("first.txt", evidence.name, "last.txt"):
                append_record(ledger, sample_record(name, name.encode("utf-8")))
            lines = ledger.read_text(encoding="utf-8").splitlines()
            ledger.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
            result, exit_code = verify_evidence(str(evidence))
            self.assertEqual(exit_code, 1)
            self.assertEqual(result["custody_status"], "CHAIN_BROKEN")


if __name__ == "__main__":
    unittest.main()
