import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evidence_stamp.capture import capture_window


class CaptureTests(unittest.TestCase):
    def test_missing_windows_script_is_reported_without_capture_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch("evidence_stamp.capture.SCRIPT", Path(tmp) / "absent.ps1"):
                with self.assertRaisesRegex(RuntimeError, "capture script is missing"):
                    capture_window(str(Path(tmp) / "capture.png"))

    def test_empty_output_path_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "out is required"):
            capture_window("")


if __name__ == "__main__":
    unittest.main()
