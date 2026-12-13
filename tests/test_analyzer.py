
import unittest
import tempfile
from pathlib import Path

from analyzer import analyze_logs


class TestCyberLogAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_file = Path(self.temp_dir.name) / "test.log"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_valid_logs(self):
        self.log_file.write_text(
            "2026-12-13 09:10:15 192.168.1.10 FAILED\n"
            "2026-12-13 09:11:20 192.168.1.10 FAILED\n"
            "2026-12-13 09:12:05 192.168.1.10 FAILED\n"
            "2026-12-13 09:13:30 192.168.1.20 SUCCESS\n",
            encoding="utf-8"
        )

        result = analyze_logs(self.log_file)

        self.assertEqual(result["total_valid"], 4)
        self.assertEqual(result["failed"], 3)
        self.assertEqual(result["successful"], 1)
        self.assertEqual(result["invalid"], 0)

    def test_invalid_ip(self):
        self.log_file.write_text(
            "2026-12-13 09:10:15 invalid_ip FAILED\n",
            encoding="utf-8"
        )

        result = analyze_logs(self.log_file)

        self.assertEqual(result["total_valid"], 0)
        self.assertEqual(result["invalid"], 1)

    def test_suspicious_ip_detection(self):
        self.log_file.write_text(
            "2026-12-13 09:10:15 192.168.1.10 FAILED\n"
            "2026-12-13 09:11:20 192.168.1.10 FAILED\n"
            "2026-12-13 09:12:05 192.168.1.10 FAILED\n",
            encoding="utf-8"
        )

        result = analyze_logs(self.log_file, threshold=3)

        self.assertIn("192.168.1.10", result["suspicious_ips"])


if __name__ == "__main__":
    unittest.main()
