
import unittest
import tempfile
from pathlib import Path

from analyzer import analyze_logs, get_severity, generate_reports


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

    def test_low_severity(self):
        self.assertEqual(get_severity(2), "LOW")

    def test_medium_severity(self):
        self.assertEqual(get_severity(3), "MEDIUM")

    def test_high_severity(self):
        self.assertEqual(get_severity(5), "HIGH")

    def test_top_five_ips(self):
        self.log_file.write_text(
            "2026-12-13 09:10:15 192.168.1.1 FAILED\n"
            "2026-12-13 09:11:15 192.168.1.1 FAILED\n"
            "2026-12-13 09:12:15 192.168.1.2 FAILED\n",
            encoding="utf-8"
        )

        result = analyze_logs(self.log_file)

        self.assertEqual(
            result["top_suspicious_ips"][0],
            ("192.168.1.1", 2)
        )

    def test_empty_log(self):
        self.log_file.write_text("", encoding="utf-8")

        result = analyze_logs(self.log_file)

        self.assertEqual(result["total_valid"], 0)
        self.assertEqual(result["failed"], 0)

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            analyze_logs(self.log_file, threshold=0)

    def test_report_generation(self):
        self.log_file.write_text(
            "2026-12-13 09:10:15 192.168.1.1 FAILED\n",
            encoding="utf-8"
        )

        result = analyze_logs(self.log_file)

        report_dir = Path(self.temp_dir.name) / "reports"

        reports = generate_reports(
            result,
            output_dir=report_dir
        )

        for report in reports:
            self.assertTrue(report.exists())


if __name__ == "__main__":
    unittest.main()
