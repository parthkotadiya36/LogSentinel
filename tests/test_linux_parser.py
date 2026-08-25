"""
LogSentinel — High-Accuracy Linux Log Parser & Quality Gate Automated Test Suite
Verifies that the modular, format-aware parser achieves >= 98% parsing coverage on real-world Linux system logs
and enforces strict mathematical summation accounting (parsed + unparsed + skipped == total_nonempty_lines).
"""

import sys
import unittest
from pathlib import Path

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import BASE_DIR, MIN_SUPPORTED_COVERAGE_PCT, PUBLIC_DATASET_DIR, SAMPLE_LOG_DIR
from parser import (
    LogParser,
    OpenSSHSubParser,
    PamUnixSubParser,
    SudoSubParser,
    CronSubParser,
    SystemdPamSessionParser,
    DaemonSubParser,
    ParsedEvent,
)
from db import DatabaseManager
from engine import DetectionEngine


class TestLinuxLogParser(unittest.TestCase):
    """Test suite for high-accuracy Linux system/security log parsing and quality metrics."""

    def setUp(self):
        self.parser = LogParser()

    def test_linux_2k_parsing_coverage(self):
        """
        Validates parsing coverage on the LogHub Linux_2k.log benchmark dataset.
        Enforces >= 98.0% coverage threshold.
        """
        linux_2k_file = BASE_DIR / "Linux_2k.log"
        self.assertTrue(
            linux_2k_file.exists(),
            f"Benchmark log file Linux_2k.log not found at {linux_2k_file}",
        )

        with open(linux_2k_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        parsed_events, stats = self.parser.parse_lines_with_stats(
            lines, source_type="PUBLIC_DATASET", source_name="Linux_2k.log", run_id="test_run_2k"
        )

        # 1. Coverage Quality Gate Check (>= 98.0%)
        self.assertGreaterEqual(
            stats["coverage_pct"],
            MIN_SUPPORTED_COVERAGE_PCT,
            f"Linux_2k.log coverage {stats['coverage_pct']:.2f}% is below minimum required {MIN_SUPPORTED_COVERAGE_PCT}% quality gate!",
        )
        self.assertTrue(stats["is_supported_format"])

        # 2. Strict Mathematical Summation Accounting Check
        # total_nonempty_lines == parsed_count + unparsed_count + skipped_count
        self.assertEqual(
            stats["total_nonempty_lines"],
            stats["parsed_count"] + stats["unparsed_count"] + stats["skipped_count"],
            "Mathematical accounting error in parsing statistics!",
        )

        # 3. Check event metadata propagation
        self.assertEqual(len(parsed_events), stats["parsed_count"])
        for ev in parsed_events[:20]:
            self.assertIsNotNone(ev.timestamp)
            self.assertIsNotNone(ev.event_type)
            self.assertEqual(ev.source_name, "Linux_2k.log")
            self.assertEqual(ev.run_id, "test_run_2k")
            self.assertGreater(ev.line_number, 0)

    def test_openssh_sample_coverage(self):
        """Validates high coverage on openssh_sample.log benchmark dataset."""
        openssh_file = PUBLIC_DATASET_DIR / "openssh_sample.log"
        if not openssh_file.exists():
            self.skipTest(f"Dataset {openssh_file} not present.")

        with open(openssh_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()

        _, stats = self.parser.parse_lines_with_stats(lines, source_type="PUBLIC_DATASET")

        self.assertGreaterEqual(stats["coverage_pct"], MIN_SUPPORTED_COVERAGE_PCT)
        self.assertEqual(
            stats["total_nonempty_lines"],
            stats["parsed_count"] + stats["unparsed_count"] + stats["skipped_count"],
        )

    def test_subparser_delegation(self):
        """Test individual sub-parsers for specific Linux syslog variants."""
        # OpenSSH failed password
        ssh_line = "Jul 10 12:34:56 server1 sshd[1234]: Failed password for root from 192.168.1.100 port 22 ssh2"
        ev1 = self.parser.parse_line(ssh_line, line_number=1)
        self.assertIsNotNone(ev1)
        self.assertEqual(ev1.event_type, "AUTH_FAILURE")
        self.assertEqual(ev1.username, "root")
        self.assertEqual(ev1.src_ip, "192.168.1.100")

        # PAM Unix session open
        pam_line = "Jul 10 12:35:00 server1 sshd[1234]: pam_unix(sshd:session): session opened for user admin by (uid=0)"
        ev2 = self.parser.parse_line(pam_line, line_number=2)
        self.assertIsNotNone(ev2)
        self.assertEqual(ev2.event_type, "SESSION_OPEN")
        self.assertEqual(ev2.username, "admin")

        # Sudo execution
        sudo_line = "Jul 10 12:36:00 server1 sudo:   john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/bash"
        ev3 = self.parser.parse_line(sudo_line, line_number=3)
        self.assertIsNotNone(ev3)
        self.assertEqual(ev3.event_type, "SUDO_EXEC")
        self.assertEqual(ev3.username, "john")

        # Cron job execution
        cron_line = "Jul 10 12:40:01 server1 CRON[5678]: (root) CMD (run-parts /etc/cron.hourly)"
        ev4 = self.parser.parse_line(cron_line, line_number=4)
        self.assertIsNotNone(ev4)
        self.assertEqual(ev4.event_type, "CRON_EXEC")
        self.assertEqual(ev4.username, "root")

    def test_database_and_engine_integration(self):
        """Verifies end-to-end flow from parsing to SQLite storage and threat detection engine."""
        db = DatabaseManager(":memory:")
        engine = DetectionEngine(db_mgr=db)

        test_lines = [
            "Jun 15 12:00:00 test-host sshd[1000]: Failed password for root from 10.0.0.1 port 1234 ssh2\n",
            "Jun 15 12:01:00 test-host sshd[1001]: Failed password for root from 10.0.0.1 port 1235 ssh2\n",
            "Jun 15 12:02:00 test-host sshd[1002]: Failed password for root from 10.0.0.1 port 1236 ssh2\n",
            "Jun 15 12:03:00 test-host sshd[1003]: Failed password for root from 10.0.0.1 port 1237 ssh2\n",
            "Jun 15 12:04:00 test-host sshd[1004]: Failed password for root from 10.0.0.1 port 1238 ssh2\n",
            "Jun 15 12:05:00 test-host sshd[1005]: Accepted password for root from 10.0.0.1 port 1239 ssh2\n",
        ]

        events, parse_stats = self.parser.parse_lines_with_stats(
            test_lines, source_type="CUSTOM_FILE", source_name="test.log", run_id="run_integ_01"
        )
        self.assertEqual(len(events), 6)
        self.assertEqual(parse_stats["coverage_pct"], 100.0)

        db.insert_events(events)
        stored_events = db.get_events(run_id="run_integ_01")
        self.assertEqual(len(stored_events), 6)

        alerts = engine.analyze_events(events)
        # Should trigger RULE_01 (>= 5 failures) and RULE_02 (success after failures)
        self.assertGreaterEqual(len(alerts), 2)
        rule_ids = [a["rule_id"] for a in alerts]
        self.assertIn("RULE_01", rule_ids)
        self.assertIn("RULE_02", rule_ids)

        # Check alert run_id and source_name binding
        stored_alerts = db.get_alerts(run_id="run_integ_01")
        self.assertEqual(len(stored_alerts), len(alerts))
        for sa in stored_alerts:
            self.assertEqual(sa["run_id"], "run_integ_01")
            self.assertEqual(sa["source_name"], "test.log")


if __name__ == "__main__":
    unittest.main()
