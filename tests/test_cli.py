"""
LogSentinel — Command-Line Interface (CLI) Unit & Integration Tests
Comprehensive test suite verifying command flags, sample scenarios, custom file inputs,
error handling, database stats/reset safety, and JSON/CSV export capabilities.
"""

import os
import sys
import json
import csv
import subprocess
import pytest
from pathlib import Path
from tempfile import TemporaryDirectory

from db import DatabaseManager
from config import SAMPLE_LOG_DIR
from cli import run_scan, show_stats, export_to_json, export_to_csv


@pytest.fixture
def temp_db(tmp_path):
    """Fixture returning an isolated DatabaseManager instance."""
    db_file = tmp_path / "cli_test.db"
    db_mgr = DatabaseManager(db_file=db_file)
    db_mgr.clear_all()
    return db_mgr


# =====================================================================
# CLI UNIT & FUNCTIONAL TESTS
# =====================================================================

def test_1_cli_help():
    """TEST 1: --help argument returns code 0 and usage details."""
    result = subprocess.run([sys.executable, "cli.py", "--help"], capture_output=True, text=True)
    assert result.returncode == 0
    assert "LogSentinel" in result.stdout
    assert "--sample-attack" in result.stdout
    assert "--export-json" in result.stdout


def test_2_sample_normal_scenario(temp_db):
    """TEST 2: normal sample scenario scan runs and produces 0 alerts."""
    normal_file = str(SAMPLE_LOG_DIR / "auth_normal.log")
    res = run_scan(log_path=normal_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 9
    assert res["alerts"] == 0


def test_3_sample_bruteforce_scenario(temp_db):
    """TEST 3: bruteforce sample scenario scan runs and produces expected alerts."""
    bf_file = str(SAMPLE_LOG_DIR / "auth_bruteforce.log")
    res = run_scan(log_path=bf_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 25
    assert res["alerts"] == 2


def test_4_sample_spray_scenario(temp_db):
    """TEST 4: spray sample scenario scan runs and produces expected alerts."""
    spray_file = str(SAMPLE_LOG_DIR / "auth_spray.log")
    res = run_scan(log_path=spray_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 9
    assert res["alerts"] == 2


def test_5_sample_sudo_scenario(temp_db):
    """TEST 5: sudo sample scenario scan runs and produces expected alerts."""
    sudo_file = str(SAMPLE_LOG_DIR / "auth_sudo_abuse.log")
    res = run_scan(log_path=sudo_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 5
    assert res["alerts"] == 2


def test_6_sample_mixed_scenario(temp_db):
    """TEST 6: mixed sample scenario scan runs and produces expected alerts."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    res = run_scan(log_path=mixed_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 29
    assert res["alerts"] == 5


def test_7_stats_command(temp_db):
    """TEST 7: show_stats() queries database and returns valid stats dict."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    run_scan(log_path=mixed_file, db_mgr=temp_db)
    stats = show_stats(db_mgr=temp_db)
    assert stats["total_events"] == 29
    assert stats["total_alerts"] == 5
    assert "severity_counts" in stats


def test_8_reset_command_safe(temp_db):
    """TEST 8: reset clears events and alerts from the database."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    run_scan(log_path=mixed_file, db_mgr=temp_db)
    assert len(temp_db.get_events()) > 0
    temp_db.clear_all()
    assert len(temp_db.get_events()) == 0
    assert len(temp_db.get_alerts()) == 0


def test_9_valid_custom_log_file(temp_db, tmp_path):
    """TEST 9: custom valid log file scans successfully."""
    custom_log = tmp_path / "custom.log"
    custom_log.write_text("Aug 23 12:00:00 server1 sshd[123]: Failed password for root from 192.168.1.55 port 22 ssh2\n")
    res = run_scan(log_path=str(custom_log), db_mgr=temp_db)
    assert res["success"] is True
    assert res["events"] == 1
    assert res["source_type"] == "CUSTOM_FILE"


def test_10_invalid_custom_log_file(temp_db):
    """TEST 10: non-existent custom log file triggers safe fallback to sample log."""
    missing_file = "/home/parth/LogSentinel/samples/missing_non_existent.log"
    res = run_scan(log_path=missing_file, db_mgr=temp_db)
    assert res["success"] is True
    assert res["source_type"] == "SAMPLE_LOG"


def test_11_invalid_sample_name():
    """TEST 11: invalid sample scenario name produces error code 2."""
    result = subprocess.run([sys.executable, "cli.py", "--sample-attack", "invalid_name"], capture_output=True, text=True)
    assert result.returncode == 2
    assert "invalid choice" in result.stderr or "invalid choice" in result.stdout


def test_12_json_export_validity(temp_db, tmp_path):
    """TEST 12: JSON export produces valid readable JSON."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    json_file = tmp_path / "output.json"
    res = run_scan(log_path=mixed_file, db_mgr=temp_db, export_json_path=str(json_file))
    assert res["success"] is True
    assert json_file.exists()

    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert "metrics" in data
    assert "alerts" in data
    assert len(data["alerts"]) == 5


def test_13_csv_export_validity(temp_db, tmp_path):
    """TEST 13: CSV export produces valid readable CSV with headers."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    csv_file = tmp_path / "output.csv"
    res = run_scan(log_path=mixed_file, db_mgr=temp_db, export_csv_path=str(csv_file))
    assert res["success"] is True
    assert csv_file.exists()

    with open(csv_file, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)
    assert len(rows) == 5
    assert "rule_id" in rows[0]
    assert "severity" in rows[0]


def test_14_exported_alert_fields(temp_db, tmp_path):
    """TEST 14: exported alerts contain all required fields."""
    bf_file = str(SAMPLE_LOG_DIR / "auth_bruteforce.log")
    json_file = tmp_path / "bf_out.json"
    run_scan(log_path=bf_file, db_mgr=temp_db, export_json_path=str(json_file))

    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    first_alert = data["alerts"][0]
    assert "rule_id" in first_alert
    assert "rule_name" in first_alert
    assert "severity" in first_alert
    assert "description" in first_alert
    assert "recommendation" in first_alert


def test_15_cli_preserves_detection_behavior(temp_db):
    """TEST 15: CLI run produces exact expected detections as engine."""
    mixed_file = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
    res = run_scan(log_path=mixed_file, db_mgr=temp_db)
    rule_ids = [a["rule_id"] for a in res["alert_list"]]
    assert "RULE_01" in rule_ids
    assert "RULE_02" in rule_ids
    assert "RULE_03" in rule_ids
    assert "RULE_04" in rule_ids
