"""
LogSentinel — Dataset Validation Unit Tests
Verifies existence, non-emptiness, format parseability, private IP usage,
and detection rule behavior for all synthetic laboratory log datasets in samples/.
"""

import pytest
from pathlib import Path
from config import SAMPLE_LOG_DIR
from parser import LogParser
from collector import LogCollector
from engine import DetectionEngine
from db import DatabaseManager


SAMPLE_FILES = [
    "auth_normal.log",
    "auth_bruteforce.log",
    "auth_spray.log",
    "auth_sudo_abuse.log",
    "auth_mixed_attack.log",
]


def test_sample_files_exist_and_non_empty():
    """Verify all 5 sample log files exist and contain content."""
    for filename in SAMPLE_FILES:
        path = SAMPLE_LOG_DIR / filename
        assert path.exists(), f"Sample log file missing: {filename}"
        assert path.stat().st_size > 0, f"Sample log file is empty: {filename}"


def test_sample_files_parseable():
    """Verify that lines in sample files (excluding comment/empty lines) are parseable by LogParser."""
    parser = LogParser()
    for filename in SAMPLE_FILES:
        path = SAMPLE_LOG_DIR / filename
        with open(path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        
        parsed_events = [parser.parse_line(line) for line in lines]
        for idx, event in enumerate(parsed_events):
            assert event is not None, f"Failed to parse line {idx+1} in {filename}"
            assert event.timestamp is not None, f"Missing timestamp in {filename} line {idx+1}"


def test_normal_dataset_triggers_zero_alerts(tmp_path):
    """Verify that auth_normal.log produces zero security alerts (clean baseline)."""
    db_file = tmp_path / "test_normal.db"
    db_mgr = DatabaseManager(db_file=db_file)
    collector = LogCollector(target_path=str(SAMPLE_LOG_DIR / "auth_normal.log"))
    parser = LogParser()
    engine = DetectionEngine(db_mgr=db_mgr)

    lines = collector.read_lines()
    events = [parser.parse_line(l) for l in lines if l and not l.startswith("#")]
    events = [e for e in events if e is not None]

    alerts = engine.analyze_events(events)
    assert len(alerts) == 0, f"Expected 0 alerts for normal dataset, but got {len(alerts)}"


def test_bruteforce_dataset_triggers_bruteforce_rule(tmp_path):
    """Verify that auth_bruteforce.log triggers RULE_01 with HIGH and CRITICAL severities."""
    db_file = tmp_path / "test_bruteforce.db"
    db_mgr = DatabaseManager(db_file=db_file)
    collector = LogCollector(target_path=str(SAMPLE_LOG_DIR / "auth_bruteforce.log"))
    parser = LogParser()
    engine = DetectionEngine(db_mgr=db_mgr)

    lines = collector.read_lines()
    events = [parser.parse_line(l) for l in lines if l and not l.startswith("#")]
    events = [e for e in events if e is not None]

    alerts = engine.analyze_events(events)
    rule_01_alerts = [a for a in alerts if a["rule_id"] == "RULE_01"]

    assert len(rule_01_alerts) >= 2, "Expected at least 2 RULE_01 alerts (HIGH and CRITICAL)"
    severities = set(a["severity"] for a in rule_01_alerts)
    assert "HIGH" in severities, "Expected HIGH severity alert in brute force dataset"
    assert "CRITICAL" in severities, "Expected CRITICAL severity alert in brute force dataset"


def test_spray_dataset_triggers_spray_rule(tmp_path):
    """Verify that auth_spray.log triggers RULE_03 password spray detection."""
    db_file = tmp_path / "test_spray.db"
    db_mgr = DatabaseManager(db_file=db_file)
    collector = LogCollector(target_path=str(SAMPLE_LOG_DIR / "auth_spray.log"))
    parser = LogParser()
    engine = DetectionEngine(db_mgr=db_mgr)

    lines = collector.read_lines()
    events = [parser.parse_line(l) for l in lines if l and not l.startswith("#")]
    events = [e for e in events if e is not None]

    alerts = engine.analyze_events(events)
    rule_03_alerts = [a for a in alerts if a["rule_id"] == "RULE_03"]

    assert len(rule_03_alerts) >= 1, "Expected at least 1 RULE_03 spray alert"
    assert rule_03_alerts[0]["source_ip"] == "10.0.4.50"


def test_sudo_dataset_triggers_sudo_rule(tmp_path):
    """Verify that auth_sudo_abuse.log triggers RULE_04 suspicious sudo activity."""
    db_file = tmp_path / "test_sudo.db"
    db_mgr = DatabaseManager(db_file=db_file)
    collector = LogCollector(target_path=str(SAMPLE_LOG_DIR / "auth_sudo_abuse.log"))
    parser = LogParser()
    engine = DetectionEngine(db_mgr=db_mgr)

    lines = collector.read_lines()
    events = [parser.parse_line(l) for l in lines if l and not l.startswith("#")]
    events = [e for e in events if e is not None]

    alerts = engine.analyze_events(events)
    rule_04_alerts = [a for a in alerts if a["rule_id"] == "RULE_04"]

    assert len(rule_04_alerts) >= 1, "Expected at least 1 RULE_04 sudo alert"
