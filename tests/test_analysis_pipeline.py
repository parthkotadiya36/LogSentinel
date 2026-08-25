"""
End-to-End Analysis Pipeline Tests for LogSentinel.
Validates log ingestion, event parsing, metrics calculation, and rule detection
across Built-in Samples, LogHub Public OpenSSH Dataset, and Custom Uploaded Files.
"""

import pytest
from pathlib import Path
from collector import LogCollector
from parser import LogParser
from db import DatabaseManager
from engine import DetectionEngine
from config import SAMPLE_LOG_DIR, PUBLIC_DATASET_DIR, SOURCE_TYPE_SAMPLE, SOURCE_TYPE_PUBLIC, SOURCE_TYPE_CUSTOM


@pytest.fixture
def temp_db(tmp_path):
    db_file = tmp_path / "test_pipeline.db"
    db = DatabaseManager(db_file=str(db_file))
    yield db




def test_pipeline_sample_log(temp_db):
    sample_file = SAMPLE_LOG_DIR / "auth_bruteforce.log"
    assert sample_file.exists()

    collector = LogCollector(target_path=str(sample_file), source_type=SOURCE_TYPE_SAMPLE)
    info = collector.get_source_info()
    assert info["source_type"] == SOURCE_TYPE_SAMPLE

    lines = list(collector.stream_lines())
    assert len(lines) > 0

    parser = LogParser()
    events, stats = parser.parse_lines_with_stats(lines, source_type=SOURCE_TYPE_SAMPLE)
    assert len(events) > 0
    assert stats["unparsed_lines"] == 0

    temp_db.insert_events(events)
    engine = DetectionEngine(db_mgr=temp_db)
    alerts = engine.analyze_events(events)
    assert len(alerts) > 0

    # Ensure RULE_01 (Brute force) or RULE_02 triggered
    rule_ids = {a["rule_id"] for a in alerts}
    assert "RULE_01" in rule_ids or "RULE_02" in rule_ids

    temp_db.record_metrics(
        lines_processed=len(lines),
        events_parsed=len(events),
        alerts_generated=len(alerts),
        log_source=info["path"],
        source_type=SOURCE_TYPE_SAMPLE,
        unparsed_lines=stats["unparsed_lines"],
    )

    db_stats = temp_db.get_summary_stats()
    assert db_stats["total_events"] == len(events)
    assert db_stats["total_alerts"] == len(alerts)


def test_pipeline_public_dataset(temp_db):
    public_file = PUBLIC_DATASET_DIR / "openssh_sample.log"
    assert public_file.exists()

    collector = LogCollector(target_path=str(public_file), source_type=SOURCE_TYPE_PUBLIC)
    info = collector.get_source_info()
    assert info["source_type"] == SOURCE_TYPE_PUBLIC

    lines = list(collector.stream_lines())
    assert len(lines) > 0

    parser = LogParser()
    events, stats = parser.parse_lines_with_stats(lines, source_type=SOURCE_TYPE_PUBLIC)
    assert len(events) > 0

    temp_db.insert_events(events)
    engine = DetectionEngine(db_mgr=temp_db)
    alerts = engine.analyze_events(events)

    temp_db.record_metrics(
        lines_processed=len(lines),
        events_parsed=len(events),
        alerts_generated=len(alerts),
        log_source=info["path"],
        source_type=SOURCE_TYPE_PUBLIC,
        unparsed_lines=stats["unparsed_lines"],
    )


    db_stats = temp_db.get_summary_stats()
    assert db_stats["total_events"] == len(events)
    assert db_stats["total_lines_read"] == len(lines)


def test_pipeline_custom_file(temp_db, tmp_path):
    custom_log = tmp_path / "custom_audit.log"
    custom_log.write_text(
        "Jan 15 14:00:00 bastion sshd[222]: Failed password for root from 10.0.0.50 port 5555 ssh2\n"
        "Jan 15 14:01:00 bastion sshd[223]: Failed password for root from 10.0.0.50 port 5556 ssh2\n"
        "Jan 15 14:02:00 bastion sshd[224]: Failed password for root from 10.0.0.50 port 5557 ssh2\n"
        "Jan 15 14:03:00 bastion sshd[225]: Failed password for root from 10.0.0.50 port 5558 ssh2\n"
        "Jan 15 14:04:00 bastion sshd[226]: Failed password for root from 10.0.0.50 port 5559 ssh2\n"
    )

    collector = LogCollector(target_path=str(custom_log), source_type=SOURCE_TYPE_CUSTOM)
    info = collector.get_source_info()
    assert info["source_type"] == SOURCE_TYPE_CUSTOM

    lines = list(collector.stream_lines())
    assert len(lines) == 5

    parser = LogParser()
    events, stats = parser.parse_lines_with_stats(lines, source_type=SOURCE_TYPE_CUSTOM)
    assert len(events) == 5
    assert stats["event_type_counts"]["AUTH_FAILURE"] == 5

    temp_db.insert_events(events)
    engine = DetectionEngine(db_mgr=temp_db)
    alerts = engine.analyze_events(events)

    # 5 failures from same IP within window -> RULE_01 HIGH alert
    assert len(alerts) >= 1
    assert alerts[0]["rule_id"] == "RULE_01"
    assert alerts[0]["severity"] == "HIGH"
