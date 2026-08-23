"""
LogSentinel — SQLite Database Unit Tests
Comprehensive test suite verifying schema initialization, migrations, event/alert ingestion,
source_type persistence, recommendation defaults, alert fingerprint deduplication,
query filtering, statistics, and safe database resets.
"""

import pytest
from datetime import datetime, timedelta
from pathlib import Path
from db import DatabaseManager
from parser import ParsedEvent
from config import EVENT_AUTH_FAILURE, EVENT_AUTH_SUCCESS, SEVERITY_MEDIUM, SEVERITY_HIGH, SEVERITY_CRITICAL


@pytest.fixture
def db_mgr(tmp_path):
    db_file = tmp_path / "test_logsentinel.db"
    return DatabaseManager(db_file=db_file)


# TEST 1: Database initialization
def test_1_database_initialization(db_mgr):
    assert db_mgr.db_path.exists()
    assert db_mgr.db_path.stat().st_size > 0


# TEST 2: Required tables exist
def test_2_required_tables_exist(db_mgr):
    conn = db_mgr.get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = [row[0] for row in cursor.fetchall()]

    assert "events" in tables
    assert "alerts" in tables
    assert "system_metrics" in tables


# TEST 3: Required columns exist
def test_3_required_columns_exist(db_mgr):
    conn = db_mgr.get_connection()
    cursor = conn.cursor()

    cursor.execute("PRAGMA table_info(events);")
    events_cols = [row["name"] for row in cursor.fetchall()]
    assert "source_type" in events_cols
    assert "raw_line" in events_cols

    cursor.execute("PRAGMA table_info(alerts);")
    alerts_cols = [row["name"] for row in cursor.fetchall()]
    assert "recommendation" in alerts_cols
    assert "fingerprint" in alerts_cols
    assert "evidence_json" in alerts_cols


# TEST 4: Event insertion
def test_4_event_insertion(db_mgr):
    now = datetime.now()
    events = [
        ParsedEvent(
            timestamp=now,
            raw_timestamp="Aug 23 10:00:00",
            hostname="server-01",
            service="sshd",
            event_type=EVENT_AUTH_FAILURE,
            username="root",
            src_ip="192.168.1.100",
            src_port=4000,
            message="Failed password for root",
            raw_line="Aug 23 10:00:00 server-01 sshd: Failed password for root",
            source_type="CUSTOM_FILE",
        )
    ]
    inserted = db_mgr.insert_events(events)
    assert inserted == 1


# TEST 5: Event source_type persistence
def test_5_event_source_type_persistence(db_mgr):
    now = datetime.now()
    events = [
        ParsedEvent(
            timestamp=now,
            raw_timestamp="Aug 23 10:00:00",
            hostname="server-01",
            service="sshd",
            event_type=EVENT_AUTH_FAILURE,
            username="dev",
            src_ip="10.0.0.5",
            src_port=22,
            message="Failed password",
            raw_line="Aug 23 10:00:00 server-01 sshd: Failed password",
            source_type="SYSTEM_LOG",
        )
    ]
    db_mgr.insert_events(events)
    fetched = db_mgr.get_events(source_type="SYSTEM_LOG")

    assert len(fetched) == 1
    assert fetched[0]["source_type"] == "SYSTEM_LOG"


# TEST 6: Raw log/raw line persistence
def test_6_raw_line_persistence(db_mgr):
    raw_str = "Aug 23 10:00:00 server-01 sshd[100]: Failed password for root from 192.168.1.1 port 22"
    event = ParsedEvent(
        timestamp=datetime.now(),
        raw_timestamp="Aug 23 10:00:00",
        hostname="server-01",
        service="sshd",
        event_type=EVENT_AUTH_FAILURE,
        username="root",
        src_ip="192.168.1.1",
        src_port=22,
        message="Failed password",
        raw_line=raw_str,
    )
    db_mgr.insert_events([event])
    fetched = db_mgr.get_events()[0]
    assert fetched["raw_line"] == raw_str


# TEST 7: Alert insertion
def test_7_alert_insertion(db_mgr):
    now = datetime.now()
    alert_id = db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force Detection",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.50",
        target_user="admin",
        event_count=6,
        description="Detected SSH brute-force attack",
    )
    assert alert_id > 0


# TEST 8: Alert recommendation persistence
def test_8_alert_recommendation_persistence(db_mgr):
    now = datetime.now()
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.50",
        target_user="admin",
        event_count=6,
        description="SSH brute force",
        recommendation="Custom remediation step: Block IP 192.168.1.50",
    )
    alerts = db_mgr.get_alerts()
    assert len(alerts) == 1
    assert "Block IP 192.168.1.50" in alerts[0]["recommendation"]


# TEST 9: Alert evidence persistence
def test_9_alert_evidence_persistence(db_mgr):
    now = datetime.now()
    evidence_dict = {"failure_count": 12, "targeted_users": ["root", "admin"]}
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force",
        severity=SEVERITY_CRITICAL,
        source_ip="192.168.1.50",
        target_user="root",
        event_count=12,
        description="SSH brute force",
        evidence=evidence_dict,
    )
    alerts = db_mgr.get_alerts()
    assert len(alerts) == 1
    assert alerts[0]["evidence"]["failure_count"] == 12
    assert alerts[0]["evidence"]["targeted_users"] == ["root", "admin"]


# TEST 10: Alert fingerprint generation
def test_10_alert_fingerprint_generation(db_mgr):
    now = datetime(2026, 8, 23, 10, 15, 0)
    fp1 = db_mgr.compute_alert_fingerprint("RULE_01", "192.168.1.50", "root", now, {"attempts": 5})
    fp2 = db_mgr.compute_alert_fingerprint("RULE_01", "192.168.1.50", "root", now, {"attempts": 5})
    assert fp1 == fp2
    assert len(fp1) == 64  # SHA-256 hex string length


# TEST 11: Two identical alerts do not create duplicate records
def test_11_alert_deduplication(db_mgr):
    now = datetime(2026, 8, 23, 10, 15, 0)
    id1 = db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.50",
        target_user="root",
        event_count=5,
        description="Identical alert test",
        evidence={"count": 5},
    )
    id2 = db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.50",
        target_user="root",
        event_count=5,
        description="Identical alert test",
        evidence={"count": 5},
    )

    assert id1 == id2
    alerts = db_mgr.get_alerts()
    assert len(alerts) == 1


# TEST 12: Different alerts are not incorrectly deduplicated
def test_12_different_alerts_not_deduplicated(db_mgr):
    now = datetime(2026, 8, 23, 10, 15, 0)
    id1 = db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute-Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.50",
        target_user="root",
        event_count=5,
        description="Alert 1",
    )
    id2 = db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_03",
        rule_name="Password Spray",
        severity=SEVERITY_CRITICAL,
        source_ip="10.0.0.99",
        target_user="admin",
        event_count=5,
        description="Alert 2",
    )

    assert id1 != id2
    alerts = db_mgr.get_alerts()
    assert len(alerts) == 2


# TEST 13: Statistics calculation
def test_13_summary_statistics(db_mgr):
    now = datetime.now()
    event = ParsedEvent(
        timestamp=now,
        raw_timestamp="Aug 23 10:00:00",
        hostname="server-01",
        service="sshd",
        event_type=EVENT_AUTH_FAILURE,
        username="root",
        src_ip="192.168.1.100",
        src_port=22,
        message="Failed password",
        raw_line="raw line",
        source_type="SAMPLE_LOG",
    )
    db_mgr.insert_events([event])
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.100",
        target_user="root",
        event_count=5,
        description="Alert description",
    )

    stats = db_mgr.get_summary_stats()
    assert stats["total_events"] == 1
    assert stats["total_alerts"] == 1
    assert stats["severity_counts"]["HIGH"] == 1
    assert stats["rule_counts"]["RULE_01"] == 1
    assert stats["source_type_counts"]["SAMPLE_LOG"] == 1


# TEST 14: Severity filtering
def test_14_severity_filtering(db_mgr):
    now = datetime.now()
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.100",
        target_user="root",
        event_count=5,
        description="High severity alert",
    )
    db_mgr.insert_alert(
        timestamp=now + timedelta(seconds=10),
        rule_id="RULE_03",
        rule_name="Password Spray",
        severity=SEVERITY_CRITICAL,
        source_ip="10.0.0.99",
        target_user="admin",
        event_count=5,
        description="Critical severity alert",
    )

    high_alerts = db_mgr.get_alerts(severity="HIGH")
    assert len(high_alerts) == 1
    assert high_alerts[0]["severity"] == "HIGH"

    crit_alerts = db_mgr.get_alerts(severity="CRITICAL")
    assert len(crit_alerts) == 1
    assert crit_alerts[0]["severity"] == "CRITICAL"


# TEST 15: Rule filtering
def test_15_rule_filtering(db_mgr):
    now = datetime.now()
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.100",
        target_user="root",
        event_count=5,
        description="Rule 1 alert",
    )
    db_mgr.insert_alert(
        timestamp=now + timedelta(seconds=10),
        rule_id="RULE_04",
        rule_name="Suspicious Sudo",
        severity=SEVERITY_MEDIUM,
        source_ip=None,
        target_user="guest",
        event_count=1,
        description="Rule 4 alert",
    )

    rule4_alerts = db_mgr.get_alerts(rule_id="RULE_04")
    assert len(rule4_alerts) == 1
    assert rule4_alerts[0]["rule_id"] == "RULE_04"


# TEST 16: Source IP querying
def test_16_source_ip_querying(db_mgr):
    now = datetime.now()
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.200",
        target_user="root",
        event_count=5,
        description="IP query alert",
    )

    ip_alerts = db_mgr.get_alerts(source_ip="192.168.1.200")
    assert len(ip_alerts) == 1
    assert ip_alerts[0]["source_ip"] == "192.168.1.200"


# TEST 17: Database reset
def test_17_database_reset(db_mgr):
    now = datetime.now()
    db_mgr.insert_alert(
        timestamp=now,
        rule_id="RULE_01",
        rule_name="SSH Brute Force",
        severity=SEVERITY_HIGH,
        source_ip="192.168.1.100",
        target_user="root",
        event_count=5,
        description="Reset alert test",
    )
    assert len(db_mgr.get_alerts()) == 1

    db_mgr.clear_all()
    assert len(db_mgr.get_alerts()) == 0
    assert len(db_mgr.get_events()) == 0


# TEST 18: Database reset does not affect unrelated files
def test_18_database_reset_isolation(tmp_path):
    unrelated_file = tmp_path / "unrelated.txt"
    unrelated_file.write_text("Do not delete me")

    db_file = tmp_path / "test_reset.db"
    db_mgr = DatabaseManager(db_file=db_file)
    db_mgr.clear_all()

    assert unrelated_file.exists()
    assert unrelated_file.read_text() == "Do not delete me"


# TEST 19: Parameterized SQL security verification
def test_19_parameterized_sql_security(db_mgr):
    now = datetime.now()
    # SQL injection attempt string in username and search
    malicious_input = "admin'; DROP TABLE events; --"
    event = ParsedEvent(
        timestamp=now,
        raw_timestamp="Aug 23 10:00:00",
        hostname="server-01",
        service="sshd",
        event_type=EVENT_AUTH_FAILURE,
        username=malicious_input,
        src_ip="192.168.1.100",
        src_port=22,
        message="Failed password",
        raw_line="raw line",
        source_type="SAMPLE_LOG",
    )
    db_mgr.insert_events([event])
    results = db_mgr.get_events(search=malicious_input)

    assert len(results) == 1
    assert results[0]["username"] == malicious_input


# TEST 20: Existing database migration compatibility
def test_20_schema_migration_compatibility(tmp_path):
    db_file = tmp_path / "legacy.db"
    # Manually create legacy schema without source_type, recommendation, or fingerprint
    import sqlite3
    conn = sqlite3.connect(str(db_file))
    conn.execute("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            hostname TEXT,
            service TEXT NOT NULL,
            event_type TEXT NOT NULL,
            username TEXT,
            src_ip TEXT,
            src_port INTEGER,
            raw_line TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.execute("""
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME NOT NULL,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            source_ip TEXT,
            target_user TEXT,
            event_count INTEGER DEFAULT 1,
            description TEXT NOT NULL,
            evidence_json TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    conn.close()

    # Instantiating DatabaseManager against legacy.db should apply migrations seamlessly
    migrated_mgr = DatabaseManager(db_file=db_file)
    conn_migrated = migrated_mgr.get_connection()
    cursor = conn_migrated.cursor()

    cursor.execute("PRAGMA table_info(events);")
    events_cols = [row["name"] for row in cursor.fetchall()]
    assert "source_type" in events_cols

    cursor.execute("PRAGMA table_info(alerts);")
    alerts_cols = [row["name"] for row in cursor.fetchall()]
    assert "recommendation" in alerts_cols
    assert "fingerprint" in alerts_cols
