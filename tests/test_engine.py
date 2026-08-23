"""
LogSentinel — Threat Detection Engine Unit Tests
Comprehensive test suite verifying sliding window boundaries, rule thresholds,
sequence correlation (strict IP AND username AND time correlation), distinct account counting,
chronological sorting, alert severity, evidence structure, recommendations, and database deduplication.
"""

import pytest
from datetime import datetime, timedelta
from engine import DetectionEngine
from parser import ParsedEvent
from config import (
    EVENT_AUTH_SUCCESS,
    EVENT_AUTH_FAILURE,
    EVENT_INVALID_USER,
    EVENT_SUDO_FAILURE,
    EVENT_SUDO_EXEC,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)
from db import DatabaseManager


@pytest.fixture
def engine(tmp_path):
    db_file = tmp_path / "test_engine.db"
    db_mgr = DatabaseManager(db_file=db_file)
    return DetectionEngine(db_mgr=db_mgr)


def create_event(
    event_type: str,
    ts: datetime,
    username: str = "root",
    src_ip: str = "192.168.1.100",
    service: str = "sshd",
    src_port: int = 22,
) -> ParsedEvent:
    """Helper to generate ParsedEvent instances for testing."""
    return ParsedEvent(
        timestamp=ts,
        raw_timestamp=ts.strftime("%b %d %H:%M:%S"),
        hostname="test-server",
        service=service,
        event_type=event_type,
        username=username,
        src_ip=src_ip,
        src_port=src_port,
        message=f"{event_type} event for {username}",
        raw_line=f"{ts.strftime('%b %d %H:%M:%S')} test-server {service}: {event_type} for {username}",
        source_type="SAMPLE_LOG",
    )


# =====================================================================
# RULE 01 TESTS — SSH BRUTE FORCE
# =====================================================================

def test_rule01_below_threshold(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10)) for i in range(4)]
    alerts = engine.analyze_events(events)
    assert len(alerts) == 0


def test_rule01_high_threshold(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10)) for i in range(5)]
    alerts = engine.analyze_events(events)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE_01"
    assert alerts[0]["severity"] == SEVERITY_HIGH


def test_rule01_critical_threshold(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 5)) for i in range(15)]
    alerts = engine.analyze_events(events)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE_01"
    assert alerts[0]["severity"] == SEVERITY_CRITICAL


def test_rule01_outside_window(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=i * 15)) for i in range(5)]
    alerts = engine.analyze_events(events)
    r1_alerts = [a for a in alerts if a["rule_id"] == "RULE_01"]
    assert len(r1_alerts) == 0


def test_rule01_different_ips(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10), src_ip="192.168.1.10") for i in range(4)]
    events += [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10), src_ip="192.168.1.20") for i in range(4)]
    alerts = engine.analyze_events(events)
    r1_alerts = [a for a in alerts if a["rule_id"] == "RULE_01"]
    assert len(r1_alerts) == 0


# =====================================================================
# RULE 02 TESTS — SUCCESSFUL AUTH AFTER FAILURES
# =====================================================================

def test_rule02_test_a_valid_sequence(engine):
    """TEST A: Same IP (192.168.1.50) AND same user (userA) -> 3 fails + 1 success -> HIGH alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=4), username="userA", src_ip="192.168.1.50"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 1
    assert r2_alerts[0]["severity"] == SEVERITY_HIGH
    assert r2_alerts[0]["target_user"] == "userA"
    assert r2_alerts[0]["source_ip"] == "192.168.1.50"


def test_rule02_test_b_different_user(engine):
    """TEST B: Same IP (192.168.1.50) but 3 fails for userA and success for userB -> NO RULE_02 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=4), username="userB", src_ip="192.168.1.50"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 0


def test_rule02_test_c_different_ip(engine):
    """TEST C: Same user (userA) but 3 fails from IP X (10.0.0.1) and success from IP Y (10.0.0.2) -> NO RULE_02 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=4), username="userA", src_ip="10.0.0.2"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 0


def test_rule02_test_d_different_user_and_ip(engine):
    """TEST D: 3 fails for userA from IP X, success for userB from IP Y -> NO RULE_02 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="10.0.0.1"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=4), username="userB", src_ip="10.0.0.2"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 0


def test_rule02_test_e_success_before_failures(engine):
    """TEST E: Success happens BEFORE 3 failures -> NO RULE_02 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_SUCCESS, base_time, username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="192.168.1.50"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 0


def test_rule02_test_f_outside_window(engine):
    """TEST F: Failures at 10:00, success at 10:30 (30 mins > 15-minute correlation window) -> NO RULE_02 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time, username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=30), username="userA", src_ip="192.168.1.50"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 0


def test_rule02_test_g_exact_window_boundary(engine):
    """TEST G: Failures at 10:00:00, success at exactly 10:15:00 (exact 15-minute boundary) -> INCLUSIVE -> triggers HIGH alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time, username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50"),
        create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=15), username="userA", src_ip="192.168.1.50"),
    ]
    alerts = engine.analyze_events(events)
    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 1
    assert r2_alerts[0]["severity"] == SEVERITY_HIGH


# =====================================================================
# RULE 03 TESTS — MULTI-ACCOUNT PASSWORD SPRAY
# =====================================================================

def test_rule03_below_threshold(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=10), username="admin", src_ip="10.0.5.99"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=20), username="root", src_ip="10.0.5.99"),
    ]
    alerts = engine.analyze_events(events)
    r3_alerts = [a for a in alerts if a["rule_id"] == "RULE_03"]
    assert len(r3_alerts) == 0


def test_rule03_threshold_passed(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=10), username="admin", src_ip="10.0.5.99"),
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=20), username="root", src_ip="10.0.5.99"),
        create_event(EVENT_INVALID_USER, base_time + timedelta(seconds=30), username="guest", src_ip="10.0.5.99"),
    ]
    alerts = engine.analyze_events(events)
    r3_alerts = [a for a in alerts if a["rule_id"] == "RULE_03"]
    assert len(r3_alerts) == 1
    assert r3_alerts[0]["severity"] == SEVERITY_CRITICAL


def test_rule03_duplicate_usernames_not_spray(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10), username="admin", src_ip="10.0.5.99")
        for i in range(10)
    ]
    alerts = engine.analyze_events(events)
    r3_alerts = [a for a in alerts if a["rule_id"] == "RULE_03"]
    assert len(r3_alerts) == 0


# =====================================================================
# RULE 04 TESTS — SUSPICIOUS SUDO ACTIVITY
# =====================================================================

def test_rule04_one_failure_medium(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_SUDO_FAILURE, base_time, username="guest", service="sudo", src_ip=None)]
    alerts = engine.analyze_events(events)
    r4_alerts = [a for a in alerts if a["rule_id"] == "RULE_04"]
    assert len(r4_alerts) == 1
    assert r4_alerts[0]["severity"] == SEVERITY_MEDIUM


def test_rule04_three_failures_high(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [
        create_event(EVENT_SUDO_FAILURE, base_time + timedelta(minutes=i), username="guest", service="sudo", src_ip=None)
        for i in range(3)
    ]
    alerts = engine.analyze_events(events)
    r4_alerts = [a for a in alerts if a["rule_id"] == "RULE_04"]
    assert len(r4_alerts) == 1
    assert r4_alerts[0]["severity"] == SEVERITY_HIGH


def test_rule04_normal_sudo_exec_no_alert(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_SUDO_EXEC, base_time, username="parth", service="sudo", src_ip=None)]
    alerts = engine.analyze_events(events)
    r4_alerts = [a for a in alerts if a["rule_id"] == "RULE_04"]
    assert len(r4_alerts) == 0


# =====================================================================
# RULE 05 TESTS — AUTHENTICATION FAILURE SPIKE
# =====================================================================

def test_rule05_nineteen_failures_no_alert(engine):
    """19 failures within 5 minutes -> NO RULE_05 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i), src_ip=f"10.0.0.{i+1}") for i in range(19)]
    alerts = engine.analyze_events(events)
    r5_alerts = [a for a in alerts if a["rule_id"] == "RULE_05"]
    assert len(r5_alerts) == 0


def test_rule05_twenty_failures_no_alert(engine):
    """20 failures within 5 minutes -> NO RULE_05 alert (must be > 20)"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i), src_ip=f"10.0.0.{i+1}") for i in range(20)]
    alerts = engine.analyze_events(events)
    r5_alerts = [a for a in alerts if a["rule_id"] == "RULE_05"]
    assert len(r5_alerts) == 0


def test_rule05_twentyone_failures_spike_alert(engine):
    """21 failures within 5 minutes -> MEDIUM RULE_05 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i), src_ip=f"10.0.0.{i+1}") for i in range(21)]
    alerts = engine.analyze_events(events)
    r5_alerts = [a for a in alerts if a["rule_id"] == "RULE_05"]
    assert len(r5_alerts) == 1
    assert r5_alerts[0]["severity"] == SEVERITY_MEDIUM


def test_rule05_twentyone_failures_outside_window(engine):
    """21 failures spaced 1 minute apart over 21 minutes (> 5 minutes window) -> NO RULE_05 alert"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=i), src_ip=f"10.0.0.{i+1}") for i in range(21)]
    alerts = engine.analyze_events(events)
    r5_alerts = [a for a in alerts if a["rule_id"] == "RULE_05"]
    assert len(r5_alerts) == 0


def test_rule05_multiple_ips_allowed(engine):
    """System-wide spike allows failures from multiple distinct IPs"""
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i), src_ip=f"192.168.1.{(i%5)+1}") for i in range(21)]
    alerts = engine.analyze_events(events)
    r5_alerts = [a for a in alerts if a["rule_id"] == "RULE_05"]
    assert len(r5_alerts) == 1
    assert r5_alerts[0]["severity"] == SEVERITY_MEDIUM
    assert len(r5_alerts[0]["evidence"]["source_ips"]) == 5


# =====================================================================
# CHRONOLOGICAL SORTING & DEDUPLICATION TESTS
# =====================================================================

def test_chronological_sorting_resilience(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    ev1 = create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=1), username="userA", src_ip="192.168.1.50")
    ev2 = create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=2), username="userA", src_ip="192.168.1.50")
    ev3 = create_event(EVENT_AUTH_FAILURE, base_time + timedelta(minutes=3), username="userA", src_ip="192.168.1.50")
    ev4 = create_event(EVENT_AUTH_SUCCESS, base_time + timedelta(minutes=4), username="userA", src_ip="192.168.1.50")

    scrambled_events = [ev4, ev1, ev3, ev2]
    alerts = engine.analyze_events(scrambled_events)

    r2_alerts = [a for a in alerts if a["rule_id"] == "RULE_02"]
    assert len(r2_alerts) == 1
    assert r2_alerts[0]["target_user"] == "userA"


def test_repeated_scans_deduplication(engine):
    base_time = datetime(2026, 8, 23, 10, 0, 0)
    events = [create_event(EVENT_AUTH_FAILURE, base_time + timedelta(seconds=i * 10)) for i in range(5)]

    alerts_run1 = engine.analyze_events(events)
    assert len(alerts_run1) == 1

    alerts_run2 = engine.analyze_events(events)
    assert len(alerts_run2) == 1

    db_alerts = engine.db.get_alerts()
    assert len(db_alerts) == 1
