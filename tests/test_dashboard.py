"""
LogSentinel — Web Dashboard & REST API Unit and Integration Tests
Comprehensive test suite verifying dashboard routes, REST API endpoints, filter queries,
database metrics accuracy, empty state handling, error handling, and XSS safety.
"""

import os
import sys
import json
import pytest
from datetime import datetime
from pathlib import Path

# Ensure project root is on path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from dashboard.app import app
import dashboard.app as dashboard_module
from db import DatabaseManager
from parser import LogParser, ParsedEvent
from config import SAMPLE_LOG_DIR


@pytest.fixture
def test_client(tmp_path):
    """Fixture initializing Flask test client with an isolated SQLite database."""
    db_file = tmp_path / "dashboard_test.db"
    test_db = DatabaseManager(db_file=db_file)
    test_db.clear_all()

    # Monkeypatch dashboard module's database instance
    original_db = dashboard_module.db
    dashboard_module.db = test_db

    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client, test_db

    dashboard_module.db = original_db


# =====================================================================
# DASHBOARD ROUTE & API TESTS
# =====================================================================

def test_1_overview_page_200(test_client):
    """TEST 1: GET / returns 200 OK."""
    client, _ = test_client
    res = client.get("/")
    assert res.status_code == 200
    assert b"LogSentinel" in res.data
    assert b"Security Overview Dashboard" in res.data


def test_2_alerts_page_200(test_client):
    """TEST 2: GET /alerts returns 200 OK."""
    client, _ = test_client
    res = client.get("/alerts")
    assert res.status_code == 200
    assert b"Security Alerts Log" in res.data


def test_3_events_page_200(test_client):
    """TEST 3: GET /events returns 200 OK."""
    client, _ = test_client
    res = client.get("/events")
    assert res.status_code == 200
    assert b"Normalized Security Events" in res.data


def test_4_api_stats_json_structure(test_client):
    """TEST 4: GET /api/stats returns valid JSON structure."""
    client, _ = test_client
    res = client.get("/api/stats")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    data = json_data["data"]
    assert "total_events" in data
    assert "total_alerts" in data
    assert "severity_counts" in data
    assert "rule_counts" in data
    assert "log_source" in data


def test_5_api_alerts_json(test_client):
    """TEST 5: GET /api/alerts returns valid JSON array."""
    client, _ = test_client
    res = client.get("/api/alerts")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    assert isinstance(json_data["alerts"], list)


def test_6_api_events_json(test_client):
    """TEST 6: GET /api/events returns valid JSON array."""
    client, _ = test_client
    res = client.get("/api/events")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    assert isinstance(json_data["events"], list)


def test_7_statistics_reflect_database_data(test_client):
    """TEST 7: Statistics API accurately reflects database values."""
    client, db = test_client
    parser = LogParser()
    event = parser.parse_line("Aug 23 10:00:00 server1 sshd[100]: Failed password for admin from 192.168.1.100 port 22 ssh2")
    assert event is not None
    db.insert_events([event])
    db.insert_alert(
        timestamp=datetime.now(),
        rule_id="RULE_01",
        rule_name="SSH Brute-Force Detection",
        severity="HIGH",
        source_ip="192.168.1.100",
        target_user="admin",
        event_count=5,
        description="SSH brute force test alert",
    )

    res = client.get("/api/stats")
    data = res.get_json()["data"]
    assert data["total_events"] == 1
    assert data["total_alerts"] == 1
    assert data["severity_counts"]["HIGH"] == 1


def test_8_alert_response_required_fields(test_client):
    """TEST 8: Alert objects contain all required forensic fields."""
    client, db = test_client
    db.insert_alert(
        timestamp=datetime.now(),
        rule_id="RULE_03",
        rule_name="Multi-Account Password Spray",
        severity="CRITICAL",
        source_ip="10.0.0.5",
        target_user="user1, user2",
        event_count=4,
        description="Multi-account spray attack detected",
        evidence={"targeted_users": ["user1", "user2"], "attempts": 4},
        recommendation="Audit credentials and enforce MFA.",
    )

    res = client.get("/api/alerts")
    alerts = res.get_json()["alerts"]
    assert len(alerts) == 1
    a = alerts[0]
    assert "id" in a
    assert "timestamp" in a
    assert a["rule_id"] == "RULE_03"
    assert a["rule_name"] == "Multi-Account Password Spray"
    assert a["severity"] == "CRITICAL"
    assert a["source_ip"] == "10.0.0.5"
    assert a["target_user"] == "user1, user2"
    assert a["description"] == "Multi-account spray attack detected"
    assert "evidence" in a
    assert a["recommendation"] == "Audit credentials and enforce MFA."


def test_9_event_response_required_fields(test_client):
    """TEST 9: Event objects contain all required normalized fields."""
    client, db = test_client
    parser = LogParser()
    event = parser.parse_line("Aug 23 10:00:00 lab-server sshd[200]: Accepted password for root from 172.16.0.10 port 54321 ssh2", source_type="CUSTOM_FILE")
    assert event is not None
    db.insert_events([event])

    res = client.get("/api/events")
    events = res.get_json()["events"]
    assert len(events) == 1
    ev = events[0]
    assert "id" in ev
    assert "timestamp" in ev
    assert ev["hostname"] == "lab-server"
    assert ev["service"] == "sshd"
    assert ev["event_type"] == "AUTH_SUCCESS"
    assert ev["username"] == "root"
    assert ev["src_ip"] == "172.16.0.10"
    assert ev["src_port"] == 54321
    assert ev["source_type"] == "CUSTOM_FILE"
    assert "raw_line" in ev


def test_10_severity_filtering(test_client):
    """TEST 10: Severity filter returns only matching alerts."""
    client, db = test_client
    db.insert_alert(datetime.now(), "RULE_01", "Brute Force", "HIGH", "1.1.1.1", "admin", 5, "desc1")
    db.insert_alert(datetime.now(), "RULE_03", "Spray", "CRITICAL", "2.2.2.2", "root", 10, "desc2")

    res = client.get("/api/alerts?severity=CRITICAL")
    alerts = res.get_json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"


def test_11_rule_filtering(test_client):
    """TEST 11: Rule ID filter returns only matching alerts."""
    client, db = test_client
    db.insert_alert(datetime.now(), "RULE_01", "Brute Force", "HIGH", "1.1.1.1", "admin", 5, "desc1")
    db.insert_alert(datetime.now(), "RULE_04", "Sudo Abuse", "MEDIUM", "3.3.3.3", "user", 1, "desc2")

    res = client.get("/api/alerts?rule_id=RULE_04")
    alerts = res.get_json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "RULE_04"


def test_12_event_type_filtering(test_client):
    """TEST 12: Event type filter returns only matching events."""
    client, db = test_client
    parser = LogParser()
    ev1 = parser.parse_line("Aug 23 10:00:00 h1 sshd[1]: Failed password for u1 from 1.1.1.1 port 22 ssh2")
    ev2 = parser.parse_line("Aug 23 10:00:01 h1 sudo[2]: u2 : TTY=pts/0 ; USER=root ; COMMAND=/bin/cat")
    assert ev1 and ev2
    db.insert_events([ev1, ev2])

    res = client.get("/api/events?event_type=SUDO_EXEC")
    events = res.get_json()["events"]
    assert len(events) == 1
    assert events[0]["event_type"] == "SUDO_EXEC"


def test_13_source_ip_filtering(test_client):
    """TEST 13: Source IP filter returns matching alerts and events."""
    client, db = test_client
    db.insert_alert(datetime.now(), "RULE_01", "BF", "HIGH", "192.168.1.50", "u1", 5, "desc")
    db.insert_alert(datetime.now(), "RULE_01", "BF", "HIGH", "10.0.0.1", "u2", 5, "desc")

    res_alert = client.get("/api/alerts?src_ip=192.168.1.50")
    alerts = res_alert.get_json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "192.168.1.50"

    parser = LogParser()
    ev1 = parser.parse_line("Aug 23 10:00:00 h1 sshd[1]: Failed password for u1 from 192.168.1.50 port 22 ssh2")
    ev2 = parser.parse_line("Aug 23 10:00:01 h1 sshd[2]: Failed password for u2 from 10.0.0.1 port 22 ssh2")
    assert ev1 and ev2
    db.insert_events([ev1, ev2])

    res_event = client.get("/api/events?src_ip=192.168.1.50")
    events = res_event.get_json()["events"]
    assert len(events) == 1
    assert events[0]["src_ip"] == "192.168.1.50"


def test_14_empty_database_does_not_crash(test_client):
    """TEST 14: Empty database state returns 200 with valid empty data without crashing."""
    client, _ = test_client
    res_stats = client.get("/api/stats")
    assert res_stats.status_code == 200
    assert res_stats.get_json()["data"]["total_events"] == 0

    res_alerts = client.get("/api/alerts")
    assert res_alerts.status_code == 200
    assert len(res_alerts.get_json()["alerts"]) == 0

    res_events = client.get("/api/events")
    assert res_events.status_code == 200
    assert len(res_events.get_json()["events"]) == 0


def test_15_malformed_queries_graceful_handling(test_client):
    """TEST 15: Invalid query arguments return graceful JSON responses without 500 server stack traces."""
    client, _ = test_client
    res = client.get("/api/alerts?limit=invalid_number")
    assert res.status_code == 200
    json_data = res.get_json()
    assert json_data["status"] == "success"
    assert isinstance(json_data["alerts"], list)


def test_16_xss_safety_untrusted_log_content(test_client):
    """TEST 16: Malicious XSS payloads in log lines are rendered as harmless text in API and HTML."""
    client, db = test_client
    xss_payload = "<script>alert('XSS_ATTACK')</script>"
    xss_payload2 = "<img_src=x_onerror=alert(1)>"

    event = ParsedEvent(
        timestamp=datetime.now(),
        raw_timestamp="Aug 23 10:00:00",
        hostname="server-xss",
        service="sshd",
        event_type="AUTH_FAILURE",
        username=xss_payload,
        src_ip="192.168.1.99",
        src_port=22,
        message=f"Failed password for {xss_payload} from 192.168.1.99 port 22 ssh2",
        raw_line=f"Aug 23 10:00:00 server-xss sshd[100]: Failed password for {xss_payload} from 192.168.1.99 port 22 ssh2",
        source_type="CUSTOM_FILE"
    )
    db.insert_events([event])

    # 1. API Output Check
    res_api = client.get("/api/events")
    events = res_api.get_json()["events"]
    assert len(events) == 1
    assert events[0]["username"] == xss_payload

    # 2. HTML Output Check
    res_html = client.get("/events")
    assert res_html.status_code == 200
    # HTML must not execute unescaped script tag
    assert b"<script>alert('XSS_ATTACK')</script>" not in res_html.data
