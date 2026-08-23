"""
LogSentinel — Log Parser Unit Tests
Comprehensive test suite verifying normalized event parsing, metadata extraction,
source_type propagation, edge cases, and synthetic dataset parsing compatibility.
"""

import pytest
from datetime import datetime
from pathlib import Path
from parser import LogParser, ParsedEvent, DEFAULT_SOURCE_TYPE
from config import (
    EVENT_AUTH_SUCCESS,
    EVENT_AUTH_FAILURE,
    EVENT_INVALID_USER,
    EVENT_SUDO_FAILURE,
    EVENT_SUDO_EXEC,
    EVENT_UNKNOWN,
    SAMPLE_LOG_DIR,
)


@pytest.fixture
def parser():
    return LogParser()


# TEST 1: Successful SSH authentication
def test_1_parse_ssh_auth_success(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for parth from 192.168.1.50 port 52312 ssh2"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_AUTH_SUCCESS


# TEST 2: Failed SSH authentication
def test_2_parse_ssh_auth_failure(parser):
    line = "Aug 23 10:00:01 server-01 sshd[3001]: Failed password for root from 192.168.1.150 port 49152 ssh2"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_AUTH_FAILURE


# TEST 3: Invalid user authentication
def test_3_parse_ssh_invalid_user(parser):
    line = "Aug 23 11:15:40 server-01 sshd[4020]: Failed password for invalid user admin from 10.0.4.50 port 38108 ssh2"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_INVALID_USER
    assert event.username == "admin"


# TEST 4: Sudo authentication failure
def test_4_parse_sudo_failure(parser):
    line = "Aug 23 12:00:10 server-01 sudo[5001]: guest : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/bash"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_SUDO_FAILURE
    assert event.username == "guest"


# TEST 5: Sudo execution
def test_5_parse_sudo_exec(parser):
    line = "Aug 23 08:10:00 server-01 sudo[1530]: parth : TTY=pts/0 ; PWD=/home/parth ; USER=root ; COMMAND=/usr/bin/apt update"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_SUDO_EXEC
    assert event.username == "parth"


# TEST 6: Timestamp extraction
def test_6_timestamp_extraction(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for dev from 10.0.0.1 port 22"
    event = parser.parse_line(line)
    assert event is not None
    assert isinstance(event.timestamp, datetime)
    assert event.raw_timestamp == "Aug 23 08:05:12"


# TEST 7: Hostname extraction
def test_7_hostname_extraction(parser):
    line = "Aug 23 08:05:12 web-prod-02 sshd[1421]: Accepted password for dev from 10.0.0.1 port 22"
    event = parser.parse_line(line)
    assert event is not None
    assert event.hostname == "web-prod-02"


# TEST 8: Service extraction
def test_8_service_extraction(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for dev from 10.0.0.1 port 22"
    event = parser.parse_line(line)
    assert event is not None
    assert event.service == "sshd"


# TEST 9: Username extraction
def test_9_username_extraction(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for analyst_user from 10.0.0.1 port 22"
    event = parser.parse_line(line)
    assert event is not None
    assert event.username == "analyst_user"


# TEST 10: IPv4 extraction
def test_10_ipv4_extraction(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for dev from 172.16.10.25 port 52312 ssh2"
    event = parser.parse_line(line)
    assert event is not None
    assert event.src_ip == "172.16.10.25"


# TEST 11: Port extraction
def test_11_port_extraction(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for dev from 10.0.0.1 port 62100 ssh2"
    event = parser.parse_line(line)
    assert event is not None
    assert event.src_port == 62100


# TEST 12: Missing IP handling
def test_12_missing_ip_handling(parser):
    line = "Aug 23 12:00:10 server-01 sudo[5001]: guest : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/guest ; USER=root ; COMMAND=/bin/bash"
    event = parser.parse_line(line)
    assert event is not None
    assert event.src_ip is None


# TEST 13: Missing port handling
def test_13_missing_port_handling(parser):
    line = "Aug 23 11:15:40 server-01 sshd[4020]: Invalid user admin from 10.0.4.50"
    event = parser.parse_line(line)
    assert event is not None
    assert event.src_port is None


# TEST 14: Source type propagation
def test_14_source_type_propagation(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for parth from 192.168.1.50 port 52312 ssh2"
    event_sys = parser.parse_line(line, source_type="SYSTEM_LOG")
    assert event_sys.source_type == "SYSTEM_LOG"

    event_cust = parser.parse_line(line, source_type="CUSTOM_FILE")
    assert event_cust.source_type == "CUSTOM_FILE"

    event_dict = event_sys.to_dict()
    assert event_dict["source_type"] == "SYSTEM_LOG"


# TEST 15: Empty line handling
def test_15_empty_line_handling(parser):
    assert parser.parse_line("") is None
    assert parser.parse_line("   \n") is None
    assert parser.parse_line("# Comment line") is None


# TEST 16: Malformed line handling
def test_16_malformed_line_handling(parser):
    line = "Random string without syslog header"
    assert parser.parse_line(line) is None


# TEST 17: Unknown service handling
def test_17_unknown_service_handling(parser):
    line = "Aug 23 08:00:01 server-01 unknown-daemon[999]: System background health check completed"
    event = parser.parse_line(line)
    assert event is not None
    assert event.event_type == EVENT_UNKNOWN
    assert event.service == "unknown-daemon"


# TEST 18: Special/valid username characters
def test_18_special_username_characters(parser):
    line = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for service-account_01 from 10.0.0.1 port 22"
    event = parser.parse_line(line)
    assert event is not None
    assert event.username == "service-account_01"


# TEST 19: Raw log preservation
def test_19_raw_log_preservation(parser):
    raw = "Aug 23 08:05:12 server-01 sshd[1421]: Accepted password for parth from 192.168.1.50 port 52312 ssh2"
    event = parser.parse_line(raw)
    assert event is not None
    assert event.raw_line == raw


# TEST 20: All 5 synthetic sample datasets parse correctly
def test_20_all_sample_datasets_parseable(parser):
    sample_files = [
        ("auth_normal.log", EVENT_AUTH_SUCCESS),
        ("auth_bruteforce.log", EVENT_AUTH_FAILURE),
        ("auth_spray.log", EVENT_INVALID_USER),
        ("auth_sudo_abuse.log", EVENT_SUDO_FAILURE),
        ("auth_mixed_attack.log", None),
    ]

    for filename, expected_event_type in sample_files:
        path = SAMPLE_LOG_DIR / filename
        with open(path, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]

        events = parser.parse_lines(lines, source_type="SAMPLE_LOG")
        assert len(events) == len(lines), f"Failed to parse all lines in {filename}"
        for e in events:
            assert e.source_type == "SAMPLE_LOG"

        if expected_event_type:
            event_types = [e.event_type for e in events]
            assert expected_event_type in event_types, f"Expected {expected_event_type} in {filename}"
