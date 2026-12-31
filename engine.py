"""
LogSentinel — Threat Detection Engine & Security Rules Module
Applies deterministic, rule-based detection algorithms to correlated security events,
calculates risk severity, structures evidence, and records security alerts in SQLite.
"""

import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from collections import Counter, defaultdict, deque

from config import (
    RULE_CONFIGS,
    EVENT_AUTH_SUCCESS,
    EVENT_AUTH_FAILURE,
    EVENT_INVALID_USER,
    EVENT_SUDO_FAILURE,
    EVENT_SUDO_EXEC,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)
from parser import ParsedEvent
from db import DatabaseManager

logger = logging.getLogger("LogSentinel.Engine")


def _window(events, start, duration):
    """Walk only as far as the end of this chronologically sorted window."""
    end = start + 1
    while end < len(events) and events[end].timestamp - events[start].timestamp <= duration:
        end += 1
    return events[start:end]


class DetectionEngine:
    """
    Deterministic sliding-window threat detection engine.
    Analyzes normalized ParsedEvent arrays against predefined security rules.
    """

    def __init__(self, db_mgr: Optional[DatabaseManager] = None):
        self.db = db_mgr or DatabaseManager()

    def analyze_events(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        Analyzes a sequence of ParsedEvents, evaluates rules, saves generated alerts to SQLite,
        and returns the list of generated alert dictionaries.
        """
        if not events:
            return []

        # Guarantee strict chronological event processing regardless of input array order
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        generated_alerts = []

        # Run detection rules sequentially
        generated_alerts.extend(self._rule_ssh_brute_force(sorted_events))
        generated_alerts.extend(self._rule_success_after_failures(sorted_events))
        generated_alerts.extend(self._rule_password_spray(sorted_events))
        generated_alerts.extend(self._rule_suspicious_sudo(sorted_events))
        generated_alerts.extend(self._rule_failure_spike(sorted_events))

        # Save generated alerts to database (utilizing fingerprint deduplication)
        saved_alerts = []
        default_run_id = events[0].run_id if events and hasattr(events[0], "run_id") else None
        default_source_name = events[0].source_name if events and hasattr(events[0], "source_name") else None

        for alert in generated_alerts:
            run_id = alert.get("run_id") or default_run_id
            source_name = alert.get("source_name") or default_source_name

            alert_id = self.db.insert_alert(
                timestamp=alert["timestamp"],
                rule_id=alert["rule_id"],
                rule_name=alert["rule_name"],
                severity=alert["severity"],
                source_ip=alert.get("source_ip"),
                target_user=alert.get("target_user"),
                event_count=alert["event_count"],
                description=alert["description"],
                evidence=alert.get("evidence"),
                recommendation=alert.get("recommendation"),
                source_name=source_name,
                run_id=run_id,
            )
            alert["id"] = alert_id
            alert["run_id"] = run_id
            alert["source_name"] = source_name
            saved_alerts.append(alert)

        logger.info(f"Detection Engine analysis completed: {len(saved_alerts)} alerts generated.")
        return saved_alerts


    def _rule_ssh_brute_force(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        RULE_01: SSH Brute-Force Detection
        Repeated failed SSH login attempts from same source IP within a 10-minute sliding window.
        - Threshold: >= 5 failures -> HIGH severity
        - Threshold: >= 15 failures -> CRITICAL severity
        - Event types counted: AUTH_FAILURE, INVALID_USER
        """
        config = RULE_CONFIGS["RULE_01_BRUTE_FORCE"]
        window = timedelta(minutes=config["window_minutes"])
        alerts = []

        # Group failed SSH events by source IP
        ip_failures = defaultdict(list)
        for ev in events:
            if ev.event_type in (EVENT_AUTH_FAILURE, EVENT_INVALID_USER) and ev.src_ip:
                ip_failures[ev.src_ip].append(ev)

        for ip, fail_events in ip_failures.items():
            if len(fail_events) < config["failure_threshold"]:
                continue

            n = len(fail_events)
            i = 0
            while i < n:
                window_events = _window(fail_events, i, window)
                count = len(window_events)
                if count >= config["failure_threshold"]:
                    severity = (
                        SEVERITY_CRITICAL
                        if count >= config["critical_threshold"]
                        else config["default_severity"]
                    )
                    targeted_users = sorted(list(set(e.username for e in window_events if e.username)))

                    alert = {
                        "timestamp": window_events[-1].timestamp,
                        "rule_id": config["rule_id"],
                        "rule_name": config["name"],
                        "severity": severity,
                        "source_ip": ip,
                        "target_user": ", ".join(targeted_users) if targeted_users else None,
                        "event_count": count,
                        "description": (
                            f"Detected SSH brute-force attack from IP {ip}. "
                            f"{count} authentication failures within a {config['window_minutes']}-minute window."
                        ),
                        "evidence": {
                            "source_ip": ip,
                            "failure_count": count,
                            "window_minutes": config["window_minutes"],
                            "targeted_users": targeted_users,
                            "start_time": window_events[0].timestamp.isoformat(),
                            "end_time": window_events[-1].timestamp.isoformat(),
                        },
                        "recommendation": (
                            "Investigate source IP, enforce SSH key-based authentication, "
                            "configure Fail2Ban or firewall rate-limiting, and audit target user accounts."
                        ),
                    }
                    alerts.append(alert)
                    i += count  # Advance past processed window
                else:
                    i += 1

        return alerts

    def _rule_success_after_failures(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        RULE_02: Successful Auth After Repeated Failures
        AUTH_SUCCESS for a user/IP preceded by >= 3 authentication failures within prior 15 minutes.
        - Severity: HIGH
        """
        config = RULE_CONFIGS["RULE_02_SUCCESS_AFTER_FAILURES"]
        window = timedelta(minutes=config["window_minutes"])
        alerts = []

        # A successful login ends its preceding streak. Keep only the matching
        # host, source and user, without rescanning the full input per success.
        failures = defaultdict(deque)
        for success in events:
            if not success.src_ip or not success.username:
                continue
            key = (success.hostname, success.src_ip, success.username)
            if success.event_type in (EVENT_AUTH_FAILURE, EVENT_INVALID_USER):
                failures[key].append(success)
                continue
            if success.event_type != EVENT_AUTH_SUCCESS:
                continue
            preceding_failures = failures.pop(key, deque())
            while preceding_failures and success.timestamp - preceding_failures[0].timestamp > window:
                preceding_failures.popleft()

            if len(preceding_failures) >= config["prior_failures_threshold"]:
                failure_timestamps = [f.timestamp.isoformat() for f in preceding_failures]
                alert = {
                    "timestamp": success.timestamp,
                    "rule_id": config["rule_id"],
                    "rule_name": config["name"],
                    "severity": config["default_severity"],
                    "source_ip": success.src_ip,
                    "target_user": success.username,
                    "event_count": len(preceding_failures) + 1,
                    "description": (
                        f"Successful authentication for user '{success.username}' from IP {success.src_ip} "
                        f"after {len(preceding_failures)} consecutive failed attempts in prior {config['window_minutes']} minutes."
                    ),
                    "evidence": {
                        "success_time": success.timestamp.isoformat(),
                        "username": success.username,
                        "source_ip": success.src_ip,
                        "prior_failures_count": len(preceding_failures),
                        "preceding_failure_timestamps": failure_timestamps,
                        "window_minutes": config["window_minutes"],
                    },
                    "recommendation": (
                        "HIGH PRIORITY: Audit target user account immediately for potential unauthorized access "
                        "or credential compromise following brute-force attempts. Review session history and command logs."
                    ),
                }
                alerts.append(alert)

        return alerts

    def _rule_password_spray(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        RULE_03: Multi-Account Password Spray
        Single source IP attempting logins against >= 3 DISTINCT usernames within a 10-minute window.
        - Severity: CRITICAL
        """
        config = RULE_CONFIGS["RULE_03_PASSWORD_SPRAY"]
        window = timedelta(minutes=config["window_minutes"])
        alerts = []

        # Group failed attempts by source IP
        ip_failures = defaultdict(list)
        for ev in events:
            if ev.event_type in (EVENT_AUTH_FAILURE, EVENT_INVALID_USER) and ev.src_ip and ev.username:
                ip_failures[ev.src_ip].append(ev)

        for ip, fail_events in ip_failures.items():
            n = len(fail_events)
            i = end = 0
            # Count names incrementally. A burst from a single account should
            # not trigger a quadratic scan of all remaining events.
            names = Counter()
            while i < n:
                while end < n and fail_events[end].timestamp - fail_events[i].timestamp <= window:
                    names[fail_events[end].username] += 1
                    end += 1
                if len(names) >= config["target_users_threshold"]:
                    distinct_users = sorted(names)
                    window_events = fail_events[i:end]
                    alert = {
                        "timestamp": window_events[-1].timestamp,
                        "rule_id": config["rule_id"],
                        "rule_name": config["name"],
                        "severity": config["default_severity"],
                        "source_ip": ip,
                        "target_user": ", ".join(distinct_users[:5]),
                        "event_count": len(window_events),
                        "description": (
                            f"Multi-account password spray attack detected from IP {ip}. "
                            f"Targeted {len(distinct_users)} distinct usernames within {config['window_minutes']} minutes."
                        ),
                        "evidence": {
                            "source_ip": ip,
                            "distinct_user_count": len(distinct_users),
                            "targeted_users": distinct_users,
                            "total_attempts": len(window_events),
                            "window_minutes": config["window_minutes"],
                        },
                        "recommendation": (
                            "Investigate source IP for multi-account credential stuffing / password spraying. "
                            "Enforce multi-factor authentication (MFA) across all accounts and force password resets."
                        ),
                    }
                    alerts.append(alert)
                    i = end
                    names.clear()
                else:
                    name = fail_events[i].username
                    names[name] -= 1
                    if names[name] == 0:
                        del names[name]
                    i += 1

        return alerts

    def _rule_suspicious_sudo(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        RULE_04: Suspicious Sudo Activity
        SUDO_FAILURE events (incorrect password / unauthorized user).
        - Threshold: 1-2 failures within 5 minutes -> MEDIUM severity
        - Threshold: >= 3 failures within 5 minutes -> HIGH severity
        - Note: SUDO_EXEC (normal successful sudo) does NOT trigger alerts by itself.
        """
        config = RULE_CONFIGS["RULE_04_SUSPICIOUS_SUDO"]
        window = timedelta(minutes=config["window_minutes"])
        alerts = []

        sudo_failures = [e for e in events if e.event_type == EVENT_SUDO_FAILURE]
        user_failures = defaultdict(list)
        for sf in sudo_failures:
            if sf.username:
                user_failures[sf.username].append(sf)

        for user, fail_events in user_failures.items():
            n = len(fail_events)
            i = 0
            while i < n:
                window_events = _window(fail_events, i, window)
                count = len(window_events)
                severity = (
                    SEVERITY_HIGH
                    if count >= config["failure_threshold_high"]
                    else config["default_severity"]
                )
                latest = window_events[-1]

                alert = {
                    "timestamp": latest.timestamp,
                    "rule_id": config["rule_id"],
                    "rule_name": config["name"],
                    "severity": severity,
                    "source_ip": None,
                    "target_user": user,
                    "event_count": count,
                    "description": (
                        f"Suspicious sudo activity for user '{user}': {count} failed sudo authentication/privilege attempt(s)."
                    ),
                    "evidence": {
                        "username": user,
                        "sudo_failure_count": count,
                        "window_minutes": config["window_minutes"],
                        "last_attempt_message": latest.message,
                    },
                    "recommendation": (
                        "Review sudoers policy and investigate privilege escalation attempts by the specified user. "
                        "Inspect terminal commands and user access permissions."
                    ),
                }
                alerts.append(alert)
                i += count

        return alerts

    def _rule_failure_spike(self, events: List[ParsedEvent]) -> List[Dict[str, Any]]:
        """
        RULE_05: Authentication Failure Spike
        Total authentication failures across all services/users exceeds threshold (> 20) within 5 minutes.
        - Event types counted: AUTH_FAILURE, INVALID_USER, SUDO_FAILURE
        - Severity: MEDIUM
        """
        config = RULE_CONFIGS["RULE_05_FAILURE_SPIKE"]
        window = timedelta(minutes=config["window_minutes"])
        alerts = []

        all_failures = [
            e
            for e in events
            if e.event_type in (EVENT_AUTH_FAILURE, EVENT_INVALID_USER, EVENT_SUDO_FAILURE)
        ]

        if len(all_failures) <= config["spike_threshold"]:
            return alerts

        n = len(all_failures)
        i = 0
        while i < n:
            window_events = _window(all_failures, i, window)
            if len(window_events) > config["spike_threshold"]:
                source_ips = sorted(list(set(e.src_ip for e in window_events if e.src_ip)))
                alert = {
                    "timestamp": window_events[-1].timestamp,
                    "rule_id": config["rule_id"],
                    "rule_name": config["name"],
                    "severity": config["default_severity"],
                    "source_ip": "SYSTEM_WIDE",
                    "target_user": "MULTIPLE",
                    "event_count": len(window_events),
                    "description": (
                        f"System-wide authentication failure spike detected! "
                        f"{len(window_events)} failure events within a {config['window_minutes']}-minute window."
                    ),
                    "evidence": {
                        "failure_count": len(window_events),
                        "window_minutes": config["window_minutes"],
                        "source_ips": source_ips,
                        "start_time": window_events[0].timestamp.isoformat(),
                        "end_time": window_events[-1].timestamp.isoformat(),
                    },
                    "recommendation": (
                        "Investigate system-wide authentication failure spike for potential distributed brute-force attack "
                        "or widespread system misconfiguration."
                    ),
                }
                alerts.append(alert)
                i += len(window_events)
            else:
                i += 1

        return alerts
