"""
LogSentinel — Log Parser Module
Parses standard Linux authentication log lines into normalized security event objects.
Supports modular, format-aware sub-parsers with high-accuracy Linux log recognition.
"""

import re
import logging
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple

from config import (
    EVENT_AUTH_SUCCESS,
    EVENT_AUTH_FAILURE,
    EVENT_INVALID_USER,
    EVENT_SUDO_FAILURE,
    EVENT_SUDO_EXEC,
    EVENT_SESSION_OPEN,
    EVENT_SESSION_CLOSE,
    EVENT_CRON_EXEC,
    EVENT_SYSTEM_EVENT,
    EVENT_PROCESS_EVENT,
    EVENT_SERVICE_EVENT,
    EVENT_SYSTEM_UNKNOWN,
    EVENT_UNKNOWN,
    MIN_SUPPORTED_COVERAGE_PCT,
)

logger = logging.getLogger("LogSentinel.Parser")

# Default source type if caller does not supply one
DEFAULT_SOURCE_TYPE = "SAMPLE_LOG"

# IPv4 / IPv6 helper regex
IPV4_REGEX = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")


@dataclass
class ParsedEvent:
    """
    Normalized Security Event Representation.
    Represents structured security metadata extracted from raw log lines.
    """
    timestamp: datetime
    raw_timestamp: str
    hostname: str
    service: str
    event_type: str
    username: Optional[str]
    src_ip: Optional[str]
    src_port: Optional[int]
    message: str
    raw_line: str
    source_type: str = DEFAULT_SOURCE_TYPE
    line_number: Optional[int] = None
    source_name: Optional[str] = None
    run_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Converts ParsedEvent instance to a dictionary representation."""
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


class BaseSubParser:
    """Abstract base class for format-aware log sub-parsers."""

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        """
        Parses service and message body.
        Returns Tuple of (event_type, username, src_ip, src_port) or None if not handled.
        """
        raise NotImplementedError


def _port(value):
    if not value or len(value) > 5:
        return None
    number = int(value)
    return number if 0 <= number <= 65535 else None


class OpenSSHSubParser(BaseSubParser):
    """Sub-parser for OpenSSH server logs."""

    ACCEPTED_REGEX = re.compile(
        r"Accepted (?:password|publickey|keyboard-interactive) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )
    FAILED_REGEX = re.compile(
        r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )
    INVALID_USER_REGEX = re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"
    )
    SSH_DISCONNECT_REGEX = re.compile(
        r"(?:Connection closed by|Received disconnect from)\s+(?:invalid user\s+)?(?P<user>\S+\s+)?(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
    )

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        if "sshd" not in service.lower():
            return None

        # Check Accepted
        m = self.ACCEPTED_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_AUTH_SUCCESS, g.get("user"), g.get("ip"), _port(g.get("port")))

        # Check Failed
        m = self.FAILED_REGEX.search(message)
        if m:
            g = m.groupdict()
            ev_type = EVENT_INVALID_USER if g.get("invalid") else EVENT_AUTH_FAILURE
            return (ev_type, g.get("user"), g.get("ip"), _port(g.get("port")))

        # Check Explicit Invalid User
        m = self.INVALID_USER_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_INVALID_USER, g.get("user"), g.get("ip"), None)

        # Check Disconnect / Close
        m = self.SSH_DISCONNECT_REGEX.search(message)
        if m:
            g = m.groupdict()
            ip_val = g.get("ip", "")
            ip = ip_val if IPV4_REGEX.match(ip_val) else None
            user_val = g.get("user", "")
            user = user_val.strip() if user_val else None
            port = _port(g.get("port")) if g.get("port") else None
            return (EVENT_SESSION_CLOSE, user, ip, port)

        return None


class PamUnixSubParser(BaseSubParser):
    """Sub-parser for PAM unix authentication and session logs (sshd, su, login, etc.)."""

    PAM_FAIL_REGEX = re.compile(
        r"authentication failure;\s*logname=\S*\s*uid=\d*\s*euid=\d*\s*tty=\S*\s*ruser=\S*\s*rhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?"
    )
    PAM_CHECK_PASS_REGEX = re.compile(
        r"check pass;\s*user unknown"
    )
    SESSION_OPEN_REGEX = re.compile(
        r"session opened for user (?P<user>\S+)(?: by \(uid=\d+\))?"
    )
    SESSION_CLOSE_REGEX = re.compile(
        r"session closed for user (?P<user>\S+)"
    )

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        if "pam_unix" not in service.lower() and "pam" not in message.lower() and "check pass" not in message.lower():
            if not self.SESSION_OPEN_REGEX.search(message) and not self.SESSION_CLOSE_REGEX.search(message):
                return None

        m = self.PAM_FAIL_REGEX.search(message)
        if m:
            g = m.groupdict()
            ip_val = g.get("ip", "").strip()
            ip = ip_val if ip_val and IPV4_REGEX.search(ip_val) else None
            return (EVENT_AUTH_FAILURE, g.get("user"), ip, None)

        if self.PAM_CHECK_PASS_REGEX.search(message):
            return (EVENT_INVALID_USER, None, None, None)

        m = self.SESSION_OPEN_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_SESSION_OPEN, g.get("user"), None, None)

        m = self.SESSION_CLOSE_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_SESSION_CLOSE, g.get("user"), None, None)

        return None


class SudoSubParser(BaseSubParser):
    """Sub-parser for sudo command failures and execution logs."""

    SUDO_FAIL_REGEX = re.compile(
        r"(?P<user>\S+)\s*:\s*(?:(?P<count>\d+)\s+incorrect password attempts?|user NOT in sudoers|pam_unix\(sudo:auth\): authentication failure)"
    )
    SUDO_EXEC_REGEX = re.compile(
        r"(?P<user>\S+)\s*:\s*TTY=.*?USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.*)"
    )

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        if "sudo" not in service.lower() and "sudo" not in message.lower():
            return None

        m = self.SUDO_FAIL_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_SUDO_FAILURE, g.get("user"), None, None)

        m = self.SUDO_EXEC_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_SUDO_EXEC, g.get("user"), None, None)

        return None


class CronSubParser(BaseSubParser):
    """Sub-parser for cron / CRON execution logs."""

    CRON_CMD_REGEX = re.compile(r"\((?P<user>\S+)\) CMD \((?P<cmd>.*)\)")

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        if "cron" not in service.lower() and "cron" not in message.lower():
            return None

        m = self.CRON_CMD_REGEX.search(message)
        if m:
            g = m.groupdict()
            return (EVENT_CRON_EXEC, g.get("user"), None, None)

        return None


class SystemdPamSessionParser(BaseSubParser):
    """Sub-parser for systemd-logind and login session lifecycle events."""

    SYSTEMD_OPEN_REGEX = re.compile(r"(?:Created slice|Started Session|New session|User \S+ logged in)")
    SYSTEMD_CLOSE_REGEX = re.compile(r"(?:Removed slice|Stopped Session|Session \S+ logged out)")

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        if "systemd" not in service.lower() and "login" not in service.lower():
            return None

        if self.SYSTEMD_OPEN_REGEX.search(message):
            user_m = re.search(r"of user (?P<user>\S+)", message)
            user = user_m.group("user") if user_m else None
            return (EVENT_SESSION_OPEN, user, None, None)

        if self.SYSTEMD_CLOSE_REGEX.search(message):
            user_m = re.search(r"of user (?P<user>\S+)", message)
            user = user_m.group("user") if user_m else None
            return (EVENT_SESSION_CLOSE, user, None, None)

        return None


class DaemonSubParser(BaseSubParser):
    """Sub-parser for common Linux daemons (ftpd, klogind, logrotate, cups, syslogd, etc.)."""

    FTP_CONN_REGEX = re.compile(r"connection from (?P<ip>\S+)(?:\s*\((?P<host>[^\)]*)\))?")
    FTP_TIMEOUT_REGEX = re.compile(r"User (?P<user>\S+) timed out")
    KLOGIND_FAIL_REGEX = re.compile(r"(?:Authentication failed|Kerberos authentication failed)")

    KNOWN_DAEMONS = {
        "ftpd", "klogind", "logrotate", "cups", "syslogd", "syslog",
        "udev", "kernel", "named", "gdm", "gpm", "snmpd", "xinetd",
        "network", "bluetooth", "-- root", "gdm-binary"
    }

    def parse(self, service: str, message: str) -> Optional[Tuple[str, Optional[str], Optional[str], Optional[int]]]:
        svc_lower = service.lower()
        if not any(d in svc_lower for d in self.KNOWN_DAEMONS):
            return None

        # Kerberos login daemon
        if self.KLOGIND_FAIL_REGEX.search(message):
            ip_m = IPV4_REGEX.search(message)
            ip = ip_m.group(0) if ip_m else None
            return (EVENT_AUTH_FAILURE, None, ip, None)

        # FTP daemon
        m = self.FTP_CONN_REGEX.search(message)
        if m:
            g = m.groupdict()
            ip_val = g.get("ip", "")
            ip = ip_val if IPV4_REGEX.match(ip_val) else None
            return (EVENT_SERVICE_EVENT, None, ip, None)

        if self.FTP_TIMEOUT_REGEX.search(message):
            g = self.FTP_TIMEOUT_REGEX.search(message).groupdict()
            return (EVENT_SESSION_CLOSE, g.get("user"), None, None)

        # Process vs Service vs System
        ip_m = IPV4_REGEX.search(message)
        ip = ip_m.group(0) if ip_m else None
        ev_type = EVENT_PROCESS_EVENT if "logrotate" in svc_lower else EVENT_SERVICE_EVENT
        return (ev_type, None, ip, None)


class LogParser:
    """Format-aware parser for normalizing Linux auth syslog lines into structured event objects."""

    # Header regex matching syslog timestamp, hostname, service, and message body
    HEADER_REGEX = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
        r"(?P<hostname>\S+)\s+"
        r"(?P<service>[^:]+):\s+"
        r"(?P<message>.*)$"
    )

    def __init__(self):
        # Register format-aware sub-parsers in priority order
        self.sub_parsers: List[BaseSubParser] = [
            OpenSSHSubParser(),
            PamUnixSubParser(),
            SudoSubParser(),
            CronSubParser(),
            SystemdPamSessionParser(),
            DaemonSubParser(),
        ]

    @staticmethod
    def parse_timestamp(ts_str: str) -> datetime:
        """Parses syslog timestamp string into datetime object."""
        now = datetime.now()
        cleaned_str = " ".join(ts_str.split())  # Normalize multiple spaces in dates e.g. "Aug  3" -> "Aug 3"

        # 1. Classical Syslog: "Aug 23 10:15:30" or "Aug  3 10:15:30" -> Prepend current year
        try:
            ts_with_year = f"{now.year} {cleaned_str}"
            return datetime.strptime(ts_with_year, "%Y %b %d %H:%M:%S")
        except ValueError:
            pass

        # 2. ISO-8601: "2026-08-23T10:15:30.123456+00:00" or "Z"
        try:
            iso_str = ts_str.replace("Z", "+00:00")
            parsed = datetime.fromisoformat(iso_str)
            # Keep mixed timestamp formats sortable. Bare syslog times are assumed UTC.
            if parsed.tzinfo is not None:
                return parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            pass

        logger.warning(f"Could not parse timestamp '{ts_str}'. Falling back to current time.")
        return now

    def parse_line(
        self,
        line: str,
        source_type: str = DEFAULT_SOURCE_TYPE,
        line_number: Optional[int] = None,
        source_name: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Optional[ParsedEvent]:
        """
        Parses a single raw log line into a normalized ParsedEvent.
        Returns None if the line is empty, comment, or unparseable.
        """
        if not line or not line.strip() or line.strip().startswith("#"):
            return None

        header_match = self.HEADER_REGEX.match(line.strip())
        if not header_match:
            return None

        groups = header_match.groupdict()
        raw_ts = groups["timestamp"]
        timestamp = self.parse_timestamp(raw_ts)
        hostname = groups["hostname"]
        raw_service = groups["service"]
        message = groups["message"]

        # Clean service name (e.g. "sshd[1421]" -> "sshd")
        clean_service = re.sub(r"\[\d+\]$", "", raw_service).strip()

        event_type = EVENT_SYSTEM_EVENT
        username = None
        src_ip = None
        src_port = None

        # Execute sub-parsers
        parsed_result = None
        for sub_parser in self.sub_parsers:
            parsed_result = sub_parser.parse(raw_service, message)
            if parsed_result is not None:
                break

        if parsed_result is not None:
            event_type, username, src_ip, src_port = parsed_result
        else:
            # Generic Linux Event Fallback
            ip_m = IPV4_REGEX.search(message)
            if ip_m:
                src_ip = ip_m.group(0)
            if clean_service in ("systemd", "kernel", "syslog", "rsyslog", "CRON", "cron", "sudo", "sshd"):
                event_type = EVENT_SYSTEM_EVENT
            else:
                event_type = EVENT_UNKNOWN

        return ParsedEvent(
            timestamp=timestamp,
            raw_timestamp=raw_ts,
            hostname=hostname,
            service=clean_service,
            event_type=event_type,
            username=username,
            src_ip=src_ip,
            src_port=src_port,
            message=message,
            raw_line=line,
            source_type=source_type,
            line_number=line_number,
            source_name=source_name,
            run_id=run_id,
        )


    def parse_lines(self, lines: List[str], source_type: str = DEFAULT_SOURCE_TYPE) -> List[ParsedEvent]:
        """Convenience method to parse a list of raw log lines into normalized events."""
        events, _ = self.parse_lines_with_stats(lines, source_type=source_type)
        return events

    def parse_lines_with_stats(
        self,
        lines: List[str],
        source_type: str = DEFAULT_SOURCE_TYPE,
        source_name: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> Tuple[List[ParsedEvent], Dict[str, Any]]:
        """
        Parses raw log lines into normalized events while tracking parse metrics
        (total lines, parsed count, unparsed count, skipped count, coverage %, and event breakdown).
        Enforces strict mathematical accounting: total_nonempty_lines = parsed + unparsed + skipped.
        """
        events = []
        unparsed_count = 0
        skipped_count = 0
        total_nonempty_lines = 0

        event_types = {
            EVENT_AUTH_SUCCESS: 0,
            EVENT_AUTH_FAILURE: 0,
            EVENT_INVALID_USER: 0,
            EVENT_SUDO_FAILURE: 0,
            EVENT_SUDO_EXEC: 0,
            EVENT_SESSION_OPEN: 0,
            EVENT_SESSION_CLOSE: 0,
            EVENT_CRON_EXEC: 0,
            EVENT_SYSTEM_EVENT: 0,
            EVENT_PROCESS_EVENT: 0,
            EVENT_SERVICE_EVENT: 0,
            EVENT_SYSTEM_UNKNOWN: 0,
            EVENT_UNKNOWN: 0,
        }

        for idx, line in enumerate(lines, start=1):
            if not line or not line.strip():
                continue
            
            # Intentionally skipped lines e.g. comment headers
            if line.strip().startswith("#"):
                skipped_count += 1
                total_nonempty_lines += 1
                continue

            total_nonempty_lines += 1
            event = self.parse_line(
                line,
                source_type=source_type,
                line_number=idx,
                source_name=source_name,
                run_id=run_id,
            )

            if event:
                events.append(event)
                event_types[event.event_type] = event_types.get(event.event_type, 0) + 1
            else:
                unparsed_count += 1

        effective_lines = total_nonempty_lines - skipped_count
        coverage_pct = (len(events) / effective_lines * 100.0) if effective_lines > 0 else 100.0

        # Mathematical accounting sanity check
        assert len(events) + unparsed_count + skipped_count == total_nonempty_lines, (
            "Accounting mismatch: parsed + unparsed + skipped != total_nonempty_lines"
        )

        stats = {
            "total_lines": len(lines),
            "total_nonempty_lines": total_nonempty_lines,
            "parsed_count": len(events),
            "unparsed_count": unparsed_count,
            "unparsed_lines": unparsed_count,
            "skipped_count": skipped_count,
            "coverage_pct": round(coverage_pct, 2),
            "is_supported_format": (coverage_pct >= MIN_SUPPORTED_COVERAGE_PCT),
            "event_types": event_types,
            "event_type_counts": event_types,
        }
        return events, stats
