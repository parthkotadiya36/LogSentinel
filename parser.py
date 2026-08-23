"""
LogSentinel — Log Parser Module
Parses standard Linux authentication log lines into normalized security event objects.
"""

import re
import logging
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional, List, Dict, Any

from config import (
    EVENT_AUTH_SUCCESS,
    EVENT_AUTH_FAILURE,
    EVENT_INVALID_USER,
    EVENT_SUDO_FAILURE,
    EVENT_SUDO_EXEC,
    EVENT_UNKNOWN,
)

logger = logging.getLogger("LogSentinel.Parser")

# Default source type if caller does not supply one
DEFAULT_SOURCE_TYPE = "SAMPLE_LOG"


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

    def to_dict(self) -> Dict[str, Any]:
        """Converts ParsedEvent instance to a dictionary representation."""
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        return data


class LogParser:
    """Regex-based parser for normalizing Linux auth syslog lines."""

    # Header regex matching syslog timestamp, hostname, service[pid], and message body
    HEADER_REGEX = re.compile(
        r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
        r"(?P<hostname>[\w\.\-]+)\s+"
        r"(?P<service>[\w\.\-]+)(?:\[(?P<pid>\d+)\])?:?\s+"
        r"(?P<message>.*)$"
    )

    # SSH Event Patterns
    SSH_FAILED_REGEX = re.compile(
        r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )
    SSH_ACCEPTED_REGEX = re.compile(
        r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
    )
    SSH_INVALID_USER_REGEX = re.compile(
        r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"
    )

    # Sudo Event Patterns
    SUDO_FAIL_REGEX = re.compile(
        r"(?P<user>\S+)\s*:\s*(?:(?P<count>\d+)\s+incorrect password attempts?|user NOT in sudoers|pam_unix\(sudo:auth\): authentication failure)"
    )
    SUDO_EXEC_REGEX = re.compile(
        r"(?P<user>\S+)\s*:\s*TTY=.*?USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.*)"
    )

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
            return datetime.fromisoformat(iso_str)
        except ValueError:
            pass

        logger.warning(f"Could not parse timestamp '{ts_str}'. Falling back to current time.")
        return now

    def parse_line(self, line: str, source_type: str = DEFAULT_SOURCE_TYPE) -> Optional[ParsedEvent]:
        """
        Parses a single raw log line into a normalized ParsedEvent.
        Returns None if the line is empty, comment, or malformed.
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
        service = groups["service"]
        message = groups["message"]

        event_type = EVENT_UNKNOWN
        username = None
        src_ip = None
        src_port = None

        # Check SSH Accepted
        accepted_match = self.SSH_ACCEPTED_REGEX.search(message)
        if accepted_match:
            event_type = EVENT_AUTH_SUCCESS
            username = accepted_match.group("user")
            src_ip = accepted_match.group("ip")
            src_port = int(accepted_match.group("port"))

        # Check SSH Failed
        elif self.SSH_FAILED_REGEX.search(message):
            failed_match = self.SSH_FAILED_REGEX.search(message)
            is_invalid = bool(failed_match.group("invalid"))
            event_type = EVENT_INVALID_USER if is_invalid else EVENT_AUTH_FAILURE
            username = failed_match.group("user")
            src_ip = failed_match.group("ip")
            src_port = int(failed_match.group("port"))

        # Check Invalid User Explicit Line
        elif self.SSH_INVALID_USER_REGEX.search(message):
            invalid_match = self.SSH_INVALID_USER_REGEX.search(message)
            event_type = EVENT_INVALID_USER
            username = invalid_match.group("user")
            src_ip = invalid_match.group("ip")

        # Check Sudo Failure
        elif "sudo" in service.lower() and self.SUDO_FAIL_REGEX.search(message):
            sudo_fail_match = self.SUDO_FAIL_REGEX.search(message)
            event_type = EVENT_SUDO_FAILURE
            username = sudo_fail_match.group("user")

        # Check Sudo Execution
        elif "sudo" in service.lower() and self.SUDO_EXEC_REGEX.search(message):
            sudo_exec_match = self.SUDO_EXEC_REGEX.search(message)
            event_type = EVENT_SUDO_EXEC
            username = sudo_exec_match.group("user")

        return ParsedEvent(
            timestamp=timestamp,
            raw_timestamp=raw_ts,
            hostname=hostname,
            service=service,
            event_type=event_type,
            username=username,
            src_ip=src_ip,
            src_port=src_port,
            message=message,
            raw_line=line,
            source_type=source_type
        )

    def parse_lines(self, lines: List[str], source_type: str = DEFAULT_SOURCE_TYPE) -> List[ParsedEvent]:
        """Convenience method to parse a list of raw log lines into normalized events."""
        events = []
        for line in lines:
            event = self.parse_line(line, source_type=source_type)
            if event:
                events.append(event)
        return events
