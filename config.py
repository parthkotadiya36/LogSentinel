"""
LogSentinel Configuration Module
Defines central paths, database settings, severity thresholds, and rule configurations.
"""

import os
from pathlib import Path

# Base Directory
BASE_DIR = Path(__file__).resolve().parent

# Database Configuration
DB_PATH = BASE_DIR / "logsentinel.db"

# Log Source Paths
SYSTEM_LOG_PATHS = [
    Path("/var/log/auth.log"),  # Debian / Ubuntu / Kali
    Path("/var/log/secure"),    # RedHat / CentOS / Fedora
]

SAMPLE_LOG_DIR = BASE_DIR / "samples"
DEFAULT_SAMPLE_LOG = SAMPLE_LOG_DIR / "auth_mixed_attack.log"

# Public Dataset Configuration
PUBLIC_DATASET_DIR = BASE_DIR / "data" / "public"
DEFAULT_PUBLIC_DATASET = PUBLIC_DATASET_DIR / "openssh_sample.log"

# Secure Upload Configuration
UPLOAD_DIR = BASE_DIR / "uploads"
ALLOWED_UPLOAD_EXTENSIONS = {".log", ".txt", ".csv", ".json"}
MAX_UPLOAD_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB

# Source Type Constants
SOURCE_TYPE_SYSTEM = "SYSTEM_LOG"
SOURCE_TYPE_SAMPLE = "SAMPLE_LOG"
SOURCE_TYPE_PUBLIC = "PUBLIC_DATASET"
SOURCE_TYPE_CUSTOM = "CUSTOM_FILE"

# Severity Levels
SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"

# Event Types
EVENT_AUTH_SUCCESS = "AUTH_SUCCESS"
EVENT_AUTH_FAILURE = "AUTH_FAILURE"
EVENT_INVALID_USER = "INVALID_USER"
EVENT_SUDO_FAILURE = "SUDO_FAILURE"
EVENT_SUDO_EXEC = "SUDO_EXEC"
EVENT_SESSION_OPEN = "SESSION_OPEN"
EVENT_SESSION_CLOSE = "SESSION_CLOSE"
EVENT_CRON_EXEC = "CRON_EXEC"
EVENT_SYSTEM_EVENT = "SYSTEM_EVENT"
EVENT_PROCESS_EVENT = "PROCESS_EVENT"
EVENT_SERVICE_EVENT = "SERVICE_EVENT"
EVENT_SYSTEM_UNKNOWN = "SYSTEM_EVENT_UNKNOWN"
EVENT_UNKNOWN = "UNKNOWN"

# Parsing Quality Thresholds
MIN_SUPPORTED_COVERAGE_PCT = 98.0


# Detection Rule Thresholds & Time Windows
RULE_CONFIGS = {
    "RULE_01_BRUTE_FORCE": {
        "rule_id": "RULE_01",
        "name": "SSH Brute-Force Detection",
        "window_minutes": 10,
        "failure_threshold": 5,
        "critical_threshold": 15,
        "default_severity": SEVERITY_HIGH,
        "description": "Multiple failed authentication attempts originating from a single IP address."
    },
    "RULE_02_SUCCESS_AFTER_FAILURES": {
        "rule_id": "RULE_02",
        "name": "Successful Auth After Repeated Failures",
        "window_minutes": 15,
        "prior_failures_threshold": 3,
        "default_severity": SEVERITY_HIGH,
        "description": "Successful login achieved after multiple consecutive authentication failures from the same source."
    },
    "RULE_03_PASSWORD_SPRAY": {
        "rule_id": "RULE_03",
        "name": "Multi-Account Password Spray",
        "window_minutes": 10,
        "target_users_threshold": 3,
        "default_severity": SEVERITY_CRITICAL,
        "description": "Single source IP attempting logins across multiple distinct usernames."
    },
    "RULE_04_SUSPICIOUS_SUDO": {
        "rule_id": "RULE_04",
        "name": "Suspicious Sudo Activity",
        "window_minutes": 5,
        "failure_threshold_high": 3,
        "default_severity": SEVERITY_MEDIUM,
        "description": "Sudo authentication failure or unauthorized command attempt detected."
    },
    "RULE_05_FAILURE_SPIKE": {
        "rule_id": "RULE_05",
        "name": "Authentication Failure Spike",
        "window_minutes": 5,
        "spike_threshold": 20,
        "default_severity": SEVERITY_MEDIUM,
        "description": "Total authentication failures across the entire system exceed normal baseline levels."
    }
}

# Flask Application Config
FLASK_HOST = os.environ.get("LOGSENTINEL_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("LOGSENTINEL_PORT", 5000))
FLASK_DEBUG = os.environ.get("LOGSENTINEL_DEBUG", "False").lower() in ("true", "1")
