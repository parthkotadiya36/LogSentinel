# LogSentinel — Security Log Monitoring & Threat Detection System

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Framework](https://img.shields.io/badge/framework-Flask-green.svg)](https://flask.palletsprojects.com/)
[![Database](https://img.shields.io/badge/database-SQLite3-lightgrey.svg)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**LogSentinel** is a Python-based security log monitoring and threat detection system built for Linux authentication log analysis. It parses Linux syslog files (`/var/log/auth.log` or `/var/log/secure`), extracts structured authentication and privilege events using regular expressions, applies rule-based correlation algorithms with sliding time windows, classifies severity levels (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), persists events and alerts in an SQLite database, and presents security insights through a Flask web dashboard.

> **Portfolio Context**: Designed for cybersecurity laboratory testing, threat analysis demonstration, and portfolio presentation. It includes pre-configured attack simulation logs and automatic fallback when system authentication logs are restricted or unavailable.

---

## Architecture Overview

```
                                  +-----------------------+
                                  |  Real Linux Auth Logs |
                                  |  /var/log/auth.log    |
                                  +-----------+-----------+
                                              | (fallback if unreadable)
                                              v
+------------------------+        +-----------+-----------+
|  Sample Attack Logs    | ------>|    Log Collector      |
|  (samples/*.log)       |        | (Source Auto-Detect)  |
+------------------------+        +-----------+-----------+
                                              |
                                              v
                                  +-----------+-----------+
                                  |    Log Parser (Regex) |
                                  | Extract: time, IP,    |
                                  | user, status, service |
                                  +-----------+-----------+
                                              |
                                              v
                                  +-----------+-----------+
                                  |   Detection Engine    |
                                  | Evaluates 5 Threat    |
                                  | Rules & Severity      |
                                  +-----------+-----------+
                                              |
                                              v
                                  +-----------+-----------+
                                  |  SQLite Database      |
                                  |  (events, alerts)     |
                                  +-----------+-----------+
                                              |
                                              v
                                  +-----------+-----------+
                                  |   Flask Dashboard     |
                                  |  (REST API + Web UI)  |
                                  +-----------------------+
```

---

## Detection Scenarios & Severity Rules

LogSentinel implements 5 threat detection rules using deterministic time-window correlation:

| Rule ID | Name | Detection Trigger Condition | Time Window | Default Severity |
|---------|------|-----------------------------|-------------|------------------|
| **`RULE_01`** | **SSH Brute-Force** | $\ge 5$ failed attempts (`AUTH_FAILURE` / `INVALID_USER`) from the same source IP. | 10 minutes | **HIGH** ($\ge 15$ attempts upgrades to **CRITICAL**) |
| **`RULE_02`** | **Success After Failures** | `AUTH_SUCCESS` for a user/IP that experienced $\ge 3$ preceding failures. | 15 minutes | **HIGH** |
| **`RULE_03`** | **Multi-Account Spray** | Single source IP targeting $\ge 3$ distinct usernames with auth failures. | 10 minutes | **CRITICAL** |
| **`RULE_04`** | **Suspicious Sudo Activity** | Any `SUDO_FAILURE` event (incorrect password or unauthorized user). | 5 minutes | **MEDIUM** ($\ge 3$ failures upgrades to **HIGH**) |
| **`RULE_05`** | **Auth Failure Spike** | Total system-wide authentication failure count exceeds baseline threshold ($> 20$). | 5 minutes | **MEDIUM** |

---

## Project Structure

```text
LogSentinel/
├── config.py                 # Central settings, thresholds, and paths
├── collector.py              # Log reader with auto-detection & sample fallback
├── parser.py                 # Regex-based syslog parser
├── engine.py                 # Threat detection engine and rule logic
├── db.py                     # SQLite database schema and helper queries
├── cli.py                    # Command-line interface for scans and stats
├── dashboard/
│   ├── app.py                # Flask REST API and web application
│   ├── static/
│   │   ├── css/style.css     # Dark glassmorphic theme styling
│   │   └── js/dashboard.js   # Dynamic frontend scripts
│   └── templates/
│       ├── base.html         # Common header layout
│       ├── dashboard.html    # Overview dashboard & stats
│       ├── alerts.html       # Filterable alert log
│       └── events.html       # Raw event search viewer
├── data/
│   └── public/               # LogHub public benchmark datasets (e.g., OpenSSH)
├── samples/                  # Laboratory attack simulation log files
│   ├── auth_normal.log
│   ├── auth_bruteforce.log
│   ├── auth_spray.log
│   ├── auth_sudo_abuse.log
│   └── auth_mixed_attack.log
├── uploads/                  # Secure isolated directory for user-uploaded log files
├── tests/                    # Comprehensive Pytest test suite (117 tests passing)
│   ├── test_analysis_pipeline.py# End-to-end multi-source analysis pipeline tests
│   ├── test_cli.py           # CLI commands and report export tests
│   ├── test_collector.py     # Log source auto-detection and safety tests
│   ├── test_dashboard.py     # Flask dashboard API and XSS safety tests
│   ├── test_db.py            # SQLite schema, migration, and fingerprint tests
│   ├── test_engine.py        # Threat detection rules and threshold boundary tests
│   ├── test_parser.py        # Regex normalization and edge-case tests
│   ├── test_samples.py       # Laboratory attack dataset validation tests
│   └── test_upload_security.py# Secure file upload validation and boundary tests
├── conftest.py               # Test runner configuration
├── requirements.txt          # Python dependencies
└── README.md                 # Documentation
```

---

## Quickstart & Laboratory Setup

### 1. Installation
Clone the repository and install the lightweight dependencies:
```bash
git clone https://github.com/your-username/LogSentinel.git
cd LogSentinel

# (Optional) Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Command-Line Interface (CLI) Usage

LogSentinel provides a comprehensive CLI for ingesting logs, executing correlation scans, viewing database metrics, resetting lab data, and exporting structured security reports (JSON/CSV).

> **Laboratory Notice**: All attack scenarios (`--sample-attack`) are **synthetic laboratory log simulations** designed for rule validation and offline threat analysis. LogSentinel strictly analyzes log telemetry and does not perform active network attacks.

#### Log Source Types:
- **`SYSTEM_LOG`**: Primary Linux authentication log auto-detected on host (`/var/log/auth.log` or `/var/log/secure`).
- **`SAMPLE_LOG`**: Synthetic laboratory sample log files (`samples/*.log`) used when host logs are restricted or during lab testing.
- **`PUBLIC_DATASET`**: Open-source LogHub benchmark datasets (`data/public/*.log`) for standardized security evaluations.
- **`CUSTOM_FILE`**: User-specified custom log file or uploaded file analyzed via `--log-file` or Web Upload.

#### Core CLI Examples:

```bash
# 1. Default Scan (Auto-detects system log or falls back to sample log)
python3 cli.py --scan

# 2. Scan Custom Log File
python3 cli.py --log-file samples/auth_mixed_attack.log

# 3. Analyze LogHub Public Benchmark Dataset
python3 cli.py --public-dataset openssh_sample.log

# 4. Synthetic Laboratory Attack Simulations
python3 cli.py --sample-attack normal
python3 cli.py --sample-attack bruteforce
python3 cli.py --sample-attack spray
python3 cli.py --sample-attack sudo
python3 cli.py --sample-attack mixed

# 5. View Database Summary Statistics
python3 cli.py --stats

# 6. Reset Laboratory Database (Clearing events, alerts, and metrics)
python3 cli.py --reset
python3 cli.py --reset --force    # Bypass interactive confirmation prompt

# 7. Export Scan Results to JSON Report
python3 cli.py --sample-attack mixed --export-json scan_report.json

# 8. Export Generated Alerts to CSV File
python3 cli.py --sample-attack mixed --export-csv alerts_report.csv
```

### 3. Launching the Web Dashboard
Start the Flask web dashboard:
```bash
python3 dashboard/app.py
```
Open your browser and navigate to `http://127.0.0.1:5000` to inspect:
- **Overview Page (`/`)**: Multi-modal source selector (Built-in Samples, LogHub Public Datasets, Secure File Upload), Analysis Summary banner, severity breakdown bar, top attacking IPs, and targeted users.
- **Alerts Page (`/alerts`)**: Filter security alerts by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- **Events Page (`/events`)**: Search raw parsed events by IP, username, or message text with event type filtering.


---

## Automated Verification

Run full test suite verifying parser regex, collector fallback, database queries, threat detection rules, CLI commands, and Flask REST API endpoints:
```bash
python3 -m pytest -v
```

---

## Database Schema

LogSentinel utilizes SQLite (`logsentinel.db`) with three core tables:
- **`events`**: Stores normalized parsed log entries (`id`, `timestamp`, `hostname`, `service`, `event_type`, `username`, `src_ip`, `src_port`, `source_type`, `raw_line`).
- **`alerts`**: Stores correlated security alerts (`id`, `timestamp`, `rule_id`, `rule_name`, `severity`, `source_ip`, `target_user`, `event_count`, `description`, `evidence`, `recommendation`, `fingerprint`).
- **`system_metrics`**: Stores execution history, ingestion counts, and scan timestamps.

---

## Security Disclaimer & Technical Limitations

> **Project Scope**: LogSentinel is a portfolio cybersecurity project designed strictly for authorized local laboratory testing, defensive log analysis, and threat monitoring education.

### Security Disclaimer:
- **Laboratory Use Only**: Designed for local host or isolated laboratory use. The dashboard defaults to localhost binding (`127.0.0.1`) and is not intended for public internet deployment without additional authentication and TLS transport security.
- **Defensive Telemetry**: LogSentinel strictly analyzes historical log telemetry (`/var/log/auth.log` or synthetic log files). It does **not** execute active network attacks, probe external hosts, or alter host firewall rules.

### Technical Limitations:
- **Deterministic Rule Engine**: Detection logic relies on sliding time-window threshold rules rather than machine learning anomaly models or dynamic threat intelligence feeds.
- **No Automated Active Blocking**: LogSentinel generates alerts, remediation recommendations, and visual evidence, but does not automatically block firewall IPs or disable user accounts.
- **Telemetry-Based Analysis**: Alerts represent correlated suspicious log events meeting rule thresholds; they do not serve as proof of host system compromise.
- **Not a Production Enterprise SIEM**: Built as a lightweight, zero-external-service portfolio application using SQLite and Flask. Not intended to replace full-scale enterprise SIEMs (e.g., Splunk, Elastic SIEM).
