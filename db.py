"""
LogSentinel — SQLite Database Management Layer
Handles schema creation, migration, transactional event/alert ingestion,
alert fingerprint deduplication, security remediation recommendation storage,
and dashboard query statistics.
"""

import json
import sqlite3
import hashlib
import logging
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Optional

from config import DB_PATH
from parser import ParsedEvent

logger = logging.getLogger("LogSentinel.Database")

# Default Security Remediation Recommendations per Rule
DEFAULT_RECOMMENDATIONS = {
    "RULE_01": (
        "Investigate source IP, enforce SSH key-based authentication, "
        "configure Fail2Ban or firewall rate-limiting, and audit target user accounts."
    ),
    "RULE_02": (
        "HIGH PRIORITY: Audit target user account immediately for potential unauthorized access "
        "or credential compromise following brute-force attempts. Review session history and command logs."
    ),
    "RULE_03": (
        "Investigate source IP for multi-account credential stuffing / password spraying. "
        "Enforce multi-factor authentication (MFA) across all accounts and force password resets."
    ),
    "RULE_04": (
        "Review sudoers policy and investigate privilege escalation attempts by the specified user. "
        "Inspect terminal commands and user access permissions."
    ),
    "RULE_05": (
        "Investigate system-wide authentication failure spike for potential distributed brute-force attack "
        "or widespread system misconfiguration."
    ),
}


class DatabaseManager:
    """Manages SQLite database connections, schema setup, migrations, and queries."""

    def __init__(self, db_file: Optional[Path] = None):
        self.db_path = Path(db_file) if db_file else DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def get_connection(self) -> sqlite3.Connection:
        """Returns a database connection with Row factory enabled."""
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self):
        """Creates tables, applies schema migrations, and creates indexes."""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Events Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME NOT NULL,
                    hostname TEXT,
                    service TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT,
                    src_ip TEXT,
                    src_port INTEGER,
                    raw_line TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'SAMPLE_LOG',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # Alerts Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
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
                    recommendation TEXT,
                    fingerprint TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                );
            """)

            # System Metrics Table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS system_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    total_lines_processed INTEGER,
                    total_events_parsed INTEGER,
                    total_alerts_generated INTEGER,
                    log_source_used TEXT
                );
            """)

            # Perform Safe Migrations if adding columns to existing database
            self._apply_migrations(cursor)

            # Indexes for performance and query optimization
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(username);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_type);")

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(source_ip);")
            cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint) WHERE fingerprint IS NOT NULL;")

            conn.commit()

    def _apply_migrations(self, cursor: sqlite3.Cursor):
        """Applies schema migrations to existing databases without dropping tables."""
        # 1. Check events table columns
        cursor.execute("PRAGMA table_info(events);")
        events_cols = [row["name"] for row in cursor.fetchall()]
        if "source_type" not in events_cols:
            cursor.execute("ALTER TABLE events ADD COLUMN source_type TEXT NOT NULL DEFAULT 'SAMPLE_LOG';")
            logger.info("Migrated events table: added source_type column.")

        # 2. Check alerts table columns
        cursor.execute("PRAGMA table_info(alerts);")
        alerts_cols = [row["name"] for row in cursor.fetchall()]
        if "recommendation" not in alerts_cols:
            cursor.execute("ALTER TABLE alerts ADD COLUMN recommendation TEXT;")
            logger.info("Migrated alerts table: added recommendation column.")
        if "fingerprint" not in alerts_cols:
            cursor.execute("ALTER TABLE alerts ADD COLUMN fingerprint TEXT;")
            logger.info("Migrated alerts table: added fingerprint column.")

    @staticmethod
    def compute_alert_fingerprint(
        rule_id: str,
        source_ip: Optional[str],
        target_user: Optional[str],
        timestamp: datetime,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Generates a deterministic SHA-256 fingerprint for alert deduplication.
        Combines rule_id, source_ip, target_user, hourly time bucket, and core evidence fields.
        """
        time_bucket = timestamp.strftime("%Y-%m-%d %H")
        evidence_key = ""
        if evidence:
            # Sort evidence key/values for deterministic hash
            evidence_key = json.dumps(evidence, sort_keys=True)

        raw_str = f"{rule_id}|{source_ip or ''}|{target_user or ''}|{time_bucket}|{evidence_key}"
        return hashlib.sha256(raw_str.encode("utf-8")).hexdigest()

    def clear_all(self):
        """Clears all records from events, alerts, and system_metrics tables."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM events;")
            cursor.execute("DELETE FROM alerts;")
            cursor.execute("DELETE FROM system_metrics;")
            conn.commit()

    def insert_events(self, events: List[ParsedEvent]) -> int:
        """Bulk inserts parsed events into the database inside a single transaction."""
        if not events:
            return 0

        query = """
            INSERT INTO events (timestamp, hostname, service, event_type, username, src_ip, src_port, raw_line, source_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        records = [
            (
                ev.timestamp.isoformat(),
                ev.hostname,
                ev.service,
                ev.event_type,
                ev.username,
                ev.src_ip,
                ev.src_port,
                ev.raw_line,
                getattr(ev, "source_type", "SAMPLE_LOG"),
            )
            for ev in events
        ]

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.executemany(query, records)
            conn.commit()
            return cursor.rowcount

    def insert_alert(
        self,
        timestamp: datetime,
        rule_id: str,
        rule_name: str,
        severity: str,
        source_ip: Optional[str],
        target_user: Optional[str],
        event_count: int,
        description: str,
        evidence: Optional[Dict[str, Any]] = None,
        recommendation: Optional[str] = None,
        fingerprint: Optional[str] = None,
    ) -> int:
        """
        Inserts a security alert into the database with deduplication and recommendation guidance.
        If an identical alert already exists based on fingerprint, returns existing alert ID.
        """
        if not recommendation:
            recommendation = DEFAULT_RECOMMENDATIONS.get(
                rule_id, "Review security logs and investigate suspicious event activity."
            )

        if not fingerprint:
            fingerprint = self.compute_alert_fingerprint(
                rule_id=rule_id,
                source_ip=source_ip,
                target_user=target_user,
                timestamp=timestamp,
                evidence=evidence,
            )

        evidence_str = json.dumps(evidence) if evidence else None

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Check if alert already exists for deduplication
            cursor.execute("SELECT id FROM alerts WHERE fingerprint = ?;", (fingerprint,))
            row = cursor.fetchone()
            if row:
                logger.info(f"Duplicate alert suppressed for rule '{rule_id}' (Fingerprint: {fingerprint[:8]}...).")
                return row["id"]

            query = """
                INSERT INTO alerts (timestamp, rule_id, rule_name, severity, source_ip, target_user, event_count, description, evidence_json, recommendation, fingerprint)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """
            cursor.execute(
                query,
                (
                    timestamp.isoformat(),
                    rule_id,
                    rule_name,
                    severity,
                    source_ip,
                    target_user,
                    event_count,
                    description,
                    evidence_str,
                    recommendation,
                    fingerprint,
                ),
            )
            conn.commit()
            return cursor.lastrowid

    def record_metrics(
        self, lines_processed: int, events_parsed: int, alerts_generated: int, log_source: str
    ) -> int:
        """Records a system run metric entry."""
        query = """
            INSERT INTO system_metrics (total_lines_processed, total_events_parsed, total_alerts_generated, log_source_used)
            VALUES (?, ?, ?, ?);
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (lines_processed, events_parsed, alerts_generated, log_source))
            conn.commit()
            return cursor.lastrowid

    def get_events(
        self,
        limit: int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
        source_type: Optional[str] = None,
        src_ip: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieves raw events with optional event_type, source_type, src_ip, and text search filtering."""
        query = "SELECT * FROM events"
        params = []
        conditions = []

        if event_type:
            conditions.append("event_type = ?")
            params.append(event_type)

        if source_type:
            conditions.append("source_type = ?")
            params.append(source_type)

        if src_ip:
            conditions.append("src_ip = ?")
            params.append(src_ip)

        if search:
            conditions.append("(raw_line LIKE ? OR username LIKE ? OR src_ip LIKE ?)")
            term = f"%{search}%"
            params.extend([term, term, term])

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?;"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        source_ip: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieves alerts with optional severity, rule_id, and source_ip filtering."""
        query = "SELECT * FROM alerts"
        params = []
        conditions = []

        if severity:
            conditions.append("severity = ?")
            params.append(severity.upper())

        if rule_id:
            conditions.append("rule_id = ?")
            params.append(rule_id)

        if source_ip:
            conditions.append("source_ip = ?")
            params.append(source_ip)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?;"
        params.extend([limit, offset])

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            alerts = []
            for row in cursor.fetchall():
                alert_dict = dict(row)
                if alert_dict.get("evidence_json"):
                    try:
                        alert_dict["evidence"] = json.loads(alert_dict["evidence_json"])
                    except json.JSONDecodeError:
                        alert_dict["evidence"] = {}
                else:
                    alert_dict["evidence"] = {}
                alerts.append(alert_dict)
            return alerts

    def get_summary_stats(self) -> Dict[str, Any]:
        """Calculates aggregated database statistics."""
        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Total Counts
            cursor.execute("SELECT COUNT(*) FROM events;")
            total_events = cursor.fetchone()[0]

            cursor.execute("SELECT COUNT(*) FROM alerts;")
            total_alerts = cursor.fetchone()[0]

            # Severity Breakdown
            cursor.execute("""
                SELECT severity, COUNT(*) as count 
                FROM alerts 
                GROUP BY severity;
            """)
            severity_counts = {
                "CRITICAL": 0,
                "HIGH": 0,
                "MEDIUM": 0,
                "LOW": 0
            }
            for row in cursor.fetchall():
                sev = row["severity"].upper()
                if sev in severity_counts:
                    severity_counts[sev] = row["count"]

            # Rule Breakdown
            cursor.execute("""
                SELECT rule_id, COUNT(*) as count
                FROM alerts
                GROUP BY rule_id;
            """)
            rule_counts = {row["rule_id"]: row["count"] for row in cursor.fetchall()}

            # Source Type Breakdown
            cursor.execute("""
                SELECT source_type, COUNT(*) as count
                FROM events
                GROUP BY source_type;
            """)
            source_type_counts = {row["source_type"]: row["count"] for row in cursor.fetchall()}

            # Top 5 Source IPs generating alerts/failures
            cursor.execute("""
                SELECT src_ip, COUNT(*) as count 
                FROM events 
                WHERE src_ip IS NOT NULL AND event_type IN ('AUTH_FAILURE', 'INVALID_USER')
                GROUP BY src_ip 
                ORDER BY count DESC 
                LIMIT 5;
            """)
            top_attacking_ips = [dict(row) for row in cursor.fetchall()]

            # Top 5 Targeted Users
            cursor.execute("""
                SELECT username, COUNT(*) as count 
                FROM events 
                WHERE username IS NOT NULL AND event_type IN ('AUTH_FAILURE', 'INVALID_USER')
                GROUP BY username 
                ORDER BY count DESC 
                LIMIT 5;
            """)
            top_targeted_users = [dict(row) for row in cursor.fetchall()]

            # Last Ingestion Metrics
            cursor.execute("""
                SELECT * FROM system_metrics ORDER BY run_timestamp DESC LIMIT 1;
            """)
            last_run_row = cursor.fetchone()
            last_run = dict(last_run_row) if last_run_row else None

            return {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "severity_counts": severity_counts,
                "rule_counts": rule_counts,
                "source_type_counts": source_type_counts,
                "top_attacking_ips": top_attacking_ips,
                "top_targeted_users": top_targeted_users,
                "last_run": last_run,
            }
