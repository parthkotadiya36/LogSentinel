"""
LogSentinel — Security Monitoring Web Dashboard Application
Provides REST API endpoints and web interface for monitoring security logs,
investigating threat alerts, and analyzing normalized security telemetry.
"""

import os
import sys
import logging
from pathlib import Path
from flask import Flask, render_template, jsonify, request

# Ensure project root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from config import FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SAMPLE_LOG_DIR
from db import DatabaseManager
from collector import LogCollector
from parser import LogParser
from engine import DetectionEngine

logger = logging.getLogger("LogSentinel.Dashboard")

app = Flask(__name__, template_folder="templates", static_folder="static")
db = DatabaseManager()


@app.route("/")
def index():
    """Renders the single-page Security Operations overview dashboard."""
    return render_template("dashboard.html")


@app.route("/alerts")
def alerts_page():
    """Renders the single-page Security Operations dashboard (alerts view)."""
    return render_template("dashboard.html")


@app.route("/events")
def events_page():
    """Renders the single-page Security Operations dashboard (events view)."""
    return render_template("dashboard.html")


# ==========================================
# REST API ENDPOINTS
# ==========================================

@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Returns aggregated summary database statistics and log source metadata."""
    try:
        stats = db.get_summary_stats()
        try:
            collector = LogCollector()
            stats["log_source"] = collector.get_source_info()
        except Exception:
            stats["log_source"] = {
                "path": "Unknown",
                "source_type": "SAMPLE_LOG",
                "is_fallback": True,
                "filename": "auth_mixed_attack.log",
            }
        return jsonify({"status": "success", "data": stats})
    except Exception as e:
        logger.error(f"Error fetching stats: {e}")
        return jsonify({"status": "error", "message": "Unable to retrieve database statistics"}), 500


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    """Returns a list of security alerts with optional severity, rule_id, and src_ip filters."""
    try:
        severity = request.args.get("severity")
        rule_id = request.args.get("rule_id")
        src_ip = request.args.get("src_ip") or request.args.get("source_ip")
        
        limit_arg = request.args.get("limit", "100")
        limit = int(limit_arg) if limit_arg.isdigit() else 100

        alerts = db.get_alerts(
            limit=limit,
            severity=severity,
            rule_id=rule_id,
            source_ip=src_ip,
        )
        return jsonify({"status": "success", "count": len(alerts), "alerts": alerts})
    except Exception as e:
        logger.error(f"Error fetching alerts: {e}")
        return jsonify({"status": "error", "message": "Unable to retrieve security alerts"}), 500


@app.route("/api/events", methods=["GET"])
def api_events():
    """Returns parsed security events with optional event_type, source_type, src_ip, and text search filters."""
    try:
        event_type = request.args.get("event_type")
        source_type = request.args.get("source_type")
        src_ip = request.args.get("src_ip")
        search = request.args.get("search")

        limit_arg = request.args.get("limit", "100")
        limit = int(limit_arg) if limit_arg.isdigit() else 100

        events = db.get_events(
            limit=limit,
            event_type=event_type,
            source_type=source_type,
            src_ip=src_ip,
            search=search,
        )
        return jsonify({"status": "success", "count": len(events), "events": events})
    except Exception as e:
        logger.error(f"Error fetching events: {e}")
        return jsonify({"status": "error", "message": "Unable to retrieve security events"}), 500


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Triggers log ingestion and threat detection analysis."""
    try:
        data = request.json or {}
        sample = data.get("sample")
        log_file = data.get("log_file")

        target_path = None
        if sample:
            sample_map = {
                "normal": SAMPLE_LOG_DIR / "auth_normal.log",
                "bruteforce": SAMPLE_LOG_DIR / "auth_bruteforce.log",
                "spray": SAMPLE_LOG_DIR / "auth_spray.log",
                "sudo": SAMPLE_LOG_DIR / "auth_sudo_abuse.log",
                "mixed": SAMPLE_LOG_DIR / "auth_mixed_attack.log",
            }
            target_path = str(sample_map.get(sample, SAMPLE_LOG_DIR / "auth_mixed_attack.log"))
        elif log_file:
            target_path = log_file

        collector = LogCollector(target_path=target_path)
        source_info = collector.get_source_info()
        lines = list(collector.stream_lines())

        parser = LogParser()
        events = parser.parse_lines(lines, source_type=source_info["source_type"])

        db.insert_events(events)

        engine = DetectionEngine(db_mgr=db)
        alerts = engine.analyze_events(events)

        db.record_metrics(
            lines_processed=len(lines),
            events_parsed=len(events),
            alerts_generated=len(alerts),
            log_source=source_info["path"],
        )

        return jsonify({
            "status": "success",
            "message": f"Scan completed successfully. Processed {len(lines)} lines, parsed {len(events)} events, generated {len(alerts)} alerts.",
            "metrics": {
                "lines": len(lines),
                "events": len(events),
                "alerts": len(alerts),
                "log_source": source_info["path"],
                "source_type": source_info["source_type"],
                "is_fallback": source_info["is_fallback"],
            }
        })
    except Exception as e:
        logger.error(f"Scan error: {e}")
        return jsonify({"status": "error", "message": f"Threat scan failed: {str(e)}"}), 500


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Clears all stored events, alerts, and metrics from database."""
    try:
        db.clear_all()
        return jsonify({"status": "success", "message": "All security log data reset successfully."})
    except Exception as e:
        logger.error(f"Reset error: {e}")
        return jsonify({"status": "error", "message": f"Failed to reset database: {str(e)}"}), 500


if __name__ == "__main__":
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG, use_reloader=False)
