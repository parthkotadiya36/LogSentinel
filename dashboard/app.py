"""
LogSentinel — Security Monitoring Web Dashboard Application
Provides REST API endpoints and web interface for monitoring security logs,
investigating threat alerts, and analyzing normalized security telemetry.
"""

import os
import sys
import uuid
import logging
from pathlib import Path
from datetime import datetime
from flask import Flask, render_template, jsonify, request

# Ensure project root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException

from config import (
    FLASK_HOST,
    FLASK_PORT,
    FLASK_DEBUG,
    SAMPLE_LOG_DIR,
    PUBLIC_DATASET_DIR,
    DEFAULT_PUBLIC_DATASET,
    UPLOAD_DIR,
    ALLOWED_UPLOAD_EXTENSIONS,
    MAX_UPLOAD_SIZE_BYTES,
    SYSTEM_LOG_PATHS,
    SOURCE_TYPE_SAMPLE,
    SOURCE_TYPE_PUBLIC,
    SOURCE_TYPE_CUSTOM,
    SOURCE_TYPE_SYSTEM,
    MIN_SUPPORTED_COVERAGE_PCT,
)
from db import DatabaseManager
from collector import LogCollector
from parser import LogParser
from engine import DetectionEngine

logger = logging.getLogger("LogSentinel.Dashboard")

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE_BYTES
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

@app.route("/api/sources", methods=["GET"])
def api_sources():
    """Returns available log sources (built-in samples, public datasets, system logs)."""
    try:
        samples = [
            {"id": "auth_mixed_attack.log", "key": "mixed", "name": "auth_mixed_attack.log (Default Attack Mix)"},
            {"id": "auth_bruteforce.log", "key": "bruteforce", "name": "auth_bruteforce.log (SSH Brute-Force)"},
            {"id": "auth_spray.log", "key": "spray", "name": "auth_spray.log (Password Spray)"},
            {"id": "auth_sudo_abuse.log", "key": "sudo", "name": "auth_sudo_abuse.log (Suspicious Sudo)"},
            {"id": "auth_normal.log", "key": "normal", "name": "auth_normal.log (Normal Baseline)"},
        ]

        linux_2k_path = BASE_DIR / "Linux_2k.log"
        public_datasets = [
            {
                "id": "openssh_sample.log",
                "name": "openssh_sample.log (LogHub Public OpenSSH Dataset)",
                "source": "LogHub OpenSSH",
                "path": str(DEFAULT_PUBLIC_DATASET),
            },
            {
                "id": "Linux_2k.log",
                "name": "Linux_2k.log (LogHub Standard Linux System Dataset)",
                "source": "LogHub Linux 2K",
                "path": str(linux_2k_path),
            }
        ]

        system_logs = []
        for sp in SYSTEM_LOG_PATHS:
            if sp.is_file() and os.access(sp, os.R_OK):
                system_logs.append({"id": sp.name, "path": str(sp)})

        return jsonify({
            "status": "success",
            "sources": {
                "samples": samples,
                "public_datasets": public_datasets,
                "system_logs": system_logs,
            }
        })
    except Exception as e:
        logger.error(f"Error fetching sources: {e}")
        return jsonify({"status": "error", "message": "Failed to list log sources"}), 500


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Returns aggregated summary database statistics and log source metadata."""
    try:
        run_id = request.args.get("run_id")
        stats = db.get_summary_stats(run_id=run_id)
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
    """Returns a list of security alerts with optional severity, rule_id, src_ip, and run_id filters."""
    try:
        severity = request.args.get("severity")
        rule_id = request.args.get("rule_id")
        src_ip = request.args.get("src_ip") or request.args.get("source_ip")
        run_id = request.args.get("run_id")
        
        limit_arg = request.args.get("limit", "100")
        limit = int(limit_arg) if limit_arg.isdigit() else 100

        alerts = db.get_alerts(
            limit=limit,
            severity=severity,
            rule_id=rule_id,
            source_ip=src_ip,
            run_id=run_id,
        )
        return jsonify({"status": "success", "count": len(alerts), "alerts": alerts})
    except Exception as e:
        logger.error(f"Error fetching alerts: {e}")
        return jsonify({"status": "error", "message": "Unable to retrieve security alerts"}), 500


@app.route("/api/events", methods=["GET"])
def api_events():
    """Returns parsed security events with optional event_type, source_type, src_ip, search, and run_id filters."""
    try:
        event_type = request.args.get("event_type")
        source_type = request.args.get("source_type")
        src_ip = request.args.get("src_ip")
        search = request.args.get("search")
        run_id = request.args.get("run_id")

        limit_arg = request.args.get("limit", "100")
        limit = int(limit_arg) if limit_arg.isdigit() else 100

        events = db.get_events(
            limit=limit,
            event_type=event_type,
            source_type=source_type,
            src_ip=src_ip,
            search=search,
            run_id=run_id,
        )
        return jsonify({"status": "success", "count": len(events), "events": events})
    except Exception as e:
        logger.error(f"Error fetching events: {e}")
        return jsonify({"status": "error", "message": "Unable to retrieve security events"}), 500


@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({
        "status": "error",
        "message": "Uploaded file exceeds maximum allowed limit of 5MB."
    }), 413


@app.route("/api/analyze-upload", methods=["POST"])
def api_analyze_upload():
    """
    Secure log file upload endpoint.
    Processes untrusted user log files purely as DATA through the format-aware parser & threat engine.
    Strict security: no exec, extension validation, path traversal check, max size limit.
    """
    try:
        if "file" not in request.files and "log_file" not in request.files:
            return jsonify({"status": "error", "message": "No log file provided in upload request."}), 400

        file_obj = request.files.get("file") or request.files.get("log_file")
        if not file_obj or not file_obj.filename:
            return jsonify({"status": "error", "message": "No file selected for upload."}), 400

        original_filename = file_obj.filename
        safe_name = secure_filename(original_filename)
        if not safe_name:
            safe_name = "uploaded_log.txt"

        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            return jsonify({
                "status": "error",
                "message": f"Unsupported file extension '{ext}'. Allowed: {', '.join(sorted(ALLOWED_UPLOAD_EXTENSIONS))}"
            }), 400

        UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        unique_filename = f"{uuid.uuid4().hex[:8]}_{safe_name}"
        saved_path = (UPLOAD_DIR / unique_filename).resolve()

        # Path traversal security check
        if UPLOAD_DIR.resolve() not in saved_path.parents and saved_path.parent != UPLOAD_DIR.resolve():
            return jsonify({"status": "error", "message": "Invalid file path target (Path traversal blocked)."}), 400

        file_obj.save(str(saved_path))

        file_size = saved_path.stat().st_size
        if file_size == 0:
            saved_path.unlink(missing_ok=True)
            return jsonify({"status": "error", "message": "Uploaded log file is empty (0 bytes)."}), 400

        if file_size > MAX_UPLOAD_SIZE_BYTES:
            saved_path.unlink(missing_ok=True)
            return jsonify({
                "status": "error",
                "message": f"Uploaded file exceeds maximum allowed limit of {MAX_UPLOAD_SIZE_BYTES // (1024*1024)}MB."
            }), 400

        run_id = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"

        # Process uploaded file purely as DATA
        collector = LogCollector(target_path=str(saved_path), source_type=SOURCE_TYPE_CUSTOM)
        source_info = collector.get_source_info()
        raw_lines = collector.read_lines()

        parser = LogParser()
        events, parse_stats = parser.parse_lines_with_stats(
            raw_lines,
            source_type=SOURCE_TYPE_CUSTOM,
            source_name=safe_name,
            run_id=run_id,
        )

        db.insert_events(events)

        engine = DetectionEngine(db_mgr=db)
        alerts = engine.analyze_events(events)

        db.record_metrics(
            lines_processed=parse_stats["total_lines"],
            events_parsed=parse_stats["parsed_count"],
            alerts_generated=len(alerts),
            log_source=str(saved_path),
            unparsed_lines=parse_stats["unparsed_count"],
            skipped_lines=parse_stats["skipped_count"],
            coverage_pct=parse_stats["coverage_pct"],
            is_supported_format=parse_stats["is_supported_format"],
            source_type=SOURCE_TYPE_CUSTOM,
            source_name=safe_name,
            run_id=run_id,
        )

        return jsonify({
            "status": "success",
            "message": f"Analyzed uploaded log '{safe_name}'. Processed {parse_stats['total_lines']} lines, parsed {parse_stats['parsed_count']} events ({parse_stats['coverage_pct']:.2f}% coverage), generated {len(alerts)} alerts.",
            "metrics": {
                "run_id": run_id,
                "lines": parse_stats["total_lines"],
                "events": parse_stats["parsed_count"],
                "unparsed": parse_stats["unparsed_count"],
                "skipped": parse_stats["skipped_count"],
                "coverage_pct": parse_stats["coverage_pct"],
                "is_supported_format": parse_stats["is_supported_format"],
                "alerts": len(alerts),
                "log_source": safe_name,
                "source_type": SOURCE_TYPE_CUSTOM,
                "is_fallback": False,
                "event_type_counts": parse_stats["event_types"],
                "is_partially_unsupported": not parse_stats["is_supported_format"],
                "is_completely_unsupported": parse_stats["parsed_count"] == 0 and parse_stats["total_lines"] > 0,
            },
            "alerts": alerts
        })

    except HTTPException as http_ex:
        raise http_ex
    except Exception as e:
        logger.error(f"Upload scan error: {e}")
        return jsonify({"status": "error", "message": f"Upload analysis failed: {str(e)}"}), 500


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Triggers log ingestion and threat detection analysis for sample or public datasets."""
    try:
        data = request.json or {}
        sample = data.get("sample")
        public_dataset = data.get("public_dataset")
        source_type_req = data.get("source_type")
        log_file = data.get("log_file")

        target_path = None
        if source_type_req == SOURCE_TYPE_PUBLIC or public_dataset:
            if public_dataset == "Linux_2k.log" or public_dataset == "Linux_2k":
                target_path = str(BASE_DIR / "Linux_2k.log")
            elif public_dataset and (PUBLIC_DATASET_DIR / public_dataset).is_file():
                target_path = str(PUBLIC_DATASET_DIR / public_dataset)
            else:
                target_path = str(DEFAULT_PUBLIC_DATASET)
        elif sample or source_type_req == SOURCE_TYPE_SAMPLE:
            sample_map = {
                "normal": SAMPLE_LOG_DIR / "auth_normal.log",
                "bruteforce": SAMPLE_LOG_DIR / "auth_bruteforce.log",
                "spray": SAMPLE_LOG_DIR / "auth_spray.log",
                "sudo": SAMPLE_LOG_DIR / "auth_sudo_abuse.log",
                "mixed": SAMPLE_LOG_DIR / "auth_mixed_attack.log",
            }
            if sample in sample_map:
                target_path = str(sample_map[sample])
            elif sample and (SAMPLE_LOG_DIR / sample).is_file():
                target_path = str(SAMPLE_LOG_DIR / sample)
            else:
                target_path = str(SAMPLE_LOG_DIR / "auth_mixed_attack.log")
        elif log_file:
            if log_file == "Linux_2k.log" or log_file == "Linux_2k":
                target_path = str(BASE_DIR / "Linux_2k.log")
            else:
                target_path = log_file

        collector = LogCollector(target_path=target_path, source_type=source_type_req or SOURCE_TYPE_SAMPLE)
        source_info = collector.get_source_info()
        lines = list(collector.stream_lines())

        run_id = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
        source_filename = Path(source_info["path"]).name

        parser = LogParser()
        events, parse_stats = parser.parse_lines_with_stats(
            lines,
            source_type=source_info["source_type"],
            source_name=source_filename,
            run_id=run_id,
        )

        db.insert_events(events)

        engine = DetectionEngine(db_mgr=db)
        alerts = engine.analyze_events(events)

        db.record_metrics(
            lines_processed=parse_stats["total_lines"],
            events_parsed=parse_stats["parsed_count"],
            alerts_generated=len(alerts),
            log_source=source_info["path"],
            unparsed_lines=parse_stats["unparsed_count"],
            skipped_lines=parse_stats["skipped_count"],
            coverage_pct=parse_stats["coverage_pct"],
            is_supported_format=parse_stats["is_supported_format"],
            source_type=source_info["source_type"],
            source_name=source_filename,
            run_id=run_id,
        )

        return jsonify({
            "status": "success",
            "message": f"Scan completed successfully. Processed {parse_stats['total_lines']} lines, parsed {parse_stats['parsed_count']} events ({parse_stats['coverage_pct']:.2f}% coverage), generated {len(alerts)} alerts.",
            "metrics": {
                "run_id": run_id,
                "lines": parse_stats["total_lines"],
                "events": parse_stats["parsed_count"],
                "unparsed": parse_stats["unparsed_count"],
                "skipped": parse_stats["skipped_count"],
                "coverage_pct": parse_stats["coverage_pct"],
                "is_supported_format": parse_stats["is_supported_format"],
                "alerts": len(alerts),
                "log_source": source_filename,
                "source_path": source_info["path"],
                "source_type": source_info["source_type"],
                "is_fallback": source_info["is_fallback"],
                "event_type_counts": parse_stats["event_types"],
            },
            "alerts": alerts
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
