"""
LogSentinel — Security Monitoring Web Dashboard Application
Provides REST API endpoints and web interface for monitoring security logs,
investigating threat alerts, and analyzing normalized security telemetry.
"""

import os
from datetime import datetime, timedelta
import sys
import uuid
import logging
from pathlib import Path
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
    DEFAULT_PUBLIC_DATASET,
    ALLOWED_UPLOAD_EXTENSIONS,
    MAX_UPLOAD_SIZE_BYTES,
    SYSTEM_LOG_PATHS,
    SOURCE_TYPE_SAMPLE,
    SOURCE_TYPE_PUBLIC,
    SOURCE_TYPE_CUSTOM,
    SOURCE_TYPE_SYSTEM,
)
from db import DatabaseManager
from novelty import TYPES, summarize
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

SAMPLES = {
    "mixed": "auth_mixed_attack.log",
    "bruteforce": "auth_bruteforce.log",
    "spray": "auth_spray.log",
    "sudo": "auth_sudo_abuse.log",
    "normal": "auth_normal.log",
}
PUBLIC = {DEFAULT_PUBLIC_DATASET.name: DEFAULT_PUBLIC_DATASET, "Linux_2k.log": BASE_DIR / "Linux_2k.log"}
MAX_LINES = 50_000
MAX_LINE_LENGTH = 8192


def error(message, code=400):
    return jsonify(status="error", message=message), code


@app.before_request
def check_origin():
    # Browser clients use same-origin requests. Local CLI clients can omit Origin.
    if request.method == "POST" and request.headers.get("Origin", request.host_url[:-1]) != request.host_url[:-1]:
        return error("Cross-origin writes are disabled.", 403)


@app.after_request
def protect_data(response):
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.errorhandler(HTTPException)
def http_error(exc):
    if exc.code == 413:
        return error("Uploaded file exceeds the 5 MB request limit.", 413)
    return error(exc.name, exc.code)


@app.errorhandler(Exception)
def internal_error(exc):
    logger.exception("Dashboard request failed")
    return error("Unable to process the request. Check the local service log.", 500)


def available(path):
    return not path.is_symlink() and path.is_file() and os.access(path, os.R_OK)


@app.get("/api/sources")
def api_sources():
    return jsonify(status="success", sources={
        "samples": [{"id": name, "key": key, "name": name}
                    for key, name in SAMPLES.items() if available(SAMPLE_LOG_DIR / name)],
        "public_datasets": [{"id": name, "name": name, "path": str(path),
                             "source": "LogHub OpenSSH" if name == DEFAULT_PUBLIC_DATASET.name else "LogHub Linux 2K"}
                            for name, path in PUBLIC.items() if available(path)],
        "system_logs": [{"id": p.name, "path": str(p)} for p in SYSTEM_LOG_PATHS if available(p)],
    })


@app.get("/api/runs")
def api_runs():
    return jsonify(status="success", runs=db.recent_runs())


@app.get("/api/stats")
def api_stats():
    stats = db.get_summary_stats(run_id=request.args.get("run_id") or None)
    run = stats["last_run"] or {}
    stats["log_source"] = {
        "path": run.get("log_source_used"), "filename": run.get("source_name"),
        "source_type": run.get("source_type"), "is_fallback": False,
    }
    stats["ml"] = summarize(db, stats["active_run_id"], request.args.get("baseline_run_id"))
    return jsonify(status="success", data=stats)


def query_options():
    run_id = request.args.get("run_id")
    if not run_id:
        latest = db.recent_runs(limit=1)
        run_id = latest[0]["run_id"] if latest else None
    return {
        "run_id": run_id,
        "limit": min(500, max(1, request.args.get("limit", 100, type=int))),
        "offset": min(10_000_000, max(0, request.args.get("offset", 0, type=int))),
    }


@app.get("/api/alerts")
def api_alerts():
    alerts = db.get_alerts(
        **query_options(),
        severity=request.args.get("severity"),
        rule_id=request.args.get("rule_id"),
        source_ip=request.args.get("src_ip") or request.args.get("source_ip"),
    )
    return jsonify(status="success", count=len(alerts), alerts=alerts)


@app.get("/api/events")
def api_events():
    window = None
    keys = ("window_start", "window_host", "window_source")
    if any(k in request.args for k in keys):
        stamp, host, source = (request.args.get(k, "") for k in keys)
        try:
            start = datetime.fromisoformat(stamp)
            end = start + timedelta(minutes=5)
        except (ValueError, OverflowError):
            return error("Invalid authentication window.")
        if not host or not source or start.tzinfo or start.minute % 5 or start.second or start.microsecond:
            return error("Specify a host, source and aligned five-minute start.")
        window = (start.isoformat(), end.isoformat(), host, source, TYPES)
    events = db.get_events(
        **query_options(), window=window,
        event_type=request.args.get("event_type"), source_type=request.args.get("source_type"),
        src_ip=request.args.get("src_ip"), search=request.args.get("search"),
    )
    return jsonify(status="success", count=len(events), events=events)


def analyze(stream, filename, source_type):
    """Parse a bounded stream once. No second copy of an upload is stored on disk."""
    raw = stream.read(MAX_UPLOAD_SIZE_BYTES + 1)
    if len(raw) > MAX_UPLOAD_SIZE_BYTES:
        return error("File exceeds 5 MB. Select a smaller log excerpt.", 413)
    if not raw.strip():
        return error("The log file is empty.")
    if b"\0" in raw:
        return error("Expected a text log.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return error("Expected a UTF-8 text log.")
    if max(text.count("\n"), text.count("\r")) > MAX_LINES:
        return error("Limit is 50,000 lines per analysis.", 413)
    lines = text.splitlines()
    if len(lines) > MAX_LINES or any(len(line) > MAX_LINE_LENGTH for line in lines):
        return error("Limit is 50,000 lines and 8,192 characters per line.", 413)
    run_id = "run_" + uuid.uuid4().hex
    events, stats = LogParser().parse_lines_with_stats(
        lines, source_type=source_type, source_name=filename, run_id=run_id,
    )
    with db.analysis_transaction() as writer:
        writer.insert_events(events)
        alerts = DetectionEngine(db_mgr=writer).analyze_events(events)
        writer.record_metrics(
            lines_processed=len(lines), events_parsed=len(events), alerts_generated=len(alerts),
            log_source=filename, unparsed_lines=stats["unparsed_count"],
            skipped_lines=stats["skipped_count"], coverage_pct=stats["coverage_pct"],
            is_supported_format=stats["is_supported_format"], source_type=source_type,
            source_name=filename, run_id=run_id,
        )
    metrics = {
        "run_id": run_id, "lines": len(lines), "events": len(events),
        "unparsed": stats["unparsed_count"], "skipped": stats["skipped_count"],
        "coverage_pct": stats["coverage_pct"], "is_supported_format": stats["is_supported_format"],
        "alerts": len(alerts), "log_source": filename, "source_type": source_type,
        "is_fallback": False, "event_type_counts": stats["event_types"],
        "is_partially_unsupported": not stats["is_supported_format"],
        "is_completely_unsupported": not events,
    }
    return jsonify(status="success", message=f"Parsed {len(events)} events and recorded {len(alerts)} alerts.",
                   metrics=metrics, alerts=alerts[:500], alerts_truncated=len(alerts) > 500)


@app.post("/api/analyze-upload")
def api_analyze_upload():
    upload = request.files.get("file") or request.files.get("log_file")
    if not upload or not upload.filename:
        return error("No log file provided.")
    name = secure_filename(upload.filename)
    if Path(name).suffix.lower() not in ALLOWED_UPLOAD_EXTENSIONS:
        return error("Unsupported file extension. Expected a log or text file.")
    return analyze(upload.stream, name, SOURCE_TYPE_CUSTOM)


@app.post("/api/scan")
def api_scan():
    """Only read explicitly registered sources, never a path supplied by the browser."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return error("Expected a JSON object.")
    keys = ("sample", "source_type", "public_dataset", "log_file")
    if any(data.get(k) is not None and not isinstance(data[k], str) for k in keys):
        return error("Invalid source selector.")
    kind = data.get("source_type")
    sample, public, log_file = data.get("sample"), data.get("public_dataset"), data.get("log_file")
    if sum(map(bool, [sample, public, log_file])) > 1:
        return error("Choose just one log source.")
    if log_file in ("Linux_2k", "Linux_2k.log"):
        public, log_file = "Linux_2k.log", None
    if log_file or kind == SOURCE_TYPE_SYSTEM:
        kind = SOURCE_TYPE_SYSTEM
        path = next((p for p in SYSTEM_LOG_PATHS if (not log_file or str(p) == log_file)
                     and available(p)), None)
    elif public or kind == SOURCE_TYPE_PUBLIC:
        kind = SOURCE_TYPE_PUBLIC
        path = PUBLIC.get("Linux_2k.log" if public == "Linux_2k" else public or DEFAULT_PUBLIC_DATASET.name)
    elif kind in (None, SOURCE_TYPE_SAMPLE):
        kind = SOURCE_TYPE_SAMPLE
        name = SAMPLES.get(sample or "mixed", sample)
        path = SAMPLE_LOG_DIR / name if name in SAMPLES.values() else None
    else:
        return error("Unrecognized source type.")
    if not path or not available(path):
        return error("Source unavailable. Select an available source or upload a file.")
    with path.open("rb") as stream:
        return analyze(stream, path.name, kind)


@app.post("/api/reset")
def api_reset():
    db.clear_all()
    return jsonify(status="success", message="All security log data reset successfully.")


if __name__ == "__main__":
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG, use_reloader=False)
