"""
LogSentinel — Command-Line Interface (CLI)
Provides administrative commands for ingesting logs, executing threat scans,
viewing database statistics, resetting lab data, and exporting threat reports (JSON/CSV).
"""

import sys
import os
import json
import csv
import uuid
import argparse
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any, List

from config import (
    BASE_DIR,
    SAMPLE_LOG_DIR,
    PUBLIC_DATASET_DIR,
    MIN_SUPPORTED_COVERAGE_PCT,
)
from collector import LogCollector
from parser import LogParser
from db import DatabaseManager
from engine import DetectionEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("LogSentinel.CLI")

# ANSI Color Helpers
COLOR_RED = "\033[91m"
COLOR_MAGENTA = "\033[95m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_GREEN = "\033[92m"
COLOR_BOLD = "\033[1m"
COLOR_RESET = "\033[0m"


def colorize_severity(severity: str, use_color: bool = True) -> str:
    """Formats severity string with ANSI colors if terminal supports colors."""
    if not use_color:
        return severity
    sev_upper = severity.upper()
    if sev_upper == "CRITICAL":
        return f"{COLOR_RED}{sev_upper}{COLOR_RESET}"
    elif sev_upper == "HIGH":
        return f"{COLOR_MAGENTA}{sev_upper}{COLOR_RESET}"
    elif sev_upper == "MEDIUM":
        return f"{COLOR_YELLOW}{sev_upper}{COLOR_RESET}"
    elif sev_upper == "LOW":
        return f"{COLOR_CYAN}{sev_upper}{COLOR_RESET}"
    return severity


def is_color_supported() -> bool:
    """Returns True if stdout is an interactive TTY supporting color output."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.getenv("NO_COLOR")


def run_scan(
    log_path: Optional[str] = None,
    source_type: Optional[str] = None,
    db_mgr: Optional[DatabaseManager] = None,
    export_json_path: Optional[str] = None,
    export_csv_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes the full collection, parsing, DB storage, and threat detection pipeline.
    Optionally exports scan results to JSON or CSV files.
    """
    db = db_mgr or DatabaseManager()
    run_id = f"run_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"

    # 1. Collect log lines & metadata
    try:
        collector = LogCollector(target_path=log_path, source_type=source_type)
        source_info = collector.get_source_info()
        lines = list(collector.stream_lines())
    except FileNotFoundError as fnf_err:
        print(f"\n[ERROR] Unable to read log file: {fnf_err}")
        return {"success": False, "error": str(fnf_err), "alerts": []}
    except Exception as err:
        print(f"\n[ERROR] Log collection error: {err}")
        return {"success": False, "error": str(err), "alerts": []}

    use_color = is_color_supported()
    source_name = Path(source_info["path"]).name

    print(f"\n==================================================")
    print(f" LogSentinel Security Log Scan")
    print(f"==================================================")
    print(f" Run ID        : {run_id}")
    print(f" Source Type   : {source_info['source_type']}")
    print(f" Source Path   : {source_info['path']}")
    print(f" Fallback      : {source_info['is_fallback']}")
    print(f" Lines Read    : {len(lines)}")
    print(f"==================================================")

    # 2. Parse log lines with format-aware sub-parsers and stats tracking
    parser = LogParser()
    parsed_events, parse_stats = parser.parse_lines_with_stats(
        lines,
        source_type=source_info["source_type"],
        source_name=source_name,
        run_id=run_id,
    )

    cov_color = COLOR_GREEN if parse_stats["is_supported_format"] else COLOR_YELLOW
    if not use_color:
        cov_color = ""

    print(f"\n--- PARSING ACCOUNTING SUMMARY ---")
    print(f" Total Raw Lines      : {parse_stats['total_lines']}")
    print(f" Non-empty Log Lines  : {parse_stats['total_nonempty_lines']}")
    print(f" Successfully Parsed  : {parse_stats['parsed_count']}")
    print(f" Unparsed Lines       : {parse_stats['unparsed_count']}")
    print(f" Skipped Comment Lines: {parse_stats['skipped_count']}")
    print(f" Parsing Coverage     : {cov_color}{parse_stats['coverage_pct']:.2f}%{COLOR_RESET if use_color else ''}")

    print(f"\n--- EVENT TYPE BREAKDOWN ---")
    for etype, count in parse_stats["event_types"].items():
        if count > 0:
            print(f"   - {etype:<20s}: {count}")

    # Quality Warning Banner if parsing coverage < 98%
    if not parse_stats["is_supported_format"]:
        print(f"\n{COLOR_YELLOW}==================================================")
        print(f" [!] QUALITY WARNING: Unsupported or partially supported log format detected.")
        print(f"   - Detected Coverage: {parse_stats['coverage_pct']:.2f}% (Target: >= {MIN_SUPPORTED_COVERAGE_PCT}%)")
        print(f"   - Unparsed Lines   : {parse_stats['unparsed_count']}")
        print(f"   - Recommendation   : Ensure log file matches supported standard Linux syslog, OpenSSH, PAM, or sudo formats.")
        print(f"=================================================={COLOR_RESET}")

    # 3. Store parsed events in SQLite database
    db.insert_events(parsed_events)

    # 4. Run Detection Engine
    engine = DetectionEngine(db_mgr=db)
    alerts = engine.analyze_events(parsed_events)

    # 5. Record run metrics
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
        source_name=source_name,
        run_id=run_id,
    )

    # Calculate severity counts
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        sev = a.get("severity", "LOW").upper()
        if sev in sev_counts:
            sev_counts[sev] += 1

    print(f"\n[!] Generated {len(alerts)} Security Alerts")
    print("Severity Breakdown:")
    for sev, count in sev_counts.items():
        colored_sev = colorize_severity(sev, use_color)
        print(f"   - {colored_sev:<18}: {count}")

    # Display Alerts Details
    if alerts:
        print("\n" + "=" * 80)
        print(" DETECTED SECURITY ALERTS")
        print("=" * 80)
        for alert in alerts:
            sev_str = colorize_severity(alert.get("severity", "LOW"), use_color)
            print(f"[{sev_str}] {alert.get('rule_id')} — {alert.get('rule_name')}")
            print(f"  Timestamp      : {alert.get('timestamp')}")
            print(f"  Source IP      : {alert.get('source_ip') or 'N/A'}")
            print(f"  Target User    : {alert.get('target_user') or 'N/A'}")
            print(f"  Event Count    : {alert.get('event_count')}")
            print(f"  Description    : {alert.get('description')}")
            if alert.get("recommendation"):
                print(f"  Recommendation : {alert.get('recommendation')}")
            print("-" * 80)

    # Handle Exports if requested
    if export_json_path:
        export_to_json(export_json_path, source_info, parsed_events, alerts, db, run_id=run_id)

    if export_csv_path:
        export_to_csv(export_csv_path, alerts)

    return {
        "success": True,
        "run_id": run_id,
        "lines": parse_stats["total_lines"],
        "events": len(parsed_events),
        "alerts": len(alerts),
        "coverage_pct": parse_stats["coverage_pct"],
        "is_supported_format": parse_stats["is_supported_format"],
        "source": source_info["path"],
        "source_type": source_info["source_type"],
        "severity_counts": sev_counts,
        "alert_list": alerts,
    }


def show_stats(db_mgr: Optional[DatabaseManager] = None) -> Dict[str, Any]:
    """Prints current database statistics and metrics."""
    db = db_mgr or DatabaseManager()
    stats = db.get_summary_stats()
    use_color = is_color_supported()

    print("\n==================================================")
    print(" LogSentinel Database Summary Statistics")
    print("==================================================")
    if stats.get("active_run_id"):
        print(f" Active Run ID        : {stats['active_run_id']}")
    print(f" Total Events Parsed  : {stats['total_events']}")
    print(f" Total Alerts Raised  : {stats['total_alerts']}")
    print(f" Last Run Coverage    : {stats.get('coverage_pct', 100.0):.2f}%")
    print(f" Format Supported     : {stats.get('is_supported_format', True)}")

    print("\n Severity Breakdown:")
    for sev, count in stats["severity_counts"].items():
        colored_sev = colorize_severity(sev, use_color)
        print(f"   - {colored_sev:<18}: {count}")

    print("\n Rule Detections Breakdown:")
    for rule, count in stats.get("rule_counts", {}).items():
        print(f"   - {rule:<12}: {count}")

    print("\n Log Source Type Breakdown:")
    for stype, count in stats.get("source_type_counts", {}).items():
        print(f"   - {stype:<15}: {count}")

    print("\n Top Targeted Users:")
    if stats["top_targeted_users"]:
        for item in stats["top_targeted_users"]:
            print(f"   - {item['username']:<15}: {item['count']} failures")
    else:
        print("   - None recorded")

    print("\n Top Attacking IPs:")
    if stats["top_attacking_ips"]:
        for item in stats["top_attacking_ips"]:
            print(f"   - {item['src_ip']:<15}: {item['count']} failures")
    else:
        print("   - None recorded")
    print("==================================================\n")
    return stats


def export_to_json(
    filepath: str,
    source_info: Dict[str, Any],
    parsed_events: List[Any],
    alerts: List[Dict[str, Any]],
    db: DatabaseManager,
    run_id: Optional[str] = None,
) -> bool:
    """Exports scan results, source metadata, stats, and alerts to a JSON file."""
    try:
        out_path = Path(filepath).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)

        serializable_alerts = []
        for a in alerts:
            alert_copy = dict(a)
            if isinstance(alert_copy.get("timestamp"), datetime):
                alert_copy["timestamp"] = alert_copy["timestamp"].isoformat()
            serializable_alerts.append(alert_copy)

        report = {
            "generated_at": datetime.now().isoformat(),
            "run_id": run_id,
            "source_info": {
                "path": str(source_info.get("path")),
                "source_type": source_info.get("source_type"),
                "is_fallback": source_info.get("is_fallback"),
            },
            "metrics": {
                "events_parsed": len(parsed_events),
                "alerts_generated": len(alerts),
            },
            "summary_stats": db.get_summary_stats(run_id=run_id),
            "alerts": serializable_alerts,
        }

        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        print(f"[+] Successfully exported scan report to JSON: {out_path}")
        return True
    except Exception as e:
        print(f"[ERROR] Failed to export JSON report to '{filepath}': {e}")
        return False


def export_to_csv(filepath: str, alerts: List[Dict[str, Any]]) -> bool:
    """Exports generated alerts to a CSV file."""
    try:
        out_path = Path(filepath).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)

        fieldnames = [
            "id",
            "timestamp",
            "rule_id",
            "rule_name",
            "severity",
            "source_ip",
            "target_user",
            "event_count",
            "description",
            "recommendation",
            "evidence_json",
            "source_name",
            "run_id",
        ]

        with open(out_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for a in alerts:
                ts = a.get("timestamp")
                if isinstance(ts, datetime):
                    ts = ts.isoformat()

                ev_json = a.get("evidence")
                if isinstance(ev_json, dict):
                    ev_json = json.dumps(ev_json)

                row = {
                    "id": a.get("id", ""),
                    "timestamp": ts or "",
                    "rule_id": a.get("rule_id", ""),
                    "rule_name": a.get("rule_name", ""),
                    "severity": a.get("severity", ""),
                    "source_ip": a.get("source_ip", ""),
                    "target_user": a.get("target_user", ""),
                    "event_count": a.get("event_count", 1),
                    "description": a.get("description", ""),
                    "recommendation": a.get("recommendation", ""),
                    "evidence_json": ev_json or "",
                    "source_name": a.get("source_name", ""),
                    "run_id": a.get("run_id", ""),
                }
                writer.writerow(row)

        print(f"[+] Successfully exported alerts to CSV: {out_path}")
        return True
    except Exception as e:
        print(f"[ERROR] Failed to export CSV report to '{filepath}': {e}")
        return False


def main():
    parser = argparse.ArgumentParser(
        description=(
            "LogSentinel — Security Log Monitoring & Threat Detection CLI Tool\n"
            "Analyzes Linux authentication logs, parses events, correlates threats using sliding windows,\n"
            "stores persistent laboratory security evidence in SQLite, and exports threat reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-s",
        "--scan",
        action="store_true",
        help="Run threat detection scan on auto-detected system log or specified target file",
    )
    parser.add_argument(
        "-l",
        "--log-file",
        type=str,
        help="Path to specific custom log file to analyze (e.g. /var/log/auth.log or Linux_2k.log)",
    )
    parser.add_argument(
        "--sample-attack",
        type=str,
        choices=["normal", "bruteforce", "spray", "sudo", "mixed"],
        help="Run threat scan on a synthetic laboratory log scenario (simulated lab logs only)",
    )
    parser.add_argument(
        "--public-dataset",
        type=str,
        nargs="?",
        const="openssh_sample.log",
        help="Analyze open-source LogHub public benchmark dataset (defaults to openssh_sample.log, supports Linux_2k.log)",
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Display summary database statistics and threat metrics",
    )
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Reset LogSentinel laboratory database (clears events, alerts, and metrics)",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Bypass interactive confirmation prompt when resetting database",
    )
    parser.add_argument(
        "--export-json",
        type=str,
        help="Path to export scan results and threat summary to a JSON file",
    )
    parser.add_argument(
        "--export-csv",
        type=str,
        help="Path to export generated alerts table to a CSV file",
    )

    args = parser.parse_args()

    # Handle Reset
    if args.reset:
        if not args.force and sys.stdin.isatty():
            confirm = input("Are you sure you want to reset LogSentinel lab database? [y/N]: ")
            if confirm.lower() not in ("y", "yes"):
                print("Database reset operation cancelled.")
                sys.exit(0)

        db = DatabaseManager()
        db.clear_all()
        print("[+] LogSentinel laboratory database reset successfully.")
        sys.exit(0)

    # Handle Stats
    if args.stats:
        show_stats()
        sys.exit(0)

    # Handle Public Dataset Scenarios
    if args.public_dataset:
        dataset_filename = args.public_dataset or "openssh_sample.log"

        # Check root workspace first (e.g. Linux_2k.log) or PUBLIC_DATASET_DIR
        target = PUBLIC_DATASET_DIR / dataset_filename
        if not target.exists() and (BASE_DIR / dataset_filename).exists():
            target = BASE_DIR / dataset_filename

        print(f"\n[+] Analyzing LogHub public dataset: {dataset_filename}")
        res = run_scan(
            log_path=str(target),
            source_type="PUBLIC_DATASET",
            export_json_path=args.export_json,
            export_csv_path=args.export_csv,
        )
        if not res.get("success"):
            sys.exit(1)
        sys.exit(0)

    # Handle Sample Attack Scenarios
    if args.sample_attack:
        sample_map = {
            "normal": SAMPLE_LOG_DIR / "auth_normal.log",
            "bruteforce": SAMPLE_LOG_DIR / "auth_bruteforce.log",
            "spray": SAMPLE_LOG_DIR / "auth_spray.log",
            "sudo": SAMPLE_LOG_DIR / "auth_sudo_abuse.log",
            "mixed": SAMPLE_LOG_DIR / "auth_mixed_attack.log",
        }
        target = sample_map[args.sample_attack]
        print(f"\n[+] Running synthetic laboratory scenario: {args.sample_attack}")
        res = run_scan(
            log_path=str(target),
            source_type="SAMPLE_LOG",
            export_json_path=args.export_json,
            export_csv_path=args.export_csv,
        )
        if not res.get("success"):
            sys.exit(1)
        sys.exit(0)

    # Default Scan action (either with --log-file or auto-detected system/sample fallback)
    target_path = args.log_file
    res = run_scan(
        log_path=target_path,
        export_json_path=args.export_json,
        export_csv_path=args.export_csv,
    )
    if not res.get("success"):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
