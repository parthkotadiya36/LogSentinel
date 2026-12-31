"""One-class nearest-neighbor model over five-minute authentication windows."""

from collections import Counter, defaultdict
from datetime import datetime
from functools import lru_cache
from math import dist, log2
from typing import NamedTuple

from config import SAMPLE_LOG_DIR
from parser import LogParser

FEATURES = ("failed logins", "invalid users", "successful logins",
            "sudo failures", "sudo commands", "distinct accounts")
TYPES = ("AUTH_FAILURE", "INVALID_USER", "AUTH_SUCCESS", "SUDO_FAILURE", "SUDO_EXEC")
MAX_PROTOTYPES = 128
THRESHOLD = 1.75


class Window(NamedTuple):
    start: str
    host: str
    source: str
    counts: tuple


def windows(rows):
    """Rows are mappings. Ignore session noise and do not use identifiers as features."""
    counts = defaultdict(Counter)
    accounts = defaultdict(set)
    for row in rows:
        kind = row["event_type"]
        if kind not in TYPES:
            continue
        ts = datetime.fromisoformat(row["timestamp"])
        bucket = ts.replace(minute=ts.minute // 5 * 5, second=0, microsecond=0)
        key = bucket.isoformat(), row["hostname"] or "unknown", row["src_ip"] or "local"
        counts[key][kind] += 1
        if row["username"]:
            accounts[key].add(row["username"])
    return [Window(*k, tuple(c[t] for t in TYPES) + (len(accounts[k]),))
            for k, c in sorted(counts.items())]


@lru_cache(maxsize=1)
def demo_reference():
    lines = (SAMPLE_LOG_DIR / "auth_normal.log").read_text(encoding="utf-8").splitlines()
    events, _ = LogParser().parse_lines_with_stats(lines)
    return windows(event.to_dict() for event in events)


def transform(counts):
    return tuple(log2(1 + value) for value in counts)


def score(target, reference, baseline_name):
    """Fit prototypes from a separate reference and rank by nearest distance."""
    freq = Counter(w.counts for w in reference)
    prototypes = [(transform(v), v) for v in sorted(freq, key=lambda x: (-freq[x], x))[:MAX_PROTOTYPES]]
    result = {
        "model": "Nearest-neighbor novelty", "baseline_name": baseline_name,
        "baseline_windows": len(reference), "prototypes": len(prototypes),
        "threshold": THRESHOLD, "windows": len(target), "unusual": 0, "top": [],
        "state": "invalid_baseline" if not prototypes else ("ready" if target else "no_events"),
    }
    if not target or not prototypes:
        return result

    @lru_cache(maxsize=2048)
    def nearest(counts):
        vector = transform(counts)
        neighbor, raw = min(prototypes, key=lambda p: dist(vector, p[0]))
        differences = sorted(range(len(FEATURES)),
                             key=lambda i: abs(vector[i] - neighbor[i]), reverse=True)
        reasons = [f"{FEATURES[i]}: {counts[i]} vs {raw[i]}" for i in differences
                   if counts[i] != raw[i]]
        return dist(vector, neighbor), reasons[:3] or ["Matches a baseline pattern"]

    ranked = []
    for w in target:
        distance, reasons = nearest(w.counts)
        unusual = distance >= THRESHOLD
        result["unusual"] += int(unusual)
        ranked.append({
            "start": w.start, "host": w.host, "source": w.source,
            "events": sum(w.counts[:-1]), "distance": round(distance, 3),
            "reasons": reasons, "unusual": unusual,
        })
    result["top"] = sorted(ranked, key=lambda x: -x["distance"])[:5]
    return result


def summarize(db, run_id, baseline_id=None):
    """Read only the six fields needed. Never pass raw lines to the model."""
    sql = """SELECT timestamp, hostname, src_ip, username, event_type
             FROM events WHERE run_id IS ?"""
    with db.get_connection() as connection:
        target = windows(connection.execute(sql, (run_id,)))
        if baseline_id:
            name = connection.execute(
                "SELECT source_name FROM system_metrics WHERE run_id = ? ORDER BY id DESC LIMIT 1",
                (baseline_id,),
            ).fetchone()
            if name is None or baseline_id == run_id:
                return score(target, [], "Select a different trusted run")
            reference = windows(connection.execute(sql, (baseline_id,)))
            return score(target, reference, name[0] or "Selected run")
    return score(target, demo_reference(), "auth_normal.log (demo)")
