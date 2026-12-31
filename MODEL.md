# Authentication novelty model

**Question** — Which five-minute intervals look different from a trusted example? The dashboard ranks activity for manual review. Existing deterministic rules still generate the alerts. No account is blocked, and a model result alone cannot establish that an incident occurred.

## Choose a reference

1. Analyze a representative, reviewed log from the environment you monitor. Use a period that covers routine activity, including ordinary login retries and administrative work.
2. Analyze a different log. Select the trusted run as the baseline. Avoid overlap, including uploading an identical file twice. The service rejects identical run IDs, but it cannot establish file independence.
3. Inspect the most distant windows. Each reason compares a count in the selected window with the nearest reference pattern. A count of 7 vs 1 means six extra events of that kind. The score is a distance, never a percentage or probability.
4. If routine events rank highly, investigate whether the reference is representative before expanding it. Never automatically treat an unreviewed upload as normal.

Without an explicit reference, the dashboard fits the model on the three authentication windows from the bundled synthetic normal sample. This deliberately small fixture demonstrates operation. It is inadequate for deployment decisions.

## Method

The implementation in [novelty.py](novelty.py) groups parsed events by host, source IP (or “local” for missing IP), and fixed five-minute time bucket. Explicit offsets are converted to UTC, and timestamps missing an offset are treated as UTC. Traditional syslog dates use the current year. Normalize historical, year-crossing or mixed-timezone logs before analysis.

Each window has six counts covering failed logins, invalid users, successful logins, sudo failures, sudo commands and distinct accounts. Session messages and unrelated system logs are excluded. Raw messages, account names, hostnames and addresses are not model features. The dashboard still displays source and host for investigation.

The one-class model learns the 128 most frequent distinct reference vectors, breaking ties lexicographically. It transforms counts with log₂(1 + count), then calculates Euclidean distance to the closest learned vector. The largest coordinate differences explain the result. A distance of at least 1.75 marks a window for review. This illustrative threshold is a heuristic. Changing the reference can change every prediction. Rare reference patterns beyond the cap may score as unusual. Missing IPs, bucket boundaries, parser gaps or an unrepresentative baseline can all distort the result.

## Reproducible checks

The reference was the bundled normal sample for all rows. The public files were evaluated separately and were not added to the repository.

| Input | Parsed events | Auth windows | Marked unusual |
|---|---:|---:|---:|
| Normal sample, reference self-check | 9 | 3 | 0 |
| Mixed sample | 29 | 4 | 3 |
| Bundled OpenSSH excerpt | 18 | 5 | 3 |
| Loghub Linux 2K | 2,000 | 62 | 57 |
| Loghub OpenSSH 2K | 2,000 | 64 | 54 |

The high flag rates on both public samples show how poorly the tiny demo reference represents other environments. No verified per-window incident labels were available. These counts measure model behavior and parser coverage. They do not estimate precision, recall or detection accuracy. For a meaningful evaluation, label windows independently, separate training and later test periods, and report false positives per day alongside precision and recall.

Optional benchmarks come from [Loghub](https://github.com/logpai/loghub). Follow the dataset terms. Place the raw [Linux](https://github.com/logpai/loghub/blob/master/Linux/Linux_2k.log) and [OpenSSH](https://github.com/logpai/loghub/blob/master/OpenSSH/OpenSSH_2k.log) files in the project root. The measured Git blob IDs were 66b94695fcf2bc3b876a7df6003c8d019eb354ef and 587f66b1ebf40fd59f385addc69a8b0671f34b9c respectively.

From the repository root in your terminal, run the following with the project environment active.

~~~sh
python -m pytest -q
python - <<'PY'
from pathlib import Path
from novelty import demo_reference, score, windows
from parser import LogParser

for path in [*sorted(Path("samples").glob("*.log")),
             Path("data/public/openssh_sample.log"), *sorted(Path(".").glob("*_2k.log"))]:
    events, _ = LogParser().parse_lines_with_stats(path.read_text(encoding="utf8").splitlines())
    assessment = score(windows(e.to_dict() for e in events), demo_reference(), "demo")
    print(path, len(events), assessment["windows"], assessment["unusual"])
PY
~~~

## API

- GET /api/runs lists the newest 30 run IDs and source labels.
- GET /api/stats?run_id=TARGET&baseline_run_id=REFERENCE returns the model summary under data.ml. The states are ready, no_events and invalid_baseline. Omit the baseline ID for the demo.
- GET /api/events accepts run_id and the three values window_start, window_host and window_source from a ranked result. Use limit (up to 500) and offset to paginate.
- GET /api/alerts and GET /api/events default to the latest analysis. Always pass the explicit run ID for linked queries.
- Uploaded files are parsed as UTF-8 text. The application does not retain a second uploaded file. SQLite stores parsed raw lines, metadata and alerts until reset. Treat the database, exports and local logs as sensitive. Use the dashboard only on a trusted local machine.
