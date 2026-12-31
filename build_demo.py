"""Build the sample dashboard and private client-side analyzer for Pages."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
SAMPLES = {
    "mixed": "Mixed activity",
    "normal": "Normal sign-ins",
    "bruteforce": "Repeated failures",
    "spray": "Multiple accounts",
    "sudo": "Sudo activity",
}


def generate(client):
    runs = {}
    cases = {}
    for key, label in SAMPLES.items():
        response = client.post("/api/scan", json={"source_type": "SAMPLE_LOG", "sample": key})
        if response.status_code != 200:
            raise RuntimeError(f"Unable to analyze {key}")
        metrics = response.json["metrics"]
        if metrics["is_fallback"] or metrics["source_type"] != "SAMPLE_LOG":
            raise RuntimeError("Only synthetic samples may be published")
        runs[key] = metrics["run_id"]
        cases[key] = {"label": label, "comparisons": {}}

    def read(endpoint, **params):
        res = client.get("/api/" + endpoint, query_string=params)
        if res.status_code != 200:
            raise RuntimeError(f"Error reading {endpoint}")
        return res.json

    for key, run in runs.items():
        item = cases[key]
        stats = read("stats", run_id=run)["data"]
        item["stats"] = stats
        for collection in ("alerts", "events"):
            rows = read(collection, run_id=run, limit=500)[collection]
            if len(rows) != stats["total_" + collection]:
                raise RuntimeError("Sample exceeded static page limit")
            for row in rows:
                for field in ("created_at", "run_id", "fingerprint", "evidence_json"):
                    row.pop(field, None)
            item[collection] = rows
        for other, reference in runs.items():
            if key != other:
                item["comparisons"][other] = read(
                    "stats", run_id=run, baseline_run_id=reference
                )["data"]["ml"]
    return cases


def replace_section(text, start, end, replacement=""):
    left = text.index(start)
    right = text.index(end, left)
    return text[:left] + replacement + text[right:]


def build():
    import config
    with TemporaryDirectory() as tmp:
        # Redirect the default DB before importing the Flask application.
        config.DB_PATH = Path(tmp) / "samples.db"
        import dashboard.app as server
        server.db = server.DatabaseManager(db_file=config.DB_PATH)
        client = server.app.test_client()
        cases = generate(client)
        html = client.get("/").get_data(as_text=True)

    output = ROOT / "_site"
    output.mkdir(exist_ok=True)
    from novelty import demo_reference, FEATURES, MAX_PROTOTYPES, THRESHOLD
    settings = dict(normal=[w.counts for w in demo_reference()], features=FEATURES,
                    maximum=MAX_PROTOTYPES, threshold=THRESHOLD)
    for name in ("private.html", "private.css", "private.js"):
        content = (ROOT / name).read_text()
        if name.endswith(".js"):
            content = content.replace("/*MODEL*/null", json.dumps(settings))
        (output / name).write_text(content)
    static = ROOT / "dashboard/static"
    js = (static / "js/dashboard.js").read_text()
    js = replace_section(js, "async function api(", "function error(")
    js = replace_section(js, "async function analyze()", "function clearFilters()")
    js = replace_section(js, "$('new').onclick", "$('refresh').onclick",
                         "for(const el of document.querySelectorAll('[data-close]')) "
                         "el.onclick=()=>el.closest('dialog').close();\n")
    js = js.replace("r.source_name+' · '+r.run_timestamp", "r.source_name")
    data = json.dumps(cases, separators=(",", ":"))
    prefix = f"const cases={data};\nconst types={json.dumps(server.TYPES)};\n"
    adapter = (ROOT / "demo.js").read_text()
    (output / "app.js").write_text("'use strict';\n" + prefix + adapter + "\n" + js)
    (output / "style.css").write_bytes((static / "css/style.css").read_bytes())
    repo = "https://github.com/parthkotadiya36/LogSentinel"
    html = html.replace("/static/css/style.css", "./style.css").replace("/static/js/dashboard.js", "./app.js")
    html = replace_section(html, '<button id="new"', '<small>WORKSPACE',
                           f'<a class="mint project" href="{repo}">View on GitHub</a>')
    html = replace_section(html, "<aside>", "</aside>", "<aside><b><i></i>Interactive demo</b>")
    html = replace_section(html, '<dialog id="input"', '<dialog id="inspector"')
    html = replace_section(html, '<div id="empty"', '<div id="overview"', '<div id="empty" hidden></div>')
    html = replace_section(html, "<footer", "</main>",
                           f'<footer>Sample scores are precomputed. <a href="{repo}#try-it-locally">'
                           'Get the full Python app →</a></footer>')
    html = replace_section(html, '<label>Source<select id="origin">', '</select>',
                           '<label hidden>Source<select id="origin"><option value="">Sample logs</option>')
    html = html.replace("Analysis run", "Demo scenario").replace("Security Overview Dashboard", "Interactive demo")
    html = html.replace('<div class="row tools">', '''
<div class="tour"><a class="mint project" href="./private.html">Analyze my log →</a><span>Private, in-browser ML. The dashboard below uses synthetic samples.</span></div>
<div class="row tools">''')
    html = html.replace("</head>", """<style>
.project {text-align:center;padding:11px;border-radius:10px;font-size:14px}
.tour {display:flex;align-items:center;gap:14px;flex-wrap:wrap;background:#202b24;padding:12px 16px;border-radius:12px;color:#d0d9d4;font-size:14px;margin-bottom:12px}
.tour strong {color:var(--accent);margin-right:10px}
.filters:has(#origin) {grid-template-columns:2fr 1fr}
@media(max-width:720px){.project{font-size:12px;padding:9px}.filters:has(#origin){grid-template-columns:1fr}}
</style></head>""")
    if any(tag in html for tag in ('type="file"', '/static/', 'Clear history', 'New analysis')) or "fetch(" in js:
        raise RuntimeError("Unexpected local controls in demo")
    (output / "index.html").write_text(html)


if __name__ == "__main__":
    build()
