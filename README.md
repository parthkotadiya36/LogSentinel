# LogSentinel

Review Linux sign-ins in five-minute windows. See which behavior differs from a trusted run, inspect the log lines behind it, and check whether a detection rule also fired.

**[Analyze your log privately](https://parthkotadiya36.github.io/LogSentinel/private.html)** · **[Try the interactive demo →](https://parthkotadiya36.github.io/LogSentinel/)** · No installation or sign-in needed.

Choose one of five synthetic scenarios. Select the first window in Mixed activity to inspect 16 failed logins, or switch to Normal sign-ins to compare. Sample scenarios use precomputed results. **Analyze my log** runs nearest-neighbor inference on your own data inside the browser.

[How the model works](MODEL.md) · [Sample logs](samples/) · [Report a problem](https://github.com/parthkotadiya36/LogSentinel/issues)

![LogSentinel showing 29 sample events, five rule alerts and three unusual windows](overview.png)

## Private browser analysis

Choose a UTF-8 Linux authentication log and optionally a separate trusted baseline. Files stay in the tab. The page uses no telemetry, storage or network API and displays counts and source line numbers instead of raw lines. Hostnames and source addresses appear on screen. Clear data or close the tab when finished. The host still sees ordinary page requests.

The browser recognizes common SSH, PAM and sudo authentication patterns. Check excluded line counts before interpreting a result. It uses the same six features, log scaling, prototype cap and threshold as the Python model. A distance is not an attack probability. Each file is limited to 5 MiB, 50,000 lines and 8,192 characters per line.

## Try it locally

Use a Linux terminal in the repository root with Python 3.11 or newer. The sample works without administrator privileges, system log access or a cloud account.

~~~sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python dashboard/app.py
~~~

Open [localhost](http://127.0.0.1:5000) and choose **Try mixed activity**. If you already have saved runs, use **New analysis → Mixed activity**.

1. Select the first ranked window. The sample contains 16 failed logins in that window. Review the original lines in Events.
2. Open **Alerts → Inspect** for the rule, evidence and recommended review. Rules cover repeated login failures, success after failures, multi-account attempts, sudo failures and spikes.
3. Analyze a separate, reviewed log from your environment. Choose the run you want to investigate under **Analysis run**, then choose the reviewed run under **Trusted baseline**.
4. **Save summary** downloads aggregate counts without addresses, usernames or raw lines. Review even aggregate exports before sharing.

## Interpreting a result

Rule alerts and model scores answer different questions. The nearest-neighbor model learns common combinations of six counts from the reference. It ranks five-minute windows by distance from those combinations. A large distance can reflect an unfamiliar workload, a different host configuration or an incident.

The built-in reference has just three windows. Against that reference, 57 of 62 Linux windows and 54 of 64 OpenSSH windows in two Loghub samples looked unusual. **Those are flag rates, not detection accuracy.** Use a reviewed baseline for real analysis. [Model details, evaluation inputs and limitations](MODEL.md).

## Input and privacy

- Use UTF-8 syslog text. The dashboard limits requests to 5 MB, 50,000 lines and 8,192 characters per line. Multipart overhead counts toward the request limit. File extensions do not convert structured formats to syslog.
- Each web analysis writes events, alerts and metrics in one transaction. The run selector shows the latest 30 runs. SQLite retains older data and parsed raw lines until cleared. **Clear history** removes all stored runs.
- The web API accepts named samples, known local sources and uploaded text. The terminal interface supports custom paths. Run `python cli.py --help` for local options.
- Keep the app bound to loopback. This is a single-user tool with no login layer. Never post logs, database files or identifying screenshots to issues.

## Reproduce the tests

From the same terminal and environment, run the core tests. The optional Linux dataset check skips when the external file is absent.

~~~sh
python -m pytest -q
~~~

For desktop and phone-width browser tests, run these in the same environment.

~~~sh
python -m pip install playwright
python -m playwright install chromium
LOGSENTINEL_BROWSER=1 python -m pytest -q tests/test_browser.py
~~~

Contributions with redacted or synthetic parsing examples are welcome. Include the expected event category, the observed category and a regression test.


## Public demo

GitHub Pages rebuilds the demo from `main`. Run `python build_demo.py` after installing the dependencies to generate `_site/`. Open `_site/index.html` in a browser. The build analyzes the five samples in a temporary database and packages only the dashboard and sample results. Search, filters and exports run in the browser. Choose private analysis for browser inference or the local Flask application for full rule alerts and saved runs.

To verify browser scoring against Python and check for network requests during analysis, install Playwright and its Chromium browser, build the site, then run `python check_private.py`.
