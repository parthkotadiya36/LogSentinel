"""Run after python build_demo.py with Playwright Chromium installed."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright, expect

from novelty import demo_reference, score, windows
from parser import LogParser


def vectors(path):
    logs = LogParser().parse_lines(path.read_text().splitlines())
    return windows(row.to_dict() for row in logs)


def exercise(page, url):
    errors, requests = [], []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.set_default_timeout(4000)
    page.goto(url)
    page.get_by_text("Analyze my log →").click()
    page.wait_for_load_state("load")
    page.on("request", lambda r: requests.append(r.url))
    for path in sorted(Path("samples").glob("*.log")):
        page.set_input_files("#target", path)
        for reference in [None, Path("samples/auth_spray.log")]:
            if reference == path:
                continue
            page.set_input_files("#reference", reference or [])
            page.click("#analyze")
            expect(page.locator("#report")).to_be_visible()
            expected = score(vectors(path), vectors(reference) if reference else demo_reference(), "test")
            observed = page.evaluate("results.map(({distance,unusual,source})=>({distance,unusual,source}))")
            assert observed == [{k: row[k] for k in ("distance","unusual","source")}
                                for row in expected["top"]], (path, observed, expected)
            assert page.evaluate("document.body.scrollWidth<=innerWidth")
    page.set_input_files("#target", "samples/auth_spray.log")
    page.set_input_files("#reference", "samples/auth_spray.log")
    page.click("#analyze")
    expect(page.locator("#status")).to_contain_text("different trusted log")
    page.click("#clear")
    for content, message in [(b"bad","No supported"),(b"\xff","UTF-8"),(b"a"*8193,"8,192"),
                             (b"b"*5242881,"5 MiB"),(b"x\n"*50001,"50,000"),(b"a\x00","Binary")]:
        page.set_input_files("#target", {"name":"bad.log","mimeType":"text/plain","buffer":content})
        page.click("#analyze")
        expect(page.locator("#status")).to_contain_text(message)
        expect(page.locator("#report")).to_be_hidden()
    content = b"2026-08-23T18:50:01+05:30 lab-only sshd[7]: Failed password for secret-marker from 192.0.2.11 port 1234 ssh2\n"*14
    page.set_input_files("#target", {"name":"secret-file.log","mimeType":"text/plain","buffer":content})
    page.click("#analyze")
    expect(page.locator("#ranked")).to_contain_text("13:20:00")
    assert "secret-marker" not in page.inner_text("body")
    page.click("#clear")
    assert "lab-only" not in page.content()
    assert page.evaluate("!results.length && !localStorage.length && !sessionStorage.length && !document.querySelector('#target').value")
    assert not requests and not errors, (requests,errors)


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1",0),partial(SimpleHTTPRequestHandler,directory="_site")) as server:
        Thread(target=server.serve_forever,daemon=True).start()
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            for width in [375,1440]:
                page = browser.new_page(viewport={"width":width,"height":930})
                exercise(page, f"http://127.0.0.1:{server.server_port}/")
                page.close()
                print(width, "passed")
            browser.close()
        server.shutdown()
