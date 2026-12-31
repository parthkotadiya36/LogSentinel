"""Exercise the real local application with only isolated sample data."""
import json
import os
from pathlib import Path
from threading import Thread

import pytest
from werkzeug.serving import make_server

import dashboard.app as server

pytestmark = pytest.mark.skipif(os.getenv("LOGSENTINEL_BROWSER") != "1",
                                reason="Set LOGSENTINEL_BROWSER=1 with Playwright installed")


@pytest.mark.parametrize("width", [1440, 375])
def test_dashboard(tmp_path, monkeypatch, width):
    from playwright.sync_api import sync_playwright, expect

    monkeypatch.setattr(server, "db", server.DatabaseManager(db_file=tmp_path / "logs.db"))
    http = make_server("127.0.0.1", 0, server.app)
    worker = Thread(target=http.serve_forever, daemon=True)
    worker.start()
    errors = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page(viewport={"width": width, "height": 1000})
            page.set_default_timeout(4000)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{http.server_port}")
            page.click("#try")
            expect(page.locator("#signal")).to_contain_text("3 unusual")
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            if os.getenv("LOGSENTINEL_PREVIEW"):
                page.screenshot(path=str(Path(os.environ["LOGSENTINEL_PREVIEW"]) / f"logs-{width}.png"))
            with page.expect_download() as info:
                page.click("#export")
            raw = info.value.path().read_text()
            assert json.loads(raw)["total_events"] == 29
            assert "172.16." not in raw and "raw_line" not in raw and "hostname" not in raw
            page.locator(".window").first.click()
            expect(page.locator("#event-list tbody tr")).to_have_count(16)
            assert page.evaluate("document.body.scrollWidth <= innerWidth")
            page.get_by_text("Alerts", exact=True).click()
            page.locator("#alert-list button", has_text="Inspect").first.click()
            expect(page.locator("#inspector")).to_be_visible()
            page.keyboard.press("Escape")
            page.click("#new")
            page.select_option("#scenario", "normal")
            page.click("#submit")
            expect(page.locator("#signal")).to_contain_text("near the baseline")
            page.select_option("#run", index=1)
            expect(page.locator("#signal")).to_contain_text("3 unusual")
            page.select_option("#baseline", index=1)
            expect(page.locator("#baseline option:checked")).to_contain_text("auth_normal")
            page.click("#new")
            page.select_option("#scenario", "public")
            page.click("#submit")
            expect(page.locator("#run option:checked")).to_contain_text("openssh_sample")
            page.click("#new")
            page.select_option("#scenario", "upload")
            page.set_input_files("input[type=file]", Path(__file__).parents[1] / "samples/auth_spray.log")
            page.click("#submit")
            expect(page.locator("#run option:checked")).to_contain_text("auth_spray.log")
            page.on("dialog", lambda dialog: dialog.accept())
            page.click("#reset")
            expect(page.locator("#try")).to_be_visible()
            assert not errors, errors
            browser.close()
    finally:
        http.shutdown()
        worker.join()
        http.server_close()
