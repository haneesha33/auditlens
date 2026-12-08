"""Fallback: real browser screenshots for settings that have no API.

APIs are preferred (complete, reproducible). Some admin consoles have no API for a setting, so
this captures the page with headless Chromium, saves the HTML text next to the image, and, if the
config gives `expect_text`, turns the screenshot into a real test (pass if the text is on the page).

Pages behind a login use a saved browser session, created once on your Mac:
    python -m auditlens.collect login --url https://admin.example.com --state .auditlens-session.json
The session file is a credential: keep it out of git, and use a read-only account to create it.

Config (auditlens-evidence.yml):
    screenshots:
      - id: CF-90
        title: Security contact is published
        test: "security.txt is published and lists a contact."
        url: https://example.com/.well-known/security.txt
        expect_text: "Contact:"
        frameworks: {soc2: [CC2.3], iso27001: [A.5.5]}
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from .core import EvidenceRecord, Snapshots, error_record


def collect(items: list[dict], root: Path, now: datetime, env: dict, state_file: str | None = None) -> list[EvidenceRecord]:
    if not items:
        return []
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return [error_record(i["id"], "browser", i["url"], RuntimeError("Playwright is not installed"), now) for i in items]
    out = []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 1280, "height": 900}, device_scale_factor=2,
                                  storage_state=state_file if state_file and Path(state_file).exists() else None)
        page = ctx.new_page()
        for item in items:
            target = urlparse(item["url"]).netloc or "local-file"
            snaps = Snapshots(root, "browser", f"{item['id']}_{target}")
            try:
                page.goto(item["url"], wait_until="networkidle", timeout=30000)
                if item.get("wait_for"):
                    page.wait_for_selector(item["wait_for"], timeout=15000)
                img = snaps.dir / "page.png"
                page.screenshot(path=str(img), full_page=True)
                text = page.inner_text("body")
                snaps.save("page_text", {"url": page.url, "title": page.title(), "text": text[:20000]},
                           f"Browser: GET {item['url']} (headless Chromium)")
                snaps.index["page_screenshot"] = {"name": "page_screenshot", "file": str(img),
                                                  "request": f"Browser screenshot of {page.url}",
                                                  "retrieved_at": now.isoformat(timespec="seconds")}
                want = item.get("expect_text")
                if want:
                    found = want.lower() in text.lower()
                    status, summary = ("pass" if found else "fail",
                                       f"Page {'shows' if found else 'does NOT show'} “{want}”.")
                else:
                    status, summary = ("not_applicable", "Screenshot captured for reviewer sign-off (no automatic test configured).")
                rows = [{"check": f"text “{want}” on page" if want else "screenshot captured", "result": status, "_ok": status != "fail"}]
                out.append(EvidenceRecord(item["id"], "browser", target, status, summary, ["check", "result"], rows,
                                          {"url": item["url"]}, snaps.refs("page_text", "page_screenshot"),
                                          now.isoformat(timespec="seconds")))
            except Exception as e:  # noqa: BLE001
                out.append(error_record(item["id"], "browser", target, e, now))
        browser.close()
    return out


def login(url: str, state_file: str) -> None:
    """Open a visible browser, let a person sign in, then save the session for headless runs."""
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False)
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto(url)
        input("Sign in in the browser window (use a read-only account), then press Return here... ")
        ctx.storage_state(path=state_file)
        browser.close()
    print(f"Saved session to {state_file}. Keep it out of git.")
