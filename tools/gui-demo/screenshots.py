#!/usr/bin/env python3
# ─────────────────────────────────────────────────────────────────────────────
#  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
#
#  File:         tools/gui-demo/screenshots.py
#  Description:  Regenerates the screenshots in docs/images from the two
#                standalone demos (docs/gui-demo.html, docs/setup-demo.html),
#                so README and USAGE always show the current UI and version.
#                Needs Playwright with Chromium:
#                    pip install playwright && playwright install chromium
#                    python3 tools/gui-demo/build.py
#                    python3 tools/gui-demo/screenshots.py
#  Author:       Rayyan Umair
#  Copyright:    © 2026 Rayyan Umair. All rights reserved.
# ─────────────────────────────────────────────────────────────────────────────

from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "images"
CONSOLE = (ROOT / "docs" / "gui-demo.html").as_uri()
SETUP = (ROOT / "docs" / "setup-demo.html").as_uri()
SIZE = {"width": 1440, "height": 900}
FINDING = "F-00003"  # the LSASS memory dump, the session's third finding
REPLAY_MS = 125_000  # the recording plays in real time; its last attack starts at 100 s


def shot(page: Page, name: str) -> None:
    # Question pop-ups would cover the page; the Questions page shows them.
    page.evaluate("document.getElementById('toasts')?.replaceChildren()")
    page.wait_for_timeout(500)
    page.screenshot(path=str(OUT / f"{name}.png"))
    print(f"docs/images/{name}.png")


def console(page: Page, route: str, wait: int = 1500) -> None:
    """Change view in place: reloading would restart the replay."""
    page.evaluate(f"location.hash = '#/{route}'")
    page.wait_for_timeout(wait)


def console_shots(page: Page, dark: bool) -> None:
    page.goto(f"{CONSOLE}#/overview")
    page.wait_for_timeout(REPLAY_MS)
    console(page, "overview", 2500)
    if dark:
        shot(page, "overview-dark")
        return
    shot(page, "overview")
    page.keyboard.press("Control+k")
    page.wait_for_timeout(300)
    page.keyboard.type("lsass")
    shot(page, "palette")
    page.keyboard.press("Escape")
    console(page, f"findings/{FINDING}")
    shot(page, "finding")
    page.screenshot(path=str(OUT / "case-finding.png"), clip={"x": 630, "y": 238, "width": 810, "height": 384})  # the case study
    for tab, name in (("Signals", "signals"), ("Process tree", "tree")):
        page.click(f'[role=tab]:has-text("{tab}")')
        shot(page, name)
    for route in ("activity", "questions", "coverage", "trends", "baseline", "evidence", "privacy"):
        console(page, route)
        shot(page, route)
    console(page, "policy")
    page.evaluate("document.querySelectorAll('.panel')[2].scrollIntoView()")
    shot(page, "policy")


def setup_shots(page: Page, dark: bool) -> None:
    page.goto(SETUP)
    page.wait_for_timeout(800)
    if dark:
        shot(page, "setup-dark")
        return
    shot(page, "setup-welcome")
    page.click("#su-next")
    page.wait_for_timeout(1400)
    shot(page, "setup-check")
    page.click("#su-fix")
    page.wait_for_timeout(3200)
    page.click("#su-next")
    page.fill("input[autocomplete=organization]", "Contoso Ltd")
    page.fill('input[placeholder^="security@"]', "soc@contoso.com")
    page.click("#su-next")
    page.click("#su-next")
    page.click("button.choice[data-id=anthropic]")
    page.fill("input[type=password]", "sk-ant-example")
    page.click(".consent input")
    page.click("text=Test connection")
    page.wait_for_timeout(1600)
    shot(page, "setup-ai")
    page.click("#su-next")
    page.click('.add-kind >> text=Microsoft Teams')
    page.fill(".dest input[type=url]", "https://contoso.webhook.office.com/workflows/soc")
    page.click('.add-kind >> text=SIEM (syslog)')
    page.fill('input[placeholder="host:port"]', "siem.contoso.com:6514")
    page.click("#su-next")
    shot(page, "setup")
    page.click("#su-next")
    page.wait_for_timeout(9000)
    shot(page, "setup-done")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for dark in (False, True):
            page = browser.new_page(viewport=SIZE, color_scheme="dark" if dark else "light")
            console_shots(page, dark)
            page.close()
            page = browser.new_page(viewport=SIZE, color_scheme="dark" if dark else "light")
            setup_shots(page, dark)
            page.close()
        browser.close()


if __name__ == "__main__":
    main()
