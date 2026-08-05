#!/usr/bin/env python
"""Capture README screenshots from the running application.

Drives a real headless Chromium against the live frontend, so what lands in the
README is what the app actually renders — not a mockup that quietly drifts from
the code.

Requires the stack to be up (`supervisorctl status`) and the demo accounts to
exist (`scripts/seed.py`).

    python scripts/capture_screenshots.py           # -> docs/assets/screens/*.png
    python scripts/capture_screenshots.py --only monitor,users
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from playwright.async_api import async_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets" / "screens"

BASE = "http://127.0.0.1:3000"
ADMIN = ("admin@aisec.dev", "Admin#12345")
USER = ("user@aisec.dev", "User#12345")

# (slug, path, role, full_page, click) — the console pages are tall, so they are
# captured full-page; the chat is viewport-only because it scrolls internally.
# `click` opens a row first, so the shot shows a populated view rather than the
# empty state a fresh page load lands on.
PAGES: list[tuple[str, str, str, bool, str | None]] = [
    ("chat", "/chat", "user", False, "aside button.min-w-0, nav button.min-w-0"),
    ("dashboard", "/security", "admin", True, None),
    ("monitor", "/security/monitor", "admin", True, None),
    ("attacks", "/security/attacks", "admin", True, None),
    ("conversations", "/security/conversations", "admin", True, None),
    ("users", "/security/users", "admin", True, None),
    ("honeypot", "/security/honeypot", "admin", True, None),
    ("redteam", "/security/redteam", "admin", True, None),
    ("models", "/security/models", "admin", True, None),
    ("knowledge", "/security/knowledge", "admin", True, None),
    ("policies", "/security/policies", "admin", True, None),
    ("analytics", "/security/analytics", "admin", True, None),
]


async def login(page, email: str, password: str) -> None:
    await page.goto(f"{BASE}/login", wait_until="networkidle")
    await page.fill("#email", email)
    await page.fill("input[type=password]", password)
    await page.click("button[type=submit]")
    # The app redirects on success; a failed login leaves us on /login with an
    # error, so assert we actually left rather than screenshotting a login form
    # twelve times.
    try:
        await page.wait_for_url(lambda url: "/login" not in url, timeout=15000)
    except Exception as exc:
        raise SystemExit(f"login failed for {email}: still on /login ({exc})") from exc


async def capture(page, slug: str, path: str, full_page: bool, click: str | None) -> None:
    await page.goto(f"{BASE}{path}", wait_until="networkidle")
    # TanStack Query paints a skeleton first; give the fetches a beat to land so
    # the screenshot shows data rather than loading spinners.
    await page.wait_for_timeout(2500)
    if click:
        target = page.locator(click).first
        if await target.count():
            await target.click()
            await page.wait_for_timeout(2000)
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / f"{slug}.png"
    await page.screenshot(path=str(target), full_page=full_page)
    size_kb = target.stat().st_size / 1024
    print(f"  {slug:16s} {path:32s} {size_kb:6.0f} KB")


async def run(only: set[str] | None) -> int:
    pages = [p for p in PAGES if not only or p[0] in only]
    if not pages:
        print("nothing to capture", file=sys.stderr)
        return 1

    print(f"Capturing {len(pages)} screenshot(s) -> {OUT.relative_to(ROOT)}/")
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(args=["--no-sandbox"])
        try:
            for role, creds in (("admin", ADMIN), ("user", USER)):
                todo = [p for p in pages if p[2] == role]
                if not todo:
                    continue
                context = await browser.new_context(
                    viewport={"width": 1600, "height": 1000},
                    device_scale_factor=1,
                    color_scheme="light",
                )
                page = await context.new_page()
                await login(page, *creds)
                for slug, path, _, full_page, click in todo:
                    await capture(page, slug, path, full_page, click)
                await context.close()
        finally:
            await browser.close()
    print(f"\ndone -> {OUT.relative_to(ROOT)}/")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", help="comma-separated slugs to capture")
    args = ap.parse_args()
    only = {s.strip() for s in args.only.split(",")} if args.only else None
    return asyncio.run(run(only))


if __name__ == "__main__":
    sys.exit(main())
