#!/usr/bin/env python3
"""
Playwright browser inspection helper for ClapTheFlag `ctf-web` containers.
Uses standard desktop browser headers/viewport and polite pacing between actions,
capturing console output, network traffic, cookies, DOM summary, and optional JS evaluation.
"""
import argparse
import base64
import json
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/134.0.0.0 Safari/537.36"
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload-b64", required=True)
    args = parser.parse_args()

    payload = json.loads(base64.b64decode(args.payload_b64).decode("utf-8"))
    url = str(payload.get("url", "")).strip()
    if not url:
        print(json.dumps({"error": "Missing required 'url' parameter"}))
        sys.exit(1)

    timeout_ms = int(float(payload.get("timeout_sec", 25)) * 1000)
    extra_headers = payload.get("headers") or {}
    cookies = payload.get("cookies") or []
    actions = payload.get("actions") or []
    js_code = payload.get("js")

    console_logs: list[dict] = []
    network_events: list[dict] = []
    screenshots: list[str] = []
    eval_result = None

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        try:
            context = browser.new_context(
                user_agent=DESKTOP_UA,
                viewport={"width": 1366, "height": 768},
                locale="en-US",
                extra_http_headers={
                    "Accept-Language": "en-US,en;q=0.9",
                    **{str(k): str(v) for k, v in extra_headers.items()},
                },
                ignore_https_errors=True,
            )
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });"
            )

            if cookies:
                norm_cookies = []
                for c in cookies:
                    item = {"name": str(c["name"]), "value": str(c["value"]), "url": str(c.get("url") or url)}
                    norm_cookies.append(item)
                context.add_cookies(norm_cookies)

            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            page.on(
                "console",
                lambda msg: len(console_logs) < 40
                and console_logs.append({"type": msg.type, "text": msg.text[:400]}),
            )

            def on_response(resp):
                if len(network_events) >= 40:
                    return
                network_events.append(
                    {
                        "method": resp.request.method,
                        "url": resp.url[:300],
                        "status": resp.status,
                        "contentType": resp.headers.get("content-type", "")[:80],
                    }
                )

            page.on("response", on_response)

            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            try:
                page.wait_for_load_state("networkidle", timeout=min(5000, timeout_ms))
            except Exception:
                pass

            for idx, act in enumerate(actions):
                atype = act.get("type")
                if atype == "goto" and act.get("value"):
                    page.goto(str(act["value"]), wait_until="domcontentloaded", timeout=timeout_ms)
                elif atype == "click" and act.get("selector"):
                    page.locator(str(act["selector"])).first.click(timeout=timeout_ms)
                elif atype == "fill" and act.get("selector"):
                    page.locator(str(act["selector"])).first.fill(str(act.get("value", "")), timeout=timeout_ms)
                elif atype == "wait":
                    page.wait_for_timeout(int(act.get("ms", 500)))
                elif atype == "screenshot":
                    out_dir = Path("/work/.logs")
                    out_dir.mkdir(parents=True, exist_ok=True)
                    shot_path = str(out_dir / f"browser_{int(time.time())}_{idx}.png")
                    page.screenshot(path=shot_path, full_page=False)
                    screenshots.append(shot_path)
                # Polite pacing between UI interactions
                page.wait_for_timeout(150)

            if js_code:
                eval_result = page.evaluate(js_code)

            dom_summary = page.evaluate(
                """() => ({
                  title: document.title,
                  url: location.href,
                  forms: Array.from(document.forms).slice(0, 10).map(f => ({
                    action: f.action,
                    method: f.method,
                    inputs: Array.from(f.elements).slice(0, 15).map(e => ({
                      tag: e.tagName, name: e.name || '', type: e.type || ''
                    }))
                  })),
                  links: Array.from(document.querySelectorAll('a[href]')).slice(0, 25).map(a => a.getAttribute('href')),
                  textSnippet: (document.body?.innerText || '').slice(0, 3000)
                })"""
            )

            result = {
                "finalUrl": page.url,
                "status": resp.status if resp else None,
                "responseHeaders": dict(resp.headers) if resp else {},
                "cookies": [
                    {"name": c["name"], "value": c["value"], "domain": c.get("domain"), "httpOnly": c.get("httpOnly")}
                    for c in context.cookies()
                ],
                "dom": dom_summary,
                "evalResult": eval_result,
                "console": console_logs,
                "network": network_events,
                "screenshots": screenshots,
            }
            print(json.dumps(result, ensure_ascii=False, default=str))
        finally:
            browser.close()


if __name__ == "__main__":
    main()
