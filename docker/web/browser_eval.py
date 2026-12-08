#!/usr/bin/env python3
"""
Playwright browser inspection helper for ClapTheFlag `ctf-web` containers.
Uses standard desktop browser headers/viewport, captures latest main-frame navigation status/headers,
filters static asset noise out of the network log, records postData/pageErrors/dialogs/hidden form inputs,
and supports optional persistent `session` storage_state across calls.
"""
import argparse
import base64
import json
import re
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/134.0.0.0 Safari/537.36"
)
SESSION_DIR = Path("/tmp/_ctf_web_sessions")
NOISY_RESOURCE_TYPES = {"image", "font", "media"}


def evaluate_resilient(page, js_code: str):
    trimmed = js_code.strip()
    looks_like_body = (
        not trimmed.startswith("(")
        and not trimmed.startswith("async ")
        and not trimmed.startswith("function")
        and (
            re.search(r"\b(?:return|await|const|let|var)\b", trimmed) is not None
            or ";" in trimmed
            or "\n" in trimmed
        )
    )
    if looks_like_body:
        try:
            return page.evaluate(f"async () => {{\n{js_code}\n}}")
        except Exception as exc:
            # Only fall back to bare expression evaluation on JS syntax errors; preserve real runtime errors!
            if "SyntaxError" not in str(exc):
                raise
    return page.evaluate(js_code)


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
    session_name = payload.get("session")
    session_path: Path | None = None
    if session_name:
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", str(session_name))[:32]
        if safe_name:
            SESSION_DIR.mkdir(parents=True, exist_ok=True)
            session_path = SESSION_DIR / f"{safe_name}.json"

    console_logs: list[dict] = []
    page_errors: list[str] = []
    dialogs: list[dict] = []
    network_events: list[dict] = []
    script_events_count = [0]
    screenshots: list[str] = []
    action_errors: list[dict] = []
    eval_result = None
    eval_error = None
    latest_doc_resp = [None]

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
            ctx_kwargs: dict = {
                "user_agent": DESKTOP_UA,
                "viewport": {"width": 1366, "height": 768},
                "locale": "en-US",
                "extra_http_headers": {
                    "Accept-Language": "en-US,en;q=0.9",
                    **{str(k): str(v) for k, v in extra_headers.items()},
                },
                "ignore_https_errors": True,
            }
            if session_path and session_path.is_file():
                ctx_kwargs["storage_state"] = str(session_path)
            context = browser.new_context(**ctx_kwargs)
            context.add_init_script(
                "Object.defineProperty(navigator, 'webdriver', { get: () => undefined });"
            )

            if cookies:
                norm_cookies = []
                for c in cookies:
                    item: dict = {"name": str(c["name"]), "value": str(c["value"]), "url": str(c.get("url") or url)}
                    for opt_k in ("path", "httpOnly", "secure", "sameSite", "expires"):
                        if opt_k in c and c[opt_k] is not None:
                            item[opt_k] = c[opt_k]
                    norm_cookies.append(item)
                context.add_cookies(norm_cookies)

            page = context.new_page()
            page.set_default_timeout(timeout_ms)

            page.on(
                "console",
                lambda msg: len(console_logs) < 40
                and console_logs.append({"type": msg.type, "text": msg.text[:400]}),
            )
            page.on(
                "pageerror",
                lambda err: len(page_errors) < 15 and page_errors.append(str(err)[:300]),
            )

            def on_dialog(dlg):
                if len(dialogs) < 10:
                    dialogs.append({"type": dlg.type, "message": dlg.message[:300]})
                try:
                    dlg.dismiss()
                except Exception:
                    pass

            page.on("dialog", on_dialog)

            def on_response(resp):
                try:
                    req = resp.request
                    rtype = req.resource_type
                    if rtype == "document" and resp.frame == page.main_frame:
                        latest_doc_resp[0] = resp
                    # Skip noisy static assets (images/fonts/media/200-css) and cap static .js bundles separately
                    # so SPA script bursts never starve XHR/fetch/document/form API traffic.
                    if rtype in NOISY_RESOURCE_TYPES:
                        return
                    if rtype == "stylesheet" and resp.status < 400:
                        return
                    if rtype == "script" and resp.status < 400:
                        if script_events_count[0] >= 12:
                            return
                        script_events_count[0] += 1
                    elif len(network_events) - script_events_count[0] >= 45:
                        return
                    ct = resp.headers.get("content-type", "")[:80]
                    entry: dict = {
                        "method": req.method,
                        "resourceType": rtype,
                        "url": resp.url[:300],
                        "status": resp.status,
                        "contentType": ct,
                    }
                    if rtype in ("xhr", "fetch", "document"):
                        req_hdrs = {
                            k: v[:180]
                            for k, v in (req.headers or {}).items()
                            if k.lower() in ("authorization", "content-type", "origin", "referer")
                            or k.lower().startswith("x-")
                        }
                        if req_hdrs:
                            entry["requestHeaders"] = req_hdrs
                    if req.post_data:
                        entry["postData"] = req.post_data[:300]
                    if 300 <= resp.status < 400 and resp.headers.get("location"):
                        entry["location"] = resp.headers.get("location", "")[:300]
                    if resp.headers.get("set-cookie"):
                        entry["setCookie"] = resp.headers.get("set-cookie", "")[:160]
                    is_api = rtype in ("xhr", "fetch") or any(
                        tok in ct.lower() for tok in ("json", "text/plain", "xml", "graphql")
                    )
                    if is_api or resp.status >= 400:
                        try:
                            body = resp.text()
                            if body:
                                entry["bodyPreview"] = body[:512]
                        except Exception:
                            pass
                    network_events.append(entry)
                except Exception:
                    pass

            page.on("response", on_response)

            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            if resp:
                latest_doc_resp[0] = resp
            try:
                page.wait_for_load_state("networkidle", timeout=min(5000, timeout_ms))
            except Exception:
                pass

            action_timeout_ms = min(5000, timeout_ms)
            for idx, act in enumerate(actions):
                atype = act.get("type")
                act_ms = int(act.get("ms", action_timeout_ms))
                try:
                    if atype == "goto" and act.get("value"):
                        r2 = page.goto(str(act["value"]), wait_until="domcontentloaded", timeout=timeout_ms)
                        if r2:
                            latest_doc_resp[0] = r2
                    elif atype == "click" and act.get("selector"):
                        page.locator(str(act["selector"])).first.click(timeout=act_ms)
                        try:
                            page.wait_for_load_state("networkidle", timeout=1200)
                        except Exception:
                            pass
                    elif atype == "fill" and act.get("selector"):
                        page.locator(str(act["selector"])).first.fill(str(act.get("value", "")), timeout=act_ms)
                    elif atype == "select" and act.get("selector"):
                        page.locator(str(act["selector"])).first.select_option(str(act.get("value", "")), timeout=act_ms)
                    elif atype == "press" and act.get("value"):
                        if act.get("selector"):
                            page.locator(str(act["selector"])).first.press(str(act["value"]), timeout=act_ms)
                        else:
                            page.keyboard.press(str(act["value"]))
                        try:
                            page.wait_for_load_state("networkidle", timeout=1200)
                        except Exception:
                            pass
                    elif atype == "wait_for_selector" and act.get("selector"):
                        page.locator(str(act["selector"])).first.wait_for(timeout=int(act.get("ms", 5000)))
                    elif atype == "wait_for_networkidle":
                        page.wait_for_load_state("networkidle", timeout=int(act.get("ms", 5000)))
                    elif atype == "wait":
                        page.wait_for_timeout(int(act.get("ms", 500)))
                    elif atype == "screenshot":
                        out_dir = Path("/work/.logs")
                        out_dir.mkdir(parents=True, exist_ok=True)
                        shot_path = str(out_dir / f"browser_{int(time.time())}_{idx}.png")
                        page.screenshot(path=shot_path, full_page=False)
                        screenshots.append(shot_path)
                    page.wait_for_timeout(150)
                except Exception as exc:
                    action_errors.append({"index": idx, "type": atype, "error": str(exc)[:300]})

            if js_code:
                try:
                    eval_result = evaluate_resilient(page, str(js_code))
                except Exception as exc:
                    eval_error = str(exc)[:400]

            dom_summary = {}
            storage_summary = {}
            try:
                dom_summary = page.evaluate(
                    """() => ({
                      title: document.title,
                      url: location.href,
                      forms: Array.from(document.forms).slice(0, 10).map(f => ({
                        action: f.action,
                        method: f.method,
                        inputs: Array.from(f.elements).slice(0, 15).map(e => ({
                          tag: e.tagName,
                          name: e.name || '',
                          id: e.id || '',
                          type: e.type || '',
                          value: (e.type === 'hidden' || e.type === 'submit') ? String(e.value || '').slice(0, 120) : ''
                        }))
                      })),
                      scripts: Array.from(document.querySelectorAll('script[src]')).slice(0, 12).map(s => s.getAttribute('src')),
                      inlineScripts: Array.from(document.querySelectorAll('script:not([src])'))
                        .map(s => (s.textContent || '').trim())
                        .filter(Boolean)
                        .slice(0, 6)
                        .map(t => t.slice(0, 400)),
                      iframes: Array.from(document.querySelectorAll('iframe')).slice(0, 8).map(f => ({
                        src: f.getAttribute('src') || '',
                        id: f.id || '',
                        name: f.name || ''
                      })),
                      meta: Array.from(document.querySelectorAll('meta[name], meta[http-equiv]')).slice(0, 12).map(m => ({
                        name: m.getAttribute('name') || m.getAttribute('http-equiv') || '',
                        content: (m.getAttribute('content') || '').slice(0, 200)
                      })),
                      comments: (() => {
                        const out = [];
                        try {
                          const w = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
                          let n;
                          while ((n = w.nextNode()) && out.length < 10) {
                            const txt = (n.nodeValue || '').trim();
                            if (txt) out.push(txt.slice(0, 200));
                          }
                        } catch {}
                        return out;
                      })(),
                      links: Array.from(document.querySelectorAll('a[href]')).slice(0, 25).map(a => a.getAttribute('href')),
                      textSnippet: (document.body?.innerText || '').slice(0, 3000)
                    })"""
                )
            except Exception as exc:
                dom_summary = {"error": str(exc)[:200]}

            try:
                storage_summary = page.evaluate(
                    """() => {
                      const dump = (st) => {
                        const out = {};
                        let bytes = 0;
                        try {
                          for (let i = 0; i < st.length && bytes < 1000; i++) {
                            const k = st.key(i);
                            const v = String(st.getItem(k) || '').slice(0, 300);
                            out[k] = v;
                            bytes += k.length + v.length;
                          }
                        } catch {}
                        return out;
                      };
                      return { localStorage: dump(window.localStorage), sessionStorage: dump(window.sessionStorage) };
                    }"""
                )
            except Exception:
                storage_summary = {}

            if session_path:
                try:
                    context.storage_state(path=str(session_path))
                except Exception:
                    pass

            final_resp = latest_doc_resp[0] or resp
            # Put high-signal evaluation results, errors, dialogs, cookies & storage FIRST so head+tail
            # output compaction NEVER deletes `evalResult` or error diagnostics behind large DOM/network blobs!
            result = {
                "finalUrl": page.url,
                "status": final_resp.status if final_resp else None,
                "evalResult": eval_result,
                "evalError": eval_error,
                "actionErrors": action_errors,
                "pageErrors": page_errors,
                "dialogs": dialogs,
                "cookies": [
                    {
                        "name": c["name"],
                        "value": c["value"],
                        "domain": c.get("domain"),
                        "path": c.get("path"),
                        "httpOnly": c.get("httpOnly"),
                        "secure": c.get("secure"),
                        "sameSite": c.get("sameSite"),
                    }
                    for c in context.cookies()
                ],
                "storage": storage_summary,
                "console": console_logs,
                "responseHeaders": dict(final_resp.headers) if final_resp else {},
                "dom": dom_summary,
                "network": network_events,
                "screenshots": screenshots,
            }
            print(json.dumps(result, ensure_ascii=False, default=str))
        finally:
            browser.close()


if __name__ == "__main__":
    main()
