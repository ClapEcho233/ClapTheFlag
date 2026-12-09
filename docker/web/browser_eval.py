#!/usr/bin/env python3
"""
Playwright browser inspection helper for ClapTheFlag `ctf-web` containers.
Uses standard desktop browser headers/viewport, enforces a global wall-clock deadline so
partial captures always flush before SIGKILL, evaluates JS via single-execution AsyncFunction
compilation (zero double-execution, handles DevTools expressions & multi-statement bodies),
captures latest main-frame navigation status/headers, filters static asset noise out of the
network log, records postData/pageErrors/dialogs/hidden form inputs, and supports optional
persistent `session` storage_state across calls.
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

_EVAL_RESILIENT_JS = r"""
async ({ code, timeoutMs }) => {
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  const trimmed = String(code || "").trim();
  const noSemi = trimmed.replace(/;+\s*$/, "");

  const stripOuterParens = (s) => {
    let cur = s.trim();
    while (cur.startsWith("(") && cur.endsWith(")")) {
      let depth = 0, wraps = true, inS = false, inD = false, inT = false;
      for (let i = 0; i < cur.length; i++) {
        const c = cur[i];
        if (inS) { if (c === "\\") i++; else if (c === "'") inS = false; continue; }
        if (inD) { if (c === "\\") i++; else if (c === '"') inD = false; continue; }
        if (inT) { if (c === "\\") i++; else if (c === "`") inT = false; continue; }
        if (c === "'") { inS = true; continue; }
        if (c === '"') { inD = true; continue; }
        if (c === "`") { inT = true; continue; }
        if (c === "(") depth++;
        else if (c === ")") {
          depth--;
          if (depth === 0 && i < cur.length - 1) { wraps = false; break; }
        }
      }
      if (!wraps || depth !== 0) break;
      cur = cur.slice(1, -1).trim();
    }
    return cur;
  };

  const looksLikeCallableDef = (s) => {
    const core = stripOuterParens(s);
    if (/^(?:async\s+)?function\b/.test(core)) return true;
    if (/^(?:async\s+)?[A-Za-z_$][\w$]*\s*=>/.test(core)) return true;
    const m = core.match(/^(?:async\s*)?\(/);
    if (m) {
      let depth = 0, idx = m[0].length - 1;
      for (; idx < core.length; idx++) {
        const c = core[idx];
        if (c === "(") depth++;
        else if (c === ")") {
          depth--;
          if (depth === 0) break;
        }
      }
      if (depth === 0 && /^\s*=>/.test(core.slice(idx + 1))) return true;
    }
    return false;
  };

  const endsWithBracelessControlHeader = (prefix) => {
    const p = prefix.trimEnd();
    if (!p.endsWith(")")) return false;
    let depth = 0, openIdx = -1;
    for (let i = p.length - 1; i >= 0; i--) {
      const c = p[i];
      if (c === ")") depth++;
      else if (c === "(") {
        depth--;
        if (depth === 0) { openIdx = i; break; }
      }
    }
    if (openIdx <= 0) return false;
    return /\b(?:if|for|while|with)\s*$/.test(p.slice(0, openIdx));
  };

  const scanTopLevel = (src) => {
    let paren = 0, brace = 0, bracket = 0;
    let inSingle = false, inDouble = false, inLineComment = false, inBlockComment = false;
    let inRegex = false, inRegexClass = false;
    let expectRegex = true;
    const tplStack = [];
    let inTemplate = false;
    let hasTopLevelReturn = false;
    const splitPoints = [];
    const n = src.length;
    const REGEX_KW = new Set(["return", "throw", "case", "in", "of", "typeof", "void", "delete", "new", "yield", "await", "else", "do"]);
    for (let i = 0; i < n; i++) {
      const ch = src[i];
      const next = i + 1 < n ? src[i + 1] : "";
      if (inLineComment) {
        if (ch === "\n") {
          inLineComment = false;
          if (paren === 0 && brace === 0 && bracket === 0 && !inTemplate) splitPoints.push({ pos: i, ch: "\n" });
        }
        continue;
      }
      if (inBlockComment) {
        if (ch === "*" && next === "/") { inBlockComment = false; i++; }
        continue;
      }
      if (inSingle) {
        if (ch === "\\") { i++; continue; }
        if (ch === "'") { inSingle = false; expectRegex = false; }
        continue;
      }
      if (inDouble) {
        if (ch === "\\") { i++; continue; }
        if (ch === '"') { inDouble = false; expectRegex = false; }
        continue;
      }
      if (inRegex) {
        if (ch === "\\") { i++; continue; }
        if (ch === "[") { inRegexClass = true; continue; }
        if (ch === "]") { inRegexClass = false; continue; }
        if (ch === "/" && !inRegexClass) { inRegex = false; expectRegex = false; }
        continue;
      }
      if (inTemplate) {
        if (ch === "\\") { i++; continue; }
        if (ch === "`") { inTemplate = false; expectRegex = false; continue; }
        if (ch === "$" && next === "{") {
          tplStack.push(brace);
          brace++;
          inTemplate = false;
          expectRegex = true;
          i++;
        }
        continue;
      }
      if (ch === "/" && next === "/") { inLineComment = true; i++; continue; }
      if (ch === "/" && next === "*") { inBlockComment = true; i++; continue; }
      if (ch === "/" && expectRegex) { inRegex = true; inRegexClass = false; continue; }
      if (ch === "'") { inSingle = true; continue; }
      if (ch === '"') { inDouble = true; continue; }
      if (ch === "`") { inTemplate = true; continue; }
      if (ch === "(") { paren++; expectRegex = true; continue; }
      if (ch === ")") { paren = Math.max(0, paren - 1); expectRegex = false; continue; }
      if (ch === "[") { bracket++; expectRegex = true; continue; }
      if (ch === "]") { bracket = Math.max(0, bracket - 1); expectRegex = false; continue; }
      if (ch === "{") { brace++; expectRegex = true; continue; }
      if (ch === "}") {
        brace = Math.max(0, brace - 1);
        if (tplStack.length > 0 && brace === tplStack[tplStack.length - 1]) {
          tplStack.pop();
          inTemplate = true;
        } else {
          expectRegex = true;
        }
        continue;
      }
      if (/[A-Za-z_$]/.test(ch)) {
        let j = i + 1;
        while (j < n && /[A-Za-z0-9_$]/.test(src[j])) j++;
        const word = src.slice(i, j);
        if (paren === 0 && brace === 0 && bracket === 0 && word === "return") {
          hasTopLevelReturn = true;
        }
        expectRegex = REGEX_KW.has(word);
        i = j - 1;
        continue;
      }
      if (/[0-9]/.test(ch)) { expectRegex = false; continue; }
      if (/\s/.test(ch)) {
        if (ch === "\n" && paren === 0 && brace === 0 && bracket === 0) {
          splitPoints.push({ pos: i, ch });
        }
        continue;
      }
      if (ch === ";" && paren === 0 && brace === 0 && bracket === 0) {
        splitPoints.push({ pos: i, ch });
      }
      expectRegex = /[,;:=(!&|?+\-*%^~<>]/.test(ch);
    }
    return { hasTopLevelReturn, splitPoints };
  };

  const toSerializable = (val, seen = new WeakSet(), depth = 0) => {
    if (val === undefined || val === null) return null;
    const t = typeof val;
    if (t === "string" || t === "number" || t === "boolean") return val;
    if (t === "bigint") return val.toString();
    if (t === "function") return `[Function ${val.name || "anonymous"}]`;
    if (depth > 8) return "[MaxDepth]";
    if (typeof Node !== "undefined" && val instanceof Node) {
      return val.outerHTML ? String(val.outerHTML).slice(0, 600) : `[Node ${val.nodeName}]`;
    }
    if (val instanceof Error) return `${val.name}: ${val.message}`;
    if (t === "object") {
      if (seen.has(val)) return "[Circular]";
      seen.add(val);
      if (Array.isArray(val)) return val.slice(0, 200).map((x) => toSerializable(x, seen, depth + 1));
      const out = {};
      for (const k of Object.keys(val).slice(0, 200)) {
        try {
          out[k] = toSerializable(val[k], seen, depth + 1);
        } catch {
          out[k] = "[Unreadable]";
        }
      }
      return out;
    }
    return String(val);
  };

  const isCspEvalErr = (err) => {
    const msg = String(err && err.message ? err.message : err);
    return (
      (err && err.name === "EvalError") ||
      /Content Security Policy|unsafe-eval|Refused to evaluate/i.test(msg)
    );
  };

  const isFnDef = looksLikeCallableDef(noSemi);
  let runner = null;
  let note = null;
  let usedRawBodyNoReturn = false;

  try {
    // 1. Callable function/arrow definition (including parenthesized functions & complex default-arg arrows)
    if (isFnDef) {
      try {
        const fnExpr = new AsyncFunction(`return (\n${noSemi}\n);`);
        runner = async () => {
          const val = await fnExpr();
          return typeof val === "function" ? await val() : val;
        };
      } catch (e) {
        if (isCspEvalErr(e)) return { ok: false, cspBlocked: true, error: String(e.message || e) };
      }
    }

    // 2. Single expression (handles `document.cookie;`, `await fetch(...)`, `(await fetch(...)).text()`, literals)
    if (!runner) {
      try {
        const exprFn = new AsyncFunction(`return (\n${noSemi}\n);`);
        runner = exprFn;
      } catch (e) {
        if (isCspEvalErr(e)) return { ok: false, cspBlocked: true, error: String(e.message || e) };
      }
    }

    // 3. Multi-statement JS without explicit top-level `return`: promote final expression statement
    const scan = runner ? null : scanTopLevel(trimmed);
    if (!runner && scan && !scan.hasTopLevelReturn && scan.splitPoints.length > 0) {
      const asiTailBlock = /^[+\-*/%.?,:)\]}|&^=<>!(\[`]/;
      const asiPrefixBlock = /(?:[+\-*/%.,?:(\[{|&^=<>!]|\b(?:return|throw|await|yield|typeof|void|delete|new|in|instanceof|of|else|do|try|case))\s*$/;
      let tried = 0;
      for (let k = scan.splitPoints.length - 1; k >= 0 && tried < 4; k--) {
        const sp = scan.splitPoints[k];
        const prefix = trimmed.slice(0, sp.pos).trim();
        const tail = trimmed.slice(sp.pos + 1).trim().replace(/;+\s*$/, "");
        if (!prefix || !tail) continue;
        if (
          sp.ch === "\n" &&
          (asiTailBlock.test(tail) || asiPrefixBlock.test(prefix) || endsWithBracelessControlHeader(prefix))
        ) {
          continue;
        }
        tried++;
        try {
          runner = new AsyncFunction(`${prefix}\nreturn (\n${tail}\n);`);
          break;
        } catch (e) {
          if (isCspEvalErr(e)) return { ok: false, cspBlocked: true, error: String(e.message || e) };
        }
      }
    }

    // 4. Fallback: raw async function body (explicit return or control-flow; surfaces real SyntaxError cleanly)
    if (!runner) {
      runner = new AsyncFunction(trimmed);
      if (scan && !scan.hasTopLevelReturn) {
        usedRawBodyNoReturn = true;
      }
    }
  } catch (err) {
    if (isCspEvalErr(err)) return { ok: false, cspBlocked: true, error: String(err && err.message ? err.message : err) };
    return { ok: false, error: String(err && err.message ? err.message : err) };
  }

  const limit = Math.max(500, Number(timeoutMs) || 10000);
  let timer = null;
  try {
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`JS evaluation timed out after ${limit}ms`)), limit);
    });
    const runPromise = Promise.resolve().then(() => runner());
    runPromise.catch(() => {});
    const rawVal = await Promise.race([runPromise, timeoutPromise]);
    if (rawVal === undefined && usedRawBodyNoReturn) {
      note = "JS body returned undefined; add explicit 'return ...' if a value was expected";
    }
    return { ok: true, value: toSerializable(rawVal), note };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err) };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}
"""


def _evaluate_via_cdp_csp_fallback(page, js_code: str, timeout_ms: int) -> tuple[object, str | None, str | None]:
    """CSP-safe fallback: Chromium CDP Runtime.callFunctionOn bypasses page CSP for outer scripts,
    unlike dynamic `new AsyncFunction(...)`. Runs single-execution Promise.race directly via page.evaluate."""
    trimmed = js_code.strip()
    no_semi = re.sub(r";+\s*$", "", trimmed)
    limit = max(500, int(timeout_ms))
    looks_like_body = (
        not trimmed.startswith("(")
        and not trimmed.startswith("async ")
        and not trimmed.startswith("function")
        and (
            re.search(r"\b(?:return|const|let|var|for|while|if)\b", trimmed) is not None
            or ";" in no_semi
            or "\n" in no_semi
        )
    )

    def _wrap_cdp(inner_async_fn: str) -> str:
        return (
            f"async () => {{\n"
            f"  let _t = null;\n"
            f"  try {{\n"
            f"    const _p = Promise.resolve().then({inner_async_fn});\n"
            f"    _p.catch(() => {{}});\n"
            f"    const _to = new Promise((_, rej) => {{ _t = setTimeout(() => rej(new Error('JS evaluation timed out after {limit}ms')), {limit}); }});\n"
            f"    const _v = await Promise.race([_p, _to]);\n"
            f"    return typeof _v === 'bigint' ? _v.toString() : _v === undefined ? null : _v;\n"
            f"  }} finally {{ if (_t !== null) clearTimeout(_t); }}\n"
            f"}}"
        )

    if looks_like_body:
        try:
            val = page.evaluate(_wrap_cdp(f"async () => {{\n{trimmed}\n}}"))
            note = (
                "JS body returned undefined; add explicit 'return ...' if a value was expected"
                if val is None and "return" not in trimmed
                else None
            )
            return val, note, None
        except Exception as exc:
            if "SyntaxError" not in str(exc):
                return None, None, str(exc)[:400]
    try:
        is_callable = bool(re.match(r"^(?:\(*\s*)?(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)", no_semi))
        inner = (
            f"async () => {{ const _f = (\n{no_semi}\n); return typeof _f === 'function' ? await _f() : _f; }}"
            if is_callable
            else f"async () => (\n{no_semi}\n)"
        )
        return page.evaluate(_wrap_cdp(inner)), None, None
    except Exception as exc:
        if "SyntaxError" in str(exc):
            try:
                val = page.evaluate(_wrap_cdp(f"async () => {{\n{trimmed}\n}}"))
                return val, None, None
            except Exception as exc2:
                return None, None, str(exc2)[:400]
        return None, None, str(exc)[:400]


def evaluate_resilient(page, js_code: str, timeout_ms: int = 10_000) -> tuple[object, str | None, str | None]:
    """Execute JS once inside page via AsyncFunction compile-probe + Promise.race timeout,
    automatically falling back to CDP-level evaluation on strict CSP pages lacking 'unsafe-eval'.
    Returns (eval_result, eval_note, eval_error).
    """
    res = page.evaluate(_EVAL_RESILIENT_JS, {"code": js_code, "timeoutMs": max(500, int(timeout_ms))})
    if isinstance(res, dict):
        if res.get("ok"):
            return res.get("value"), res.get("note"), None
        if res.get("cspBlocked"):
            return _evaluate_via_cdp_csp_fallback(page, js_code, timeout_ms)
        return None, None, str(res.get("error") or "JS evaluation error")[:400]
    return res, None, None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload-b64", required=True)
    args = parser.parse_args()

    payload = json.loads(base64.b64decode(args.payload_b64).decode("utf-8"))
    url = str(payload.get("url", "")).strip()
    if not url:
        print(json.dumps({"error": "Missing required 'url' parameter"}))
        sys.exit(1)

    timeout_sec = max(5.0, min(float(payload.get("timeout_sec", 25)), 45.0))
    timeout_ms = int(timeout_sec * 1000)
    # Keep a global wall-clock deadline matching timeout_sec (5s below ctf-aci.ts SIGKILL)
    deadline = time.monotonic() + timeout_sec

    def rem_ms(reserve_sec: float = 2.5) -> int:
        return int((deadline - time.monotonic() - reserve_sec) * 1000)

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
    nav_error: str | None = None
    deadline_exceeded = False
    eval_result = None
    eval_note: str | None = None
    eval_error: str | None = None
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
            page.set_default_timeout(min(timeout_ms, max(2000, rem_ms(2.5))))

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

            resp = None
            goto_budget = max(1000, min(timeout_ms, rem_ms(3.0)))
            try:
                resp = page.goto(url, wait_until="domcontentloaded", timeout=goto_budget)
                if resp:
                    latest_doc_resp[0] = resp
            except Exception as exc:
                nav_error = str(exc)[:350]
                if "Timeout" in nav_error or rem_ms(2.5) <= 0:
                    deadline_exceeded = True

            idle_budget = min(5000, rem_ms(3.0))
            if idle_budget >= 600 and not nav_error:
                try:
                    page.wait_for_load_state("networkidle", timeout=idle_budget)
                except Exception:
                    pass

            action_timeout_ms = min(5000, timeout_ms)
            for idx, act in enumerate(actions):
                atype = act.get("type")
                avail_ms = rem_ms(3.0)
                if avail_ms < 400:
                    deadline_exceeded = True
                    action_errors.append({
                        "index": idx,
                        "type": atype,
                        "error": f"deadline_exceeded: skipped remaining {len(actions) - idx} action(s)",
                    })
                    break
                try:
                    raw_ms = act.get("ms")
                    act_ms = max(100, min(int(action_timeout_ms if raw_ms is None else raw_ms), avail_ms))
                    if atype == "goto" and act.get("value"):
                        r2 = page.goto(str(act["value"]), wait_until="domcontentloaded", timeout=max(400, avail_ms))
                        if r2:
                            latest_doc_resp[0] = r2
                    elif atype == "click" and act.get("selector"):
                        page.locator(str(act["selector"])).first.click(timeout=act_ms)
                        post_idle = min(1200, rem_ms(3.0))
                        if post_idle >= 400:
                            try:
                                page.wait_for_load_state("networkidle", timeout=post_idle)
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
                        post_idle = min(1200, rem_ms(3.0))
                        if post_idle >= 400:
                            try:
                                page.wait_for_load_state("networkidle", timeout=post_idle)
                            except Exception:
                                pass
                    elif atype == "wait_for_selector" and act.get("selector"):
                        sel_ms = max(100, min(int(5000 if raw_ms is None else raw_ms), avail_ms))
                        page.locator(str(act["selector"])).first.wait_for(timeout=sel_ms)
                    elif atype == "wait_for_networkidle":
                        ni_ms = max(100, min(int(5000 if raw_ms is None else raw_ms), avail_ms))
                        page.wait_for_load_state("networkidle", timeout=ni_ms)
                    elif atype == "wait":
                        wt_ms = max(50, min(int(500 if raw_ms is None else raw_ms), avail_ms))
                        page.wait_for_timeout(wt_ms)
                    elif atype == "screenshot":
                        out_dir = Path("/work/.logs")
                        out_dir.mkdir(parents=True, exist_ok=True)
                        shot_path = str(out_dir / f"browser_{int(time.time())}_{idx}.png")
                        page.screenshot(path=shot_path, full_page=False, timeout=max(500, min(5000, avail_ms)))
                        screenshots.append(shot_path)
                    if rem_ms(3.0) >= 1500:
                        page.wait_for_timeout(150)
                except Exception as exc:
                    action_errors.append({"index": idx, "type": atype, "error": str(exc)[:300]})

            if js_code:
                js_budget_ms = rem_ms(2.0)
                if js_budget_ms < 500:
                    deadline_exceeded = True
                    eval_error = "Skipped JS evaluation: browser_eval wall-clock deadline nearly exhausted"
                else:
                    try:
                        eval_result, eval_note, eval_error = evaluate_resilient(page, str(js_code), timeout_ms=js_budget_ms)
                    except Exception as exc:
                        eval_error = str(exc)[:400]

            dom_summary: dict = {}
            storage_summary: dict = {}
            if (deadline - time.monotonic()) >= 0.8:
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
            else:
                deadline_exceeded = True
                dom_summary = {"skipped": "deadline_exceeded"}

            if (deadline - time.monotonic()) >= 0.6:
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

            if session_path and (deadline - time.monotonic()) >= 0.4:
                try:
                    context.storage_state(path=str(session_path))
                except Exception:
                    pass

            final_resp = latest_doc_resp[0] or resp
            try:
                final_cookies = [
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
                ]
            except Exception:
                final_cookies = []

            # Put high-signal evaluation results, nav/deadline diagnostics, errors, dialogs, cookies & storage FIRST
            # so head+tail output compaction NEVER deletes `evalResult` or error diagnostics behind large DOM/network blobs!
            result: dict = {
                "finalUrl": page.url,
                "status": final_resp.status if final_resp else None,
                "navError": nav_error,
                "deadlineExceeded": deadline_exceeded,
                "evalResult": eval_result,
                "evalError": eval_error,
                **({"evalNote": eval_note} if eval_note else {}),
                "actionErrors": action_errors,
                "pageErrors": page_errors,
                "dialogs": dialogs,
                "cookies": final_cookies,
                "storage": storage_summary,
                "console": console_logs,
                "responseHeaders": dict(final_resp.headers) if final_resp else {},
                "dom": dom_summary,
                "network": network_events,
                "screenshots": screenshots,
            }
            print(json.dumps(result, ensure_ascii=False, default=str), flush=True)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
