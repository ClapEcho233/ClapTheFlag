#!/usr/bin/env python3
"""
Raw, non-normalizing, batched HTTP probe tool (`http_probe`) for ClapTheFlag.
Uses Python 3 stdlib (`http.client`, `socket`, `ssl`, `urllib.parse`) so it works
in every container profile with zero external dependencies:
- Preserves raw paths verbatim (`/../`, `/..;/`, `%2f`, `//`, duplicate slashes)
- Supports raw wire HTTP (`raw_http`) for smuggling / duplicate headers / custom framing
- Persists cookies across calls via `/tmp/_ctf_web_http_sessions/<name>.json`
- Executes 1-30 batched requests and computes compact diff flags against a baseline
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

SESSIONS_DIR = Path("/tmp/_ctf_web_http_sessions")
KEY_HEADERS = (
    "location",
    "set-cookie",
    "content-type",
    "server",
    "x-powered-by",
    "www-authenticate",
    "content-security-policy",
)


def safe_session_path(name: str) -> Path:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name.strip())[:64] or "default"
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    return SESSIONS_DIR / f"{cleaned}.json"


def load_cookies(name: str | None) -> dict[str, str]:
    if not name:
        return {}
    p = safe_session_path(name)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except Exception:
        pass
    return {}


def save_cookies(name: str | None, cookies: dict[str, str]) -> None:
    if not name:
        return
    try:
        p = safe_session_path(name)
        p.write_text(json.dumps(cookies, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def parse_set_cookie_headers(set_cookies: list[str], jar: dict[str, str]) -> None:
    for raw in set_cookies:
        first = raw.split(";", 1)[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            k = k.strip()
            if k:
                jar[k] = v.strip()


def resolve_target(base_url: str, req_path: str) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, raw_request_target) WITHOUT normalizing dot-segments."""
    raw = req_path.strip()
    if re.match(r"^https?://", raw, re.IGNORECASE):
        # Split scheme://authority and keep the path+query EXACTLY verbatim
        m = re.match(r"^(https?)://([^/?#]+)(.*)$", raw, re.IGNORECASE)
        if not m:
            raise ValueError(f"Invalid URL: {raw}")
        scheme = m.group(1).lower()
        authority = m.group(2)
        rest = m.group(3) or "/"
        # Strip fragment only
        if "#" in rest:
            rest = rest.split("#", 1)[0] or "/"
        if not rest.startswith("/"):
            rest = "/" + rest
        sp = urlsplit(f"{scheme}://{authority}/")
        host = sp.hostname or authority
        port = sp.port or (443 if scheme == "https" else 80)
        return scheme, host, port, rest

    if not base_url:
        raise ValueError("Either base_url (or TARGET_URL env) or a full http(s):// path is required.")
    sp = urlsplit(base_url)
    scheme = (sp.scheme or "http").lower()
    host = sp.hostname or ""
    if not host:
        raise ValueError(f"Cannot parse host from base_url: {base_url}")
    port = sp.port or (443 if scheme == "https" else 80)
    if not raw:
        raw = sp.path or "/"
        if sp.query:
            raw = f"{raw}?{sp.query}"
    if "#" in raw:
        raw = raw.split("#", 1)[0]
    if not raw.startswith("/"):
        base_dir = sp.path or "/"
        if not base_dir.endswith("/"):
            base_dir = base_dir.rsplit("/", 1)[0] + "/"
        raw = base_dir + raw
    return scheme, host, port, raw


def send_raw_http(scheme: str, host: str, port: int, raw_http: str, timeout_sec: float) -> dict:
    wire = raw_http
    if "\r\n" not in wire:
        wire = wire.replace("\n", "\r\n")
    if not wire.endswith("\r\n\r\n") and "\r\n\r\n" not in wire:
        wire += "\r\n\r\n"
    payload = wire.encode("latin-1", errors="replace")

    t0 = time.monotonic()
    sock = socket.create_connection((host, port), timeout=timeout_sec)
    try:
        sock.settimeout(timeout_sec)
        if scheme == "https":
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.sendall(payload)
        chunks: list[bytes] = []
        total = 0
        while total < 131_072:
            try:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
                sock.settimeout(min(timeout_sec, 0.8))
            except socket.timeout:
                break
    finally:
        try:
            sock.close()
        except Exception:
            pass
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    raw_resp = b"".join(chunks)
    sep = raw_resp.find(b"\r\n\r\n")
    if sep == -1:
        sep = raw_resp.find(b"\n\n")
        head_b = raw_resp if sep == -1 else raw_resp[:sep]
        body_b = b"" if sep == -1 else raw_resp[sep + 2 :]
    else:
        head_b = raw_resp[:sep]
        body_b = raw_resp[sep + 4 :]

    head_lines = head_b.decode("latin-1", errors="replace").splitlines()
    status = 0
    if head_lines:
        sm = re.match(r"^HTTP/\d\.\d\s+(\d{3})", head_lines[0].strip())
        if sm:
            status = int(sm.group(1))
    headers_list: list[tuple[str, str]] = []
    for ln in head_lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers_list.append((k.strip().lower(), v.strip()))
    return {
        "status": status,
        "headers": headers_list,
        "body": body_b,
        "elapsed_ms": elapsed_ms,
        "redirects": [],
    }


def send_single_request(
    base_url: str,
    req_spec: dict,
    jar: dict[str, str],
    default_timeout: float,
) -> dict:
    timeout_sec = max(1.0, min(float(req_spec.get("timeout_sec", default_timeout)), 20.0))
    method = str(req_spec.get("method", "GET")).upper().strip() or "GET"
    req_path = str(req_spec.get("path", "/"))
    preserve_path = req_spec.get("preserve_path", True) is not False
    follow_redirects = bool(req_spec.get("follow_redirects", False))

    scheme, host, port, target_path = resolve_target(base_url, req_path)
    if not preserve_path:
        # Normalize dot segments only when explicitly requested
        joined = urljoin(f"{scheme}://{host}:{port}/", target_path)
        sp = urlsplit(joined)
        target_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")

    if req_spec.get("raw_http"):
        res = send_raw_http(scheme, host, port, str(req_spec["raw_http"]), timeout_sec)
        set_cookies = [v for k, v in res["headers"] if k == "set-cookie"]
        parse_set_cookie_headers(set_cookies, jar)
        return res

    body_bytes: bytes | None = None
    if req_spec.get("body_b64"):
        body_bytes = base64.b64decode(str(req_spec["body_b64"]))
    elif req_spec.get("body") is not None:
        body_bytes = str(req_spec["body"]).encode("utf-8", errors="surrogateescape")

    req_headers: list[tuple[str, str]] = []
    seen_lower: set[str] = set()
    if isinstance(req_spec.get("headers"), dict):
        for k, v in req_spec["headers"].items():
            req_headers.append((str(k), str(v)))
            seen_lower.add(str(k).lower())
    if isinstance(req_spec.get("extra_headers"), list):
        for line in req_spec["extra_headers"]:
            s = str(line)
            if ":" in s:
                k, v = s.split(":", 1)
                req_headers.append((k.strip(), v.strip()))
                seen_lower.add(k.strip().lower())
    if "user-agent" not in seen_lower:
        req_headers.append(("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0 Safari/537.36"))
    if "accept" not in seen_lower:
        req_headers.append(("Accept", "*/*"))

    redirects: list[str] = []
    cur_scheme, cur_host, cur_port, cur_path = scheme, host, port, target_path
    cur_method, cur_body = method, body_bytes
    t0 = time.monotonic()

    max_hops = 5 if follow_redirects else 0
    for hop in range(max_hops + 1):
        hop_headers = list(req_headers)
        if jar and "cookie" not in seen_lower:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar.items())
            hop_headers.append(("Cookie", cookie_hdr))

        conn = (
            http.client.HTTPSConnection(cur_host, cur_port, timeout=timeout_sec, context=ssl._create_unverified_context())
            if cur_scheme == "https"
            else http.client.HTTPConnection(cur_host, cur_port, timeout=timeout_sec)
        )
        try:
            skip_host = "host" in seen_lower
            conn.putrequest(cur_method, cur_path, skip_host=skip_host, skip_accept_encoding=True)
            for hk, hv in hop_headers:
                conn.putheader(hk, hv)
            if cur_body is not None and "content-length" not in seen_lower and "transfer-encoding" not in seen_lower:
                conn.putheader("Content-Length", str(len(cur_body)))
            conn.endheaders(cur_body)
            resp = conn.getresponse()
            body = resp.read(131_072)
            headers_list = [(k.lower(), v) for k, v in resp.getheaders()]
            status = resp.status
        finally:
            try:
                conn.close()
            except Exception:
                pass

        set_cookies = [v for k, v in headers_list if k == "set-cookie"]
        parse_set_cookie_headers(set_cookies, jar)

        loc = next((v for k, v in headers_list if k == "location"), None)
        if hop < max_hops and status in (301, 302, 303, 307, 308) and loc:
            redirects.append(f"{status}->{loc[:120]}")
            next_base = f"{cur_scheme}://{cur_host}:{cur_port}{cur_path}"
            cur_scheme, cur_host, cur_port, cur_path = resolve_target(next_base, loc)
            if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                cur_method = "GET"
                cur_body = None
            continue

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "status": status,
            "headers": headers_list,
            "body": body,
            "elapsed_ms": elapsed_ms,
            "redirects": redirects,
        }

    return {
        "status": 0,
        "headers": [],
        "body": b"",
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
        "redirects": redirects,
    }


def format_body_preview(body: bytes, max_chars: int) -> str:
    if not body:
        return ""
    if b"\x00" in body[:512]:
        return f"<binary {len(body)}B hex={body[:24].hex()}>"
    text = body.decode("utf-8", errors="replace")
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= max_chars:
        return compact
    head = int(max_chars * 0.7)
    tail = max(40, max_chars - head - 12)
    return f"{compact[:head]} ... {compact[-tail:]}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--payload-b64", required=True)
    args = parser.parse_args()

    try:
        params = json.loads(base64.b64decode(args.payload_b64).decode("utf-8"))
    except Exception as e:
        print(f"ERROR: Invalid payload JSON: {e}")
        sys.exit(1)

    base_url = str(params.get("base_url") or os.environ.get("TARGET_URL") or "").strip()
    session_name = params.get("session_name")
    if session_name is not None:
        session_name = str(session_name).strip() or None
    jar = load_cookies(session_name)

    requests_list = params.get("requests")
    if not isinstance(requests_list, list) or len(requests_list) == 0:
        print("ERROR: 'requests' must be a non-empty array of request objects.")
        sys.exit(1)
    requests_list = requests_list[:30]

    default_timeout = max(1.0, min(float(params.get("timeout_sec", 8)), 20.0))
    baseline_label = str(params.get("baseline_label") or "").strip()
    diff_from_first = bool(params.get("diff_from_first", False)) or bool(baseline_label)
    single_mode = len(requests_list) == 1
    default_body_cap = 1600 if single_mode else 320
    max_body_chars = max(80, min(int(params.get("max_body_chars", default_body_cap)), 4000))

    results: list[dict] = []
    for idx, req_spec in enumerate(requests_list):
        if not isinstance(req_spec, dict):
            continue
        label = str(req_spec.get("label") or f"req_{idx}").strip()[:40]
        method = str(req_spec.get("method", "GET")).upper().strip() or "GET"
        path_disp = str(req_spec.get("path", "/"))[:120]
        if req_spec.get("raw_http"):
            first_ln = str(req_spec["raw_http"]).splitlines()[0][:80]
            path_disp = f"RAW({first_ln})"
        try:
            r = send_single_request(base_url, req_spec, jar, default_timeout)
            body = r["body"]
            sha = hashlib.sha1(body).hexdigest()[:8]
            results.append(
                {
                    "ok": True,
                    "label": label,
                    "method": method,
                    "path": path_disp,
                    "status": r["status"],
                    "len": len(body),
                    "sha": sha,
                    "elapsed_ms": r["elapsed_ms"],
                    "headers": r["headers"],
                    "redirects": r["redirects"],
                    "body": body,
                }
            )
        except Exception as e:
            results.append(
                {
                    "ok": False,
                    "label": label,
                    "method": method,
                    "path": path_disp,
                    "error": f"{type(e).__name__}: {str(e)[:160]}",
                }
            )

    if session_name:
        save_cookies(session_name, jar)

    baseline = None
    if diff_from_first and results:
        if baseline_label:
            baseline = next((r for r in results if r.get("ok") and r["label"] == baseline_label), None)
        if baseline is None:
            baseline = next((r for r in results if r.get("ok")), None)

    out_lines: list[str] = []
    hdr_bits = [f"http_probe: {len(results)} request(s)"]
    if base_url:
        hdr_bits.append(f"base={base_url}")
    if session_name:
        hdr_bits.append(f"session={session_name}({len(jar)} cookies)")
    if baseline:
        hdr_bits.append(f"baseline={baseline['label']}({baseline['status']}/{baseline['len']}B/{baseline['sha']})")
    out_lines.append(" | ".join(hdr_bits))

    for r in results:
        if not r["ok"]:
            out_lines.append(f"- [{r['label']}] {r['method']} {r['path']} -> ERROR: {r['error']}")
            continue

        diff_tag = ""
        is_diff = False
        if baseline and r is not baseline:
            diffs: list[str] = []
            if r["status"] != baseline["status"]:
                diffs.append(f"status:{baseline['status']}->{r['status']}")
            if r["len"] != baseline["len"]:
                delta = r["len"] - baseline["len"]
                diffs.append(f"len:{delta:+d}")
            if r["sha"] != baseline["sha"] and not diffs:
                diffs.append("body")
            if diffs:
                diff_tag = f" [DIFF {' '.join(diffs)}]"
                is_diff = True
            else:
                diff_tag = " [SAME]"
        elif baseline and r is baseline:
            diff_tag = " [BASELINE]"

        redir_str = f" redir=[{', '.join(r['redirects'])}]" if r["redirects"] else ""
        key_hdrs: list[str] = []
        for hk, hv in r["headers"]:
            if hk in KEY_HEADERS or hk.startswith("x-"):
                key_hdrs.append(f"{hk}={hv[:100]}")
        hdr_str = f" hdrs={{{'; '.join(key_hdrs[:6])}}}" if key_hdrs else ""

        out_lines.append(
            f"- [{r['label']}] {r['method']} {r['path']} -> {r['status']} ({r['len']}B, {r['elapsed_ms']}ms, sha={r['sha']}){diff_tag}{redir_str}{hdr_str}"
        )

        # Print body preview for single mode, baseline, diffing responses, or small batches (<= 8)
        show_body = single_mode or is_diff or (baseline is None) or (r is baseline) or len(results) <= 8
        if show_body:
            cap = min(max_body_chars * 2, 2400) if (is_diff and not single_mode) else max_body_chars
            prev = format_body_preview(r["body"], cap)
            if prev:
                out_lines.append(f"    body: {prev}")

    if session_name and jar:
        cookie_keys = ", ".join(f"{k}={v[:24]}" for k, v in list(jar.items())[:8])
        out_lines.append(f"Session cookies ({session_name}): {cookie_keys}")

    print("\n".join(out_lines))
    if all(not r["ok"] for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
