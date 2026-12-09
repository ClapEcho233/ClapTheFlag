#!/usr/bin/env python3
"""
Raw, non-normalizing, batched HTTP probe tool (`http_probe`) for ClapTheFlag.
Uses Python 3 stdlib (`http.client`, `socket`, `ssl`, `urllib.parse`) so it works
in every container profile with zero external dependencies:
- Preserves raw paths verbatim (`/../`, `/..;/`, `%2f`, `//`, duplicate slashes)
- Supports framing-aware raw wire HTTP (`raw_http`) for smuggling / duplicate headers / custom framing
- Persists cookies across calls via `/tmp/_ctf_web_http_sessions/<name>.json` and safely merges custom Cookie overrides
- Enforces a global batch deadline + SIGTERM flush so partial responses & cookies are never lost
- Executes 1-30 batched requests with CSRF/nonce/timestamp-normalized diffing, deduplication, and 12.5KB output budgeting
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

SESSIONS_DIR = Path("/tmp/_ctf_web_http_sessions")
KEY_HEADERS = (
    "location",
    "set-cookie",
    "content-type",
    "server",
    "via",
    "x-powered-by",
    "www-authenticate",
    "proxy-authenticate",
    "allow",
    "vary",
    "connection",
    "content-encoding",
    "transfer-encoding",
    "content-security-policy",
    "access-control-allow-origin",
)
DIFF_SIG_HEADERS = frozenset({
    "server",
    "via",
    "location",
    "www-authenticate",
    "proxy-authenticate",
    "allow",
    "content-type",
    "x-powered-by",
})
_DYNAMIC_X_HEADERS = frozenset({
    "x-request-id",
    "x-trace-id",
    "x-correlation-id",
    "x-amzn-trace-id",
    "x-amzn-requestid",
    "x-runtime",
    "x-timer",
    "x-served-by",
})
BODY_HEADERS = frozenset({
    "content-length",
    "content-type",
    "transfer-encoding",
    "content-encoding",
    "content-md5",
})
MAX_OUTPUT_CHARS = 12_500


def _encode_wire_str(s: str) -> bytes:
    """Encode wire string preserving raw 0x00-0xFF bytes verbatim while UTF-8 encoding code points > U+00FF
    (never silently mangling Unicode characters into '?')."""
    try:
        return s.encode("latin-1")
    except UnicodeEncodeError:
        out = bytearray()
        for ch in s:
            cp = ord(ch)
            if cp <= 0xFF:
                out.append(cp)
            else:
                out.extend(ch.encode("utf-8"))
        return bytes(out)


def _bracket_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _decode_chunked_body(raw_chunked: bytes) -> bytes | None:
    """Decode HTTP/1.1 chunked transfer-encoding payload so wire_mode matches http.client body bytes."""
    pos = 0
    n = len(raw_chunked)
    out = bytearray()
    while pos < n:
        eol = raw_chunked.find(b"\r\n", pos)
        if eol == -1:
            return None
        size_tok = raw_chunked[pos:eol].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_tok, 16)
        except ValueError:
            return None
        if chunk_size < 0:
            return None
        pos = eol + 2
        if chunk_size == 0:
            return bytes(out)
        if pos + chunk_size + 2 > n:
            return None
        out.extend(raw_chunked[pos : pos + chunk_size])
        pos += chunk_size + 2
    return None


def _needs_wire_mode_path(target: str) -> bool:
    if not target:
        return False
    if "#" in target or not target.startswith("/"):
        return True
    for ch in target:
        cp = ord(ch)
        if cp <= 0x20 or cp >= 0x7F:
            return True
    return False


def _header_diff_sig(headers_list: list[tuple[str, str]]) -> dict[str, str]:
    sig: dict[str, str] = {}
    for hk, hv in headers_list:
        if hk in DIFF_SIG_HEADERS or (hk.startswith("x-") and hk not in _DYNAMIC_X_HEADERS):
            if hk in sig:
                sig[hk] = f"{sig[hk]} | {hv[:80]}"
            else:
                sig[hk] = hv[:80]
    return sig


class _StopRequested(BaseException):
    """Internal sentinel raised on SIGTERM to flush partial results & cookies cleanly."""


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


def parse_set_cookie_headers(
    set_cookies: list[str],
    jar: dict[str, str],
    overrides: dict[str, str] | None = None,
) -> None:
    for raw in set_cookies:
        first = raw.split(";", 1)[0].strip()
        if "=" in first:
            k, v = first.split("=", 1)
            k = k.strip()
            if k:
                val = v.strip()
                jar[k] = val
                if overrides is not None:
                    overrides[k] = val


def parse_cookie_header(raw: str) -> tuple[dict[str, str], list[str]]:
    pairs: dict[str, str] = {}
    raw_tokens: list[str] = []
    for part in raw.split(";"):
        piece = part.strip()
        if not piece:
            continue
        if "=" in piece:
            k, v = piece.split("=", 1)
            k = k.strip()
            if k:
                pairs[k] = v.strip()
        else:
            raw_tokens.append(piece)
    return pairs, raw_tokens


def merge_cookie_header(
    jar: dict[str, str],
    custom_cookie_str: str | None,
    redirect_overrides: dict[str, str],
    *,
    replace_cookies: bool = False,
) -> str | None:
    merged: dict[str, str] = {} if replace_cookies else dict(jar)
    raw_tokens: list[str] = []
    if custom_cookie_str:
        custom_pairs, raw_tokens = parse_cookie_header(custom_cookie_str)
        merged.update(custom_pairs)
    if redirect_overrides:
        merged.update(redirect_overrides)
    parts = [f"{k}={v}" for k, v in merged.items()] + raw_tokens
    return "; ".join(parts) if parts else None


def resolve_target(base_url: str, req_path: str, preserve_fragment: bool = False) -> tuple[str, str, int, str, bool]:
    """Return (scheme, host, port, raw_request_target, auto_wire) WITHOUT normalizing dot-segments.
    When `base_url` is provided and `req_path` is a malformed/non-RFC absolute-URI (e.g. `http:///protected/path`,
    `http://x:bad/y`), connect to `base_url` and auto-enable raw wire mode with `req_path` as the verbatim
    request-target instead of crashing."""
    raw = req_path.strip()
    if re.match(r"^https?://", raw, re.IGNORECASE):
        m = re.match(r"^(https?)://([^/?#]+)(.*)$", raw, re.IGNORECASE)
        if m:
            scheme = m.group(1).lower()
            authority = m.group(2)
            rest = m.group(3) or "/"
            try:
                sp = urlsplit(f"{scheme}://{authority}/")
                host = sp.hostname or ""
                port = sp.port or (443 if scheme == "https" else 80)
                if host:
                    if not preserve_fragment and "#" in rest:
                        rest = rest.split("#", 1)[0] or "/"
                    if not rest.startswith("/"):
                        rest = "/" + rest
                    return scheme, host, port, rest, False
            except ValueError:
                pass
        if base_url:
            sp = urlsplit(base_url)
            scheme = (sp.scheme or "http").lower()
            host = sp.hostname or ""
            if host:
                port = sp.port or (443 if scheme == "https" else 80)
                return scheme, host, port, raw, True
        raise ValueError(f"Invalid URL: {raw}")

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
    if not preserve_fragment and "#" in raw:
        raw = raw.split("#", 1)[0]
    if not raw.startswith("/"):
        base_dir = sp.path or "/"
        if not base_dir.endswith("/"):
            base_dir = base_dir.rsplit("/", 1)[0] + "/"
        raw = base_dir + raw
    return scheme, host, port, raw, False


def _split_non_interim_response(raw_resp: bytes) -> tuple[str, int, str, bytes, bytes, list[tuple[str, str]], bool]:
    """Skip leading HTTP 100/102/103 interim responses and parse final (http_ver, status, reason, head, body, headers, has_headers)."""
    buf = raw_resp
    while True:
        crlf = buf.find(b"\r\n\r\n")
        lf = buf.find(b"\n\n")
        if crlf != -1 and (lf == -1 or crlf <= lf):
            sep, sep_len = crlf, 4
        elif lf != -1:
            sep, sep_len = lf, 2
        else:
            return "", 0, "", buf, b"", [], False
        head_b = buf[:sep]
        rest_b = buf[sep + sep_len :]
        head_lines = head_b.decode("latin-1", errors="replace").splitlines()
        http_ver = ""
        status = 0
        reason = ""
        if head_lines:
            sm = re.match(r"^HTTP/(\d\.\d)\s+(\d{3})(?:[ \t]+([^\r\n]*))?", head_lines[0].strip())
            if sm:
                http_ver = sm.group(1)
                status = int(sm.group(2))
                reason = (sm.group(3) or "").strip()
        if status in (100, 102, 103):
            buf = rest_b
            continue
        headers_list: list[tuple[str, str]] = []
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers_list.append((k.strip().lower(), v.strip()))
        return http_ver, status, reason, head_b, rest_b, headers_list, True


def _find_chunked_body_end(body_b: bytes) -> int | None:
    """Parse HTTP/1.1 chunked transfer-encoding framing to locate the exact end offset of the body."""
    pos = 0
    n = len(body_b)
    while pos < n:
        eol = body_b.find(b"\r\n", pos)
        if eol == -1:
            return None
        size_tok = body_b[pos:eol].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_tok, 16)
        except ValueError:
            m = _CHUNKED_END_RE.search(body_b)
            return m.end() if m else None
        if chunk_size < 0:
            return None
        pos = eol + 2
        if chunk_size == 0:
            # Consume optional trailer headers ending in empty CRLF line
            if body_b[pos : pos + 2] == b"\r\n":
                return pos + 2
            end_trail = body_b.find(b"\r\n\r\n", pos)
            if end_trail == -1:
                return None
            return end_trail + 4
        if pos + chunk_size + 2 > n:
            return None
        pos += chunk_size + 2
    return None


def _response_wants_close(http_ver: str, headers_list: list[tuple[str, str]]) -> bool:
    conn_vals = " ".join(v.lower() for k, v in headers_list if k == "connection")
    return ("close" in conn_vals) or (http_ver == "1.0" and "keep-alive" not in conn_vals)


def _parse_all_responses(raw_resp: bytes, is_head: bool) -> tuple[str, int, str, bytes, list[tuple[str, str]], list[dict], bytes, bool]:
    """Parse the primary HTTP response plus any secondary pipelined/smuggled responses in `raw_resp`.
    Returns (http_ver, status, reason, body_b, headers_list, extra_responses, trailing_unparsed, can_reuse)."""
    http_ver, status, reason, _head_b, rest_b, headers_list, has_headers = _split_non_interim_response(raw_resp)
    if not has_headers:
        if raw_resp:
            head_lines = raw_resp.decode("latin-1", errors="replace").splitlines()
            if head_lines:
                sm = re.match(r"^HTTP/(\d\.\d)\s+(\d{3})(?:[ \t]+([^\r\n]*))?", head_lines[0].strip())
                if sm:
                    http_ver = sm.group(1)
                    status = int(sm.group(2))
                    reason = (sm.group(3) or "").strip()
            if status == 0:
                rest_b = raw_resp
        return http_ver, status, reason, rest_b, headers_list, [], b"", False

    mode, cl_val = _detect_raw_framing(status, headers_list, is_head)
    leftover = b""
    body_b = rest_b
    can_reuse = status > 0 and mode != "close" and not _response_wants_close(http_ver, headers_list)
    if mode == "complete":
        body_b = b""
        leftover = rest_b
    elif mode == "cl":
        if cl_val is not None and len(rest_b) >= cl_val:
            body_b = rest_b[:cl_val]
            leftover = rest_b[cl_val:]
        else:
            can_reuse = False
    elif mode == "chunked":
        end_off = _find_chunked_body_end(rest_b)
        if end_off is not None:
            raw_chunked = rest_b[:end_off]
            decoded = _decode_chunked_body(raw_chunked)
            body_b = decoded if decoded is not None else raw_chunked
            leftover = rest_b[end_off:]
        else:
            can_reuse = False

    extra_responses: list[dict] = []
    cur = leftover
    while cur and len(extra_responses) < 8 and cur.lstrip(b"\r\n").startswith(b"HTTP/"):
        cur = cur.lstrip(b"\r\n")
        e_ver, e_status, e_reason, _eh, e_rest, e_hdrs, e_has = _split_non_interim_response(cur)
        if not e_has or e_status == 0:
            can_reuse = False
            break
        e_mode, e_cl = _detect_raw_framing(e_status, e_hdrs, False)
        if _response_wants_close(e_ver, e_hdrs):
            can_reuse = False
        e_complete = False
        if e_mode == "complete":
            e_body, cur = b"", e_rest
            e_complete = True
        elif e_mode == "cl" and e_cl is not None and len(e_rest) >= e_cl:
            e_body, cur = e_rest[:e_cl], e_rest[e_cl:]
            e_complete = True
        elif e_mode == "chunked":
            e_end = _find_chunked_body_end(e_rest)
            if e_end is not None:
                e_raw = e_rest[:e_end]
                e_dec = _decode_chunked_body(e_raw)
                e_body = e_dec if e_dec is not None else e_raw
                cur = e_rest[e_end:]
                e_complete = True
            else:
                e_body, cur = e_rest, b""
                can_reuse = False
        else:
            e_body, cur = e_rest, b""
            can_reuse = False
        extra_responses.append({
            "http_ver": e_ver,
            "status": e_status,
            "reason": e_reason,
            "len": len(e_body),
            "sha": hashlib.sha1(e_body).hexdigest()[:8],
            "headers": e_hdrs,
            "body": e_body,
            "complete": e_complete,
        })

    # Never leave unparsed trailing bytes in `persist_conn["buf"]` across keep_alive requests
    if cur:
        can_reuse = False

    return http_ver, status, reason, body_b, headers_list, extra_responses, cur, can_reuse


def _detect_raw_framing(
    status: int,
    headers_list: list[tuple[str, str]],
    is_head: bool,
) -> tuple[str, int | None]:
    if is_head or status in (204, 304) or (100 <= status < 200):
        return "complete", None
    for k, v in headers_list:
        if k == "transfer-encoding" and "chunked" in v.lower():
            return "chunked", None
    cl_vals: list[int] = []
    for k, v in headers_list:
        if k == "content-length":
            try:
                val = int(v.strip())
                if val >= 0:
                    cl_vals.append(val)
            except ValueError:
                return "close", None
    if cl_vals and len(set(cl_vals)) == 1:
        return "cl", cl_vals[0]
    return "close", None


_CHUNKED_END_RE = re.compile(rb"(?:^|\r\n)0(?:;[^\r\n]*)?\r\n(?:[^\r\n]+\r\n)*\r\n")
_HTTP_REQ_LINE_RE = re.compile(
    r"(?im)^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT)\s+[^\r\n]+\s+HTTP/\d(?:\.\d)?\r?$"
)


def _looks_like_smuggling_or_pipelined(wire: str) -> bool:
    if len(_HTTP_REQ_LINE_RE.findall(wire)) >= 2:
        return True
    head_part = re.split(r"\r?\n\r?\n", wire, maxsplit=1)[0].lower()
    cl_cnt = len(re.findall(r"(?m)^\s*content[-_ ]length\s*:", head_part))
    te_cnt = len(re.findall(r"(?m)^\s*transfer[-_ ]encoding\s*:", head_part))
    return (cl_cnt >= 1 and te_cnt >= 1) or cl_cnt >= 2 or te_cnt >= 2


def _close_persist_conn(persist_conn: dict | None) -> None:
    if not persist_conn:
        return
    old_sock = persist_conn.get("sock")
    persist_conn["sock"] = None
    persist_conn["key"] = None
    persist_conn["buf"] = b""
    if old_sock is not None:
        try:
            old_sock.close()
        except Exception:
            pass


def _open_wire_socket(scheme: str, host: str, port: int, timeout_sec: float) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=timeout_sec)
    sock.settimeout(timeout_sec)
    if scheme == "https":
        ctx = ssl._create_unverified_context()
        sock = ctx.wrap_socket(sock, server_hostname=host)
    return sock


def send_raw_http(
    scheme: str,
    host: str,
    port: int,
    raw_http: str | bytes,
    timeout_sec: float,
    deadline: float | None = None,
    preserve_line_endings: bool = False,
    persist_conn: dict | None = None,
) -> dict:
    if isinstance(raw_http, bytes):
        payload = raw_http
        wire_text = raw_http.decode("latin-1", errors="replace")
    else:
        wire = raw_http
        if not preserve_line_endings:
            if "\r\n" not in wire:
                wire = wire.replace("\n", "\r\n")
            if not wire.endswith("\r\n\r\n") and "\r\n\r\n" not in wire:
                wire += "\r\n\r\n"
        payload = _encode_wire_str(wire)
        wire_text = wire
    is_head = bool(re.match(r"^\s*HEAD\s+", wire_text, re.IGNORECASE))
    req_line_count = len(_HTTP_REQ_LINE_RE.findall(wire_text))
    expect_second_resp = _looks_like_smuggling_or_pipelined(wire_text)
    expected_resps = max(2, req_line_count) if expect_second_resp else 1

    t0 = time.monotonic()
    req_deadline = t0 + timeout_sec
    if deadline is not None:
        req_deadline = min(req_deadline, deadline)

    conn_key = (scheme, host, port)
    reconnected = False
    reused = False
    sock: socket.socket | None = None
    initial_buf = b""
    if persist_conn is not None and persist_conn.get("sock") is not None:
        if persist_conn.get("key") == conn_key:
            sock = persist_conn["sock"]
            initial_buf = persist_conn.get("buf", b"")
            persist_conn["buf"] = b""
            reused = True
        else:
            _close_persist_conn(persist_conn)

    if sock is None:
        connect_timeout = max(0.25, req_deadline - time.monotonic())
        sock = _open_wire_socket(scheme, host, port, connect_timeout)

    chunks: list[bytes] = [initial_buf] if initial_buf else []
    total = len(initial_buf)
    server_closed = False
    keep_socket_open = False

    try:
        for attempt in range(2):
            try:
                sock.settimeout(max(0.25, req_deadline - time.monotonic()))
                sock.sendall(payload)
            except OSError:
                if attempt == 0 and reused:
                    _close_persist_conn(persist_conn)
                    reused = False
                    reconnected = True
                    chunks = []
                    total = 0
                    connect_timeout = max(0.25, req_deadline - time.monotonic())
                    sock = _open_wire_socket(scheme, host, port, connect_timeout)
                    continue
                raise

            smuggle_deadline: float | None = None
            first_complete_bytes: int | None = None
            got_any_on_this_attempt = False
            while total < 131_072:
                now_t = time.monotonic()
                rem = req_deadline - now_t
                if rem <= 0.02:
                    break
                cur_buf = b"".join(chunks)
                _ver, status, _reason, _head_b, body_b, headers_list, has_headers = _split_non_interim_response(cur_buf)
                if has_headers:
                    mode, cl_val = _detect_raw_framing(status, headers_list, is_head)
                    is_complete = (
                        mode == "complete"
                        or (mode == "cl" and cl_val is not None and len(body_b) >= cl_val)
                        or (mode == "chunked" and _find_chunked_body_end(body_b) is not None)
                    )
                    if is_complete:
                        if expect_second_resp:
                            # Fast-exit immediately whenever all expected pipelined/smuggled responses are ALREADY
                            # complete in `cur_buf` (even if both arrived inside packet #1!) with no trailing bytes.
                            _pv, _ps, _pr, _pb, _ph, p_extra, p_trail, _preuse = _parse_all_responses(cur_buf, is_head)
                            if (
                                1 + len(p_extra) >= expected_resps
                                and not p_trail
                                and all(er.get("complete") for er in p_extra)
                            ):
                                break
                            if smuggle_deadline is None:
                                smuggle_deadline = min(req_deadline, now_t + 1.2)
                                first_complete_bytes = total
                            smuggle_rem = smuggle_deadline - now_t
                            if smuggle_rem <= 0.02:
                                break
                            # Wait up to full `smuggle_rem` (1.2s) for the 1st byte of a pipelined/smuggled 2nd response,
                            # and use a short 0.35s idle tail timeout once extra bytes have started arriving!
                            has_extra_bytes = (
                                (first_complete_bytes is not None and total > first_complete_bytes)
                                or bool(p_extra)
                                or bool(p_trail)
                            )
                            wait_cap = min(rem, smuggle_rem, 0.35) if has_extra_bytes else min(rem, smuggle_rem)
                            sock.settimeout(max(0.05, wait_cap))
                        else:
                            break
                    elif mode == "close":
                        sock.settimeout(min(rem, 2.0) if len(body_b) > 0 else max(0.05, rem))
                    else:
                        sock.settimeout(max(0.05, rem))
                else:
                    sock.settimeout(max(0.05, rem))
                try:
                    data = sock.recv(8192)
                    if not data:
                        server_closed = True
                        break
                    got_any_on_this_attempt = True
                    chunks.append(data)
                    total += len(data)
                except socket.timeout:
                    break
                except OSError:
                    server_closed = True
                    break

            if (
                attempt == 0
                and reused
                and server_closed
                and not got_any_on_this_attempt
                and total == 0
                and (req_deadline - time.monotonic()) > 0.25
            ):
                _close_persist_conn(persist_conn)
                reused = False
                reconnected = True
                server_closed = False
                chunks = []
                total = 0
                connect_timeout = max(0.25, req_deadline - time.monotonic())
                sock = _open_wire_socket(scheme, host, port, connect_timeout)
                continue
            break

        raw_resp = b"".join(chunks)
        http_ver, status, reason, body_b, headers_list, extra_responses, trailing, can_reuse = _parse_all_responses(raw_resp, is_head)
        if persist_conn is not None and not server_closed and can_reuse:
            persist_conn["sock"] = sock
            persist_conn["key"] = conn_key
            persist_conn["buf"] = trailing
            keep_socket_open = True
    finally:
        if not keep_socket_open:
            if persist_conn is not None and persist_conn.get("sock") is sock:
                _close_persist_conn(persist_conn)
            elif sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "http_ver": http_ver,
        "status": status,
        "reason": reason,
        "headers": headers_list,
        "body": body_b,
        "elapsed_ms": elapsed_ms,
        "redirects": [],
        "wire": True,
        "extra_responses": extra_responses,
        "reconnected": reconnected,
    }


def send_single_request(
    base_url: str,
    req_spec: dict,
    jar: dict[str, str],
    default_timeout: float,
    deadline: float | None = None,
    keep_alive: bool = False,
    persist_conn: dict | None = None,
) -> dict:
    timeout_sec = max(1.0, min(float(req_spec.get("timeout_sec", default_timeout)), 20.0))
    preserve_method_case = bool(req_spec.get("preserve_method_case", False))
    raw_method = str(req_spec.get("method", "GET"))
    method = (raw_method if preserve_method_case else raw_method.upper().strip()) or "GET"
    has_raw_path = req_spec.get("raw_path") is not None
    raw_path_arg = req_spec.get("path")
    req_path = "/" if raw_path_arg is None else str(raw_path_arg)
    preserve_path = req_spec.get("preserve_path", True) is not False
    follow_redirects = bool(req_spec.get("follow_redirects", False))
    replace_cookies = bool(req_spec.get("replace_cookies", False))
    omit_default_headers = bool(req_spec.get("omit_default_headers", False))
    omit_host = bool(req_spec.get("omit_host", False))
    http_version = "HTTP/1.1" if req_spec.get("http_version") is None else str(req_spec.get("http_version"))
    preserve_line_endings = bool(req_spec.get("preserve_line_endings", False))

    resolve_input = req_path
    if has_raw_path and not base_url and re.match(r"^https?://", str(req_spec["raw_path"]).strip(), re.IGNORECASE):
        resolve_input = str(req_spec["raw_path"]).strip()
    scheme, host, port, target_path, auto_wire = resolve_target(
        base_url,
        resolve_input,
        preserve_fragment=bool(req_spec.get("wire_mode", False)),
    )
    if not preserve_path and not has_raw_path and not auto_wire:
        joined = urljoin(f"{scheme}://{_bracket_host(host)}:{port}/", target_path)
        sp = urlsplit(joined)
        target_path = (sp.path or "/") + (f"?{sp.query}" if sp.query else "")

    def _collect_set_cookies(r_obj: dict) -> None:
        all_sc = [v for k, v in r_obj["headers"] if k == "set-cookie"]
        for er in r_obj.get("extra_responses") or []:
            all_sc.extend(v for k, v in er.get("headers", []) if k == "set-cookie")
        if all_sc:
            parse_set_cookie_headers(all_sc, jar)

    if req_spec.get("raw_http_b64"):
        raw_bytes = base64.b64decode(str(req_spec["raw_http_b64"]))
        res = send_raw_http(
            scheme, host, port, raw_bytes, timeout_sec,
            deadline=deadline, preserve_line_endings=True,
            persist_conn=persist_conn if keep_alive else None,
        )
        _collect_set_cookies(res)
        return res

    if req_spec.get("raw_http"):
        default_port = 443 if scheme == "https" else 80
        host_for_hdr = _bracket_host(host)
        host_hdr = host_for_hdr if port == default_port else f"{host_for_hdr}:{port}"
        raw_http_str = str(req_spec["raw_http"]).replace("{HOST}", host_hdr)
        res = send_raw_http(
            scheme,
            host,
            port,
            raw_http_str,
            timeout_sec,
            deadline=deadline,
            preserve_line_endings=preserve_line_endings,
            persist_conn=persist_conn if keep_alive else None,
        )
        _collect_set_cookies(res)
        return res

    body_bytes: bytes | None = None
    if req_spec.get("body_b64"):
        body_bytes = base64.b64decode(str(req_spec["body_b64"]))
    elif req_spec.get("body") is not None:
        body_bytes = str(req_spec["body"]).encode("utf-8", errors="surrogateescape")

    # Separate dict headers (so Cookie merges safely with session jar) from raw extra_headers (kept verbatim)
    base_headers: list[tuple[str, str]] = []
    extra_hdr_list: list[tuple[str, str]] = []
    raw_extra_lines: list[str] = []
    custom_cookie_str: str | None = None
    extra_has_cookie = False
    extra_needs_wire = False
    extra_lower_names: set[str] = set()
    seen_all_hdr_names: set[str] = set()

    _FRAMING_HDR_RE = re.compile(r"^(?:transfer[-_ ]encoding|content[-_ ]length)$")
    if isinstance(req_spec.get("headers"), dict):
        for k, v in req_spec["headers"].items():
            ks, vs = str(k), str(v)
            kl = ks.strip().lower()
            if _FRAMING_HDR_RE.match(kl):
                extra_needs_wire = True
            seen_all_hdr_names.add(kl)
            if kl == "cookie":
                custom_cookie_str = vs if custom_cookie_str is None else f"{custom_cookie_str}; {vs}"
            else:
                base_headers.append((ks, vs))

    if isinstance(req_spec.get("extra_headers"), list):
        for line in req_spec["extra_headers"]:
            s = str(line)
            raw_extra_lines.append(s)
            if ":" in s:
                k, v = s.split(":", 1)
                if not k or any(ch.isspace() or ord(ch) < 0x21 or ord(ch) > 0x7E for ch in k):
                    extra_needs_wire = True
                if any((ord(ch) < 0x20 and ch != "\t") or ord(ch) > 0x7E for ch in v):
                    extra_needs_wire = True
                ks, vs = k.strip(), v.strip()
                kl = ks.lower()
                # Auto-enable wire_mode on custom/obfuscated framing headers or duplicate header names so http.client
                # never normalizes/rejects them and extra smuggled responses are captured accurately!
                if _FRAMING_HDR_RE.match(kl) or kl in seen_all_hdr_names:
                    extra_needs_wire = True
                seen_all_hdr_names.add(kl)
                extra_hdr_list.append((ks, vs))
                extra_lower_names.add(kl)
                if kl == "cookie":
                    extra_has_cookie = True
            else:
                extra_needs_wire = True

    wire_mode = bool(
        req_spec.get("wire_mode", False)
        or has_raw_path
        or auto_wire
        or extra_needs_wire
        or bool(req_spec.get("omit_content_length", False))
        or _needs_wire_mode_path(target_path)
        or req_spec.get("http_version") is not None
        or omit_host
        or preserve_method_case
        or (keep_alive and not follow_redirects)
    )

    all_initial_lower = {k.lower() for k, _ in base_headers} | extra_lower_names
    if not omit_default_headers:
        if "user-agent" not in all_initial_lower:
            base_headers.append(
                ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0 Safari/537.36")
            )
        if "accept" not in all_initial_lower:
            base_headers.append(("Accept", "*/*"))

    if wire_mode:
        wire_target = str(req_spec["raw_path"]) if has_raw_path else target_path
        req_line = f"{method} {wire_target} {http_version}" if http_version else f"{method} {wire_target}"
        hdr_lines: list[str] = [req_line]
        seen_wire = set(all_initial_lower)
        if not omit_host and "host" not in seen_wire:
            default_port = 443 if scheme == "https" else 80
            host_for_hdr = _bracket_host(host)
            host_hdr = host_for_hdr if port == default_port else f"{host_for_hdr}:{port}"
            hdr_lines.append(f"Host: {host_hdr}")
            seen_wire.add("host")
        for hk, hv in base_headers:
            hdr_lines.append(f"{hk}: {hv}")
        # Preserve extra_headers verbatim in wire_mode (no whitespace stripping around ':')
        for raw_line in raw_extra_lines:
            hdr_lines.append(raw_line)
        if custom_cookie_str is not None:
            merged_cookie = merge_cookie_header(jar, custom_cookie_str, {}, replace_cookies=replace_cookies)
            if merged_cookie:
                hdr_lines.append(f"Cookie: {merged_cookie}")
        elif not extra_has_cookie:
            merged_cookie = merge_cookie_header(jar, None, {}, replace_cookies=replace_cookies)
            if merged_cookie:
                hdr_lines.append(f"Cookie: {merged_cookie}")
        omit_content_length = bool(req_spec.get("omit_content_length", False))
        raw_has_framing_hdr = any(
            re.search(r"(?:^|\r?\n)\s*(?:transfer[-_ ]encoding|content[-_ ]length)\b", ln, re.IGNORECASE)
            for ln in raw_extra_lines
        )
        if (
            body_bytes is not None
            and not omit_content_length
            and not raw_has_framing_hdr
            and "content-length" not in seen_wire
            and "transfer-encoding" not in seen_wire
        ):
            hdr_lines.append(f"Content-Length: {len(body_bytes)}")
        if "connection" not in seen_wire:
            if keep_alive:
                hdr_lines.append("Connection: keep-alive")
            elif not omit_default_headers and http_version.upper() != "HTTP/1.0":
                hdr_lines.append("Connection: close")
        wire_head = _encode_wire_str("\r\n".join(hdr_lines) + "\r\n\r\n")
        wire_payload = wire_head + (body_bytes or b"")
        res = send_raw_http(
            scheme, host, port, wire_payload, timeout_sec,
            deadline=deadline, preserve_line_endings=True,
            persist_conn=persist_conn if keep_alive else None,
        )
        _collect_set_cookies(res)
        return res

    redirects: list[str] = []
    redirect_cookie_overrides: dict[str, str] = {}
    cur_scheme, cur_host, cur_port, cur_path = scheme, host, port, target_path
    cur_method, cur_body = method, body_bytes
    cur_headers = list(base_headers)
    cur_extra = list(extra_hdr_list)
    t0 = time.monotonic()

    max_hops = 5 if follow_redirects else 0
    for hop in range(max_hops + 1):
        eff_timeout = timeout_sec
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.15:
                raise TimeoutError("Batch deadline exceeded before request hop")
            eff_timeout = min(timeout_sec, max(0.5, rem))

        hop_headers = list(cur_headers) + list(cur_extra)
        cur_seen = {k.lower() for k, _ in hop_headers}

        # Merge session jar + custom headers["Cookie"] + redirect Set-Cookie (without mutating jar or extra_headers)
        if custom_cookie_str is not None:
            merged_cookie = merge_cookie_header(
                jar, custom_cookie_str, redirect_cookie_overrides, replace_cookies=replace_cookies
            )
            if merged_cookie:
                hop_headers.append(("Cookie", merged_cookie))
                cur_seen.add("cookie")
        elif not extra_has_cookie:
            merged_cookie = merge_cookie_header(
                jar, None, redirect_cookie_overrides, replace_cookies=replace_cookies
            )
            if merged_cookie:
                hop_headers.append(("Cookie", merged_cookie))
                cur_seen.add("cookie")

        conn = (
            http.client.HTTPSConnection(
                cur_host, cur_port, timeout=eff_timeout, context=ssl._create_unverified_context()
            )
            if cur_scheme == "https"
            else http.client.HTTPConnection(cur_host, cur_port, timeout=eff_timeout)
        )
        try:
            skip_host = "host" in cur_seen
            conn.putrequest(cur_method, cur_path, skip_host=skip_host, skip_accept_encoding=True)
            for hk, hv in hop_headers:
                conn.putheader(hk, hv)
            if cur_body is not None and "content-length" not in cur_seen and "transfer-encoding" not in cur_seen:
                conn.putheader("Content-Length", str(len(cur_body)))
            conn.endheaders(cur_body)
            resp = conn.getresponse()
            body = resp.read(131_072)
            headers_list = [(k.lower(), v) for k, v in resp.getheaders()]
            status = resp.status
            reason = (resp.reason or "").strip()
            http_ver = f"{resp.version // 10}.{resp.version % 10}" if resp.version else "1.1"
        finally:
            try:
                conn.close()
            except Exception:
                pass

        set_cookies = [v for k, v in headers_list if k == "set-cookie"]
        parse_set_cookie_headers(set_cookies, jar, overrides=redirect_cookie_overrides)

        loc = next((v for k, v in headers_list if k == "location"), None)
        if hop < max_hops and status in (301, 302, 303, 307, 308) and loc:
            if deadline is not None and (deadline - time.monotonic()) <= 0.25:
                redirects.append(f"{status}->{loc[:100]}(stopped:deadline)")
                break
            redirects.append(f"{status}->{loc[:120]}")
            next_base = f"{cur_scheme}://{_bracket_host(cur_host)}:{cur_port}{cur_path}"
            next_scheme, next_host, next_port, next_path, _next_aw = resolve_target(next_base, loc)

            # Strip stale body headers when 301/302/303 rewrites POST/PUT/PATCH -> GET
            if status in (301, 302, 303) and cur_method not in ("GET", "HEAD"):
                cur_method = "GET"
                cur_body = None
                cur_headers = [(k, v) for k, v in cur_headers if k.lower() not in BODY_HEADERS]
                cur_extra = [(k, v) for k, v in cur_extra if k.lower() not in BODY_HEADERS]

            # Strip Host & Authorization when redirecting across origins
            if (next_scheme, next_host, next_port) != (cur_scheme, cur_host, cur_port):
                cur_headers = [(k, v) for k, v in cur_headers if k.lower() not in ("host", "authorization")]
                cur_extra = [(k, v) for k, v in cur_extra if k.lower() not in ("host", "authorization")]

            cur_scheme, cur_host, cur_port, cur_path = next_scheme, next_host, next_port, next_path
            continue

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "http_ver": http_ver,
            "status": status,
            "reason": reason,
            "headers": headers_list,
            "body": body,
            "elapsed_ms": elapsed_ms,
            "redirects": redirects,
            "wire": False,
            "extra_responses": [],
            "reconnected": False,
        }

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "http_ver": http_ver,
        "status": status,
        "reason": reason,
        "headers": headers_list,
        "body": body,
        "elapsed_ms": elapsed_ms,
        "redirects": redirects,
        "wire": False,
        "extra_responses": [],
        "reconnected": False,
    }


_UUID_RE = re.compile(
    r"(?<![0-9a-fA-F{])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F}])"
)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_RFC_DATE_RE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+\w+\b"
)
_EPOCH_RE = re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b")
_NONCE_ATTR_RE = re.compile(r"""(\bnonce\s*=\s*["'])[^"']{4,}(["'])""", re.IGNORECASE)
_HIDDEN_INPUT_RE = re.compile(
    r"""(<input\b[^>]*?(?:name|id)\s*=\s*["']?[^"'>\s]*(?:csrf|xsrf|token|nonce|state|authenticity|__requestverificationtoken|__viewstate)[^"'>\s]*["']?[^>]*?\bvalue\s*=\s*["'])([^"']{6,})(["'])""",
    re.IGNORECASE,
)
_HIDDEN_INPUT_REV_RE = re.compile(
    r"""(<input\b[^>]*?\bvalue\s*=\s*["'])([^"']{6,})(["'][^>]*?(?:name|id)\s*=\s*["']?[^"'>\s]*(?:csrf|xsrf|token|nonce|state|authenticity|__requestverificationtoken|__viewstate)[^"'>\s]*["']?)""",
    re.IGNORECASE,
)
_META_TOKEN_RE = re.compile(
    r"""(<meta\b[^>]*?(?:csrf|xsrf|nonce|token)[^>]*?\bcontent\s*=\s*["'])([^"']{6,})(["'])""",
    re.IGNORECASE,
)
_JSON_DYN_RE = re.compile(
    r"""("(?:csrf[_a-z0-9-]*|xsrf[_a-z0-9-]*|nonce|request[_-]?id|trace[_-]?id|timestamp|ts|time|expires[_a-z]*|iat|exp)"\s*:\s*)(?:"[^"]{4,}"|\d{9,13}(?:\.\d+)?)""",
    re.IGNORECASE,
)


def _mask_non_flag_group(m: re.Match[str]) -> str:
    val = m.group(2)
    if "{" in val and "}" in val:
        return m.group(0)
    return f"{m.group(1)}<DYN>{m.group(3)}"


def normalize_for_diff(body: bytes, req_path: str) -> str:
    """Compute a normalized SHA-1 prefix that ignores dynamic CSRF/nonce/UUID/timestamp/echo noise
    without ever masking hidden inputs named 'flag'/secrets or brace-wrapped UUID flags."""
    if not body:
        return hashlib.sha1(b"").hexdigest()[:8]
    if b"\x00" in body[:512]:
        return hashlib.sha1(body).hexdigest()[:8]
    text = body.decode("utf-8", errors="replace")
    # Strip reflected request path / query (only when non-trivial length >= 4)
    if req_path:
        for cand in (req_path, unquote(req_path)):
            c = cand.strip()
            if len(c) >= 4 and c in text:
                text = text.replace(c, "<REQ_PATH>")
    text = _HIDDEN_INPUT_RE.sub(_mask_non_flag_group, text)
    text = _HIDDEN_INPUT_REV_RE.sub(_mask_non_flag_group, text)
    text = _META_TOKEN_RE.sub(_mask_non_flag_group, text)
    text = _NONCE_ATTR_RE.sub(r"\1<DYN>\2", text)
    text = _JSON_DYN_RE.sub(r'\1"<DYN>"', text)
    text = _UUID_RE.sub("<UUID>", text)
    text = _ISO_TS_RE.sub("<TS>", text)
    text = _RFC_DATE_RE.sub("<DATE>", text)
    text = _EPOCH_RE.sub("<EPOCH>", text)
    return hashlib.sha1(text.encode("utf-8", errors="ignore")).hexdigest()[:8]


def format_body_preview(body: bytes, max_chars: int) -> str:
    if not body:
        return ""
    if b"\x00" in body[:512]:
        return f"<binary {len(body)}B hex={body[:24].hex()}>"
    text = body.decode("utf-8", errors="replace")
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= max_chars:
        return compact
    sep = " ... "
    usable = max(20, max_chars - len(sep))
    head = max(10, int(usable * 0.7))
    tail = max(10, usable - head)
    if head + tail > usable:
        head = max(10, usable - tail)
    return f"{compact[:head]}{sep}{compact[-tail:]}"


def format_diff_preview(body: bytes, base_body: bytes | None, max_chars: int) -> str:
    """When body shares a long common prefix with baseline (e.g. HTML header/nav), center around the diff."""
    if not body:
        return ""
    if b"\x00" in body[:512] or not base_body or b"\x00" in base_body[:512]:
        return format_body_preview(body, max_chars)
    compact = re.sub(r"\s+", " ", body.decode("utf-8", errors="replace")).strip()
    if len(compact) <= max_chars:
        return compact
    base_compact = re.sub(r"\s+", " ", base_body.decode("utf-8", errors="replace")).strip()
    limit = min(len(compact), len(base_compact))
    cp = 0
    while cp < limit and compact[cp] == base_compact[cp]:
        cp += 1
    if cp > 120:
        win = max(40, max_chars - 10)
        start = max(0, min(cp - 40, len(compact) - win))
        end = min(len(compact), start + win)
        prefix = "... " if start > 0 else ""
        suffix = " ..." if end < len(compact) else ""
        return f"{prefix}{compact[start:end]}{suffix}"
    return format_body_preview(body, max_chars)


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
    max_total_sec = max(3.0, min(float(params.get("max_total_sec", 40.0)), 42.0))
    batch_deadline = time.monotonic() + max_total_sec

    baseline_label = str(params.get("baseline_label") or "").strip()
    diff_from_first = bool(params.get("diff_from_first", False)) or bool(baseline_label)
    keep_alive = bool(params.get("keep_alive", False))
    single_mode = len(requests_list) == 1
    default_body_cap = 1600 if single_mode else 320
    max_body_chars = max(80, min(int(params.get("max_body_chars", default_body_cap)), 4000))

    results: list[dict] = []
    skipped_by_deadline = 0
    stopped_by_signal = False
    persist_conn: dict | None = {"sock": None, "key": None, "buf": b""} if keep_alive else None

    def _on_sigterm(_signum, _frame):
        raise _StopRequested()

    prev_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        for idx, req_spec in enumerate(requests_list):
            if not isinstance(req_spec, dict):
                continue
            rem = batch_deadline - time.monotonic()
            if rem <= 0.35:
                skipped_by_deadline = len(requests_list) - idx
                break
            def _esc_disp(s: str) -> str:
                return s.replace("\r", "\\r").replace("\n", "\\n").replace("\x00", "\\x00")

            label = str(req_spec.get("label") or f"req_{idx}").strip()[:40]
            preserve_method_case = bool(req_spec.get("preserve_method_case", False))
            raw_method_disp = str(req_spec.get("method", "GET"))
            method = (raw_method_disp if preserve_method_case else raw_method_disp.upper().strip()) or "GET"
            raw_path_arg = req_spec.get("path")
            raw_path_str = "/" if raw_path_arg is None else str(raw_path_arg)
            has_raw_path = req_spec.get("raw_path") is not None
            is_raw_wire_blob = bool(req_spec.get("raw_http") or req_spec.get("raw_http_b64"))
            if req_spec.get("raw_http_b64"):
                try:
                    dec_first = base64.b64decode(str(req_spec["raw_http_b64"])).decode("latin-1", errors="replace").splitlines()[0]
                except Exception:
                    dec_first = str(req_spec["raw_http_b64"])[:40]
                path_disp = f"RAW_B64({_esc_disp(dec_first)[:80]})"
            elif req_spec.get("raw_http"):
                lines_raw = str(req_spec["raw_http"]).splitlines()
                first_ln = lines_raw[0] if lines_raw else ""
                path_disp = f"RAW({_esc_disp(first_ln)[:80]})"
            elif has_raw_path:
                path_disp = _esc_disp(str(req_spec["raw_path"]))[:120]
            else:
                path_disp = _esc_disp(raw_path_str)[:120]
            try:
                r = send_single_request(
                    base_url, req_spec, jar, default_timeout,
                    deadline=batch_deadline,
                    keep_alive=keep_alive,
                    persist_conn=persist_conn,
                )
                body = r["body"]
                sha = hashlib.sha1(body).hexdigest()[:8]
                diff_target = "" if is_raw_wire_blob else (str(req_spec["raw_path"]) if has_raw_path else raw_path_str)
                norm_sha = normalize_for_diff(body, diff_target)
                results.append(
                    {
                        "ok": True,
                        "label": label,
                        "method": method,
                        "path": path_disp,
                        "is_raw_blob": is_raw_wire_blob,
                        "http_ver": r.get("http_ver", ""),
                        "status": r["status"],
                        "reason": r.get("reason", ""),
                        "len": len(body),
                        "sha": sha,
                        "norm_sha": norm_sha,
                        "elapsed_ms": r["elapsed_ms"],
                        "headers": r["headers"],
                        "hdr_sig": _header_diff_sig(r["headers"]),
                        "redirects": r["redirects"],
                        "body": body,
                        "wire": bool(r.get("wire", False)),
                        "extra_responses": r.get("extra_responses") or [],
                        "reconnected": bool(r.get("reconnected", False)),
                    }
                )
            except _StopRequested:
                stopped_by_signal = True
                skipped_by_deadline = len(requests_list) - idx
                break
            except Exception as e:
                results.append(
                    {
                        "ok": False,
                        "label": label,
                        "method": method,
                        "path": path_disp,
                        "is_raw_blob": is_raw_wire_blob,
                        "error": f"{type(e).__name__}: {str(e)[:160]}",
                    }
                )
    except _StopRequested:
        stopped_by_signal = True
        skipped_by_deadline = max(skipped_by_deadline, len(requests_list) - len(results))
    finally:
        _close_persist_conn(persist_conn)
        signal.signal(signal.SIGTERM, prev_sigterm)

    if session_name:
        save_cookies(session_name, jar)

    baseline = None
    if diff_from_first and results:
        if baseline_label:
            baseline = next((r for r in results if r.get("ok") and r["label"] == baseline_label), None)
        if baseline is None:
            baseline = next((r for r in results if r.get("ok")), None)

    hdr_bits = [f"http_probe: {len(results)}/{len(requests_list)} request(s)" if skipped_by_deadline else f"http_probe: {len(results)} request(s)"]
    if base_url:
        hdr_bits.append(f"base={base_url}")
    if session_name:
        hdr_bits.append(f"session={session_name}({len(jar)} cookies)")
    if keep_alive:
        hdr_bits.append("keep_alive=1")
    if baseline:
        base_rsn = f" {baseline['reason'][:20]}" if baseline.get("reason") else ""
        hdr_bits.append(f"baseline={baseline['label']}({baseline['status']}{base_rsn}/{baseline['len']}B/{baseline['sha']})")
    if skipped_by_deadline:
        reason = "sigterm" if stopped_by_signal else "deadline_reached"
        hdr_bits.append(f"partial={len(results)}/{len(requests_list)} {reason}, skipped={skipped_by_deadline}")
    header_line = " | ".join(hdr_bits)

    # First pass: classify diffs, deduplicate identical normalized bodies, and build 1-line summaries
    seen_body_owner: dict[tuple[int, str, str], str] = {}
    if not single_mode and baseline is not None and baseline.get("body"):
        seen_body_owner[(baseline["status"], baseline.get("reason", ""), baseline["norm_sha"])] = baseline["label"]
    summary_lines: list[str] = []
    extra_resp_lines: dict[int, list[str]] = {}
    # Each entry: (priority, result_index, desired_cap, use_diff_preview)
    body_candidates: list[tuple[int, int, int, bool]] = []

    for idx, r in enumerate(results):
        req_disp = r["path"] if r.get("is_raw_blob") else f"{r['method']} {r['path']}"
        if not r["ok"]:
            summary_lines.append(f"- [{r['label']}] {req_disp} -> ERROR: {r['error']}")
            continue

        diff_tag = ""
        is_diff = False
        status_diff = False
        if baseline and r is not baseline:
            diffs: list[str] = []
            if r["status"] != baseline["status"]:
                diffs.append(f"status:{baseline['status']}->{r['status']}")
                status_diff = True
            elif r.get("reason", "") != baseline.get("reason", ""):
                diffs.append(f"reason:'{baseline.get('reason', '')[:20]}'->'{r.get('reason', '')[:20]}'")
                status_diff = True
            base_hsig = baseline.get("hdr_sig", {})
            cur_hsig = r.get("hdr_sig", {})
            if cur_hsig != base_hsig:
                h_diffs: list[str] = []
                for hk in sorted(set(base_hsig) | set(cur_hsig)):
                    bv = base_hsig.get(hk)
                    cv = cur_hsig.get(hk)
                    if bv != cv:
                        h_diffs.append(f"{hk}:{bv or '-'}->{cv or '-'}")
                        if len(h_diffs) >= 2:
                            break
                if h_diffs:
                    diffs.append(f"hdr({','.join(h_diffs)})")
            if r["norm_sha"] != baseline["norm_sha"]:
                if r["len"] != baseline["len"]:
                    diffs.append(f"len:{r['len'] - baseline['len']:+d}")
                else:
                    diffs.append("body")
            if r.get("extra_responses"):
                diffs.append(f"+{len(r['extra_responses'])}resp")
            if diffs:
                diff_tag = f" [DIFF {' '.join(diffs)}]"
                is_diff = True
            elif r["sha"] != baseline["sha"]:
                diff_tag = " [SAME~dyn]"
            else:
                diff_tag = " [SAME]"
        elif baseline and r is baseline:
            diff_tag = " [BASELINE]"

        body_key = (r["status"], r.get("reason", ""), r["norm_sha"])
        dup_of: str | None = None
        if not single_mode and r["body"]:
            owner = seen_body_owner.get(body_key)
            if owner is None:
                seen_body_owner[body_key] = r["label"]
            elif r is not baseline:
                dup_of = owner

        dup_str = f" (same body as [{dup_of}])" if dup_of else ""
        redir_str = f" redir=[{', '.join(r['redirects'])}]" if r["redirects"] else ""
        wire_str = " [wire]" if r.get("wire") else ""
        reconn_str = " [reconn]" if r.get("reconnected") else ""
        key_hdrs: list[str] = []
        for hk, hv in r["headers"]:
            if hk in KEY_HEADERS or hk.startswith("x-"):
                key_hdrs.append(f"{hk}={hv[:100]}")
        hdr_str = f" hdrs={{{'; '.join(key_hdrs[:6])}}}" if key_hdrs else ""
        rsn_str = f" {r['reason'][:24]}" if r.get("reason") else ""

        summary_lines.append(
            f"- [{r['label']}] {req_disp} -> {r['status']}{rsn_str} ({r['len']}B, {r['elapsed_ms']}ms, sha={r['sha']}){wire_str}{reconn_str}{diff_tag}{dup_str}{redir_str}{hdr_str}"
        )

        if r.get("extra_responses"):
            e_lines: list[str] = []
            for e_i, er in enumerate(r["extra_responses"], start=2):
                e_rsn = f" {er['reason'][:24]}" if er.get("reason") else ""
                e_kh: list[str] = []
                for ehk, ehv in er.get("headers", []):
                    if ehk in KEY_HEADERS or ehk.startswith("x-"):
                        e_kh.append(f"{ehk}={ehv[:80]}")
                e_hdr_part = f" hdrs={{{'; '.join(e_kh[:4])}}}" if e_kh else ""
                e_prev = format_body_preview(er["body"], 240)
                e_body_part = f" body: {e_prev}" if e_prev else ""
                e_lines.append(
                    f"    [+resp #{e_i}] {er['status']}{e_rsn} ({er['len']}B, sha={er['sha']}){e_hdr_part}{e_body_part}"
                )
            extra_resp_lines[idx] = e_lines

        if not r["body"] or dup_of is not None:
            continue

        if single_mode:
            body_candidates.append((0, idx, max_body_chars, False))
        elif status_diff:
            body_candidates.append((1, idx, min(max_body_chars * 2, 1800), True))
        elif is_diff:
            body_candidates.append((2, idx, min(max_body_chars * 2, 1400), True))
        elif r is baseline:
            body_candidates.append((3, idx, max_body_chars, False))
        elif baseline is None or len(results) <= 8:
            body_candidates.append((4, idx, max_body_chars, False))

    footer_lines: list[str] = []
    if session_name and jar:
        cookie_keys = ", ".join(f"{k}={v[:24]}" for k, v in list(jar.items())[:8])
        footer_lines.append(f"Session cookies ({session_name}): {cookie_keys}")

    base_chars = (
        len(header_line)
        + 1
        + sum(len(ln) + 1 for ln in summary_lines)
        + sum(len(ln) + 1 for lines in extra_resp_lines.values() for ln in lines)
        + sum(len(ln) + 1 for ln in footer_lines)
    )
    remaining_budget = max(0, MAX_OUTPUT_CHARS - base_chars - 120)

    # Second pass: allocate remaining char budget to body previews in strict priority order
    body_candidates.sort(key=lambda t: (t[0], t[1]))
    attached_bodies: dict[int, str] = {}
    omitted_bodies = 0
    total_cands = len(body_candidates)

    for pos, (_prio, r_idx, desired_cap, use_diff_prev) in enumerate(body_candidates):
        if remaining_budget < 120:
            omitted_bodies += 1
            continue
        left = max(1, total_cands - pos)
        if total_cands > 6 or remaining_budget < desired_cap * left:
            cap = min(desired_cap, max(100, (remaining_budget - 14 * left) // left))
        else:
            cap = min(desired_cap, max(100, remaining_budget - 14))
        r = results[r_idx]
        if use_diff_prev and baseline is not None:
            prev = format_diff_preview(r["body"], baseline["body"], cap)
        else:
            prev = format_body_preview(r["body"], cap)
        if prev:
            line = f"    body: {prev}"
            if len(line) + 1 <= remaining_budget or single_mode:
                attached_bodies[r_idx] = line
                remaining_budget = max(0, remaining_budget - len(line) - 1)
            else:
                omitted_bodies += 1

    out_lines: list[str] = [header_line]
    for idx, sline in enumerate(summary_lines):
        out_lines.append(sline)
        if idx in attached_bodies:
            out_lines.append(attached_bodies[idx])
        if idx in extra_resp_lines:
            out_lines.extend(extra_resp_lines[idx])
    if omitted_bodies > 0:
        out_lines.append(
            f"Note: {omitted_bodies} additional body preview(s) omitted to stay within {MAX_OUTPUT_CHARS}B budget; "
            f"re-run targeted labels with max_body_chars."
        )
    out_lines.extend(footer_lines)

    print("\n".join(out_lines))
    if not results or all(not r["ok"] for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
