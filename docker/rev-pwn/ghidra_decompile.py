#!/usr/bin/env python3
"""
Crash-safe, batch-capable, SHA-256 cached Ghidra Headless wrapper for ClapTheFlag.
Supports single CLI mode (--binary/--action/--target) and structured JSON batch
mode (--batch-b64) for turn-level coalescing across parent & subagents.
"""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

GHIDRA_HEADLESS = Path(os.environ.get("GHIDRA_HOME", "/opt/ghidra")) / "support" / "analyzeHeadless"
CACHE_ROOT = Path(os.environ.get("GHIDRA_CACHE_DIR", "/tmp/ghidra_cache"))
CACHE_SCHEMA_VERSION = "v9"
CANONICAL_PROG_NAME = "program_bin"
VALID_ACTIONS = {"overview", "list_functions", "decompile", "xrefs", "disasm", "search_strings"}

_C_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "return", "sizeof",
    "typeof", "break", "continue", "goto", "struct", "union", "enum", "typedef", "static",
    "const", "void", "char", "short", "int", "long", "float", "double", "unsigned", "signed",
    "bool", "true", "false", "auto", "register", "volatile", "extern", "inline", "catch",
    "throw", "try", "new", "delete", "operator",
}
_STD_CALLEE_PREFIXES = (
    "std::allocator", "std::basic_string", "std::__cxx11::basic_string", "std::string::",
    "__stack_chk_fail", "__cxa_", "_Unwind_", "__gxx_personality", "operator.new", "operator.delete",
    "CONCAT", "SUB", "ZEXT", "SEXT", "CARRY", "SCARRY", "SBORROW",
)
_IO_CALL_RE = re.compile(
    r"\b(?:getline|fgets|gets|scanf|__isoc99_scanf|sscanf|read|fread|recv|recvfrom|cin|ifstream|"
    r"fopen|open|openat|write|fwrite|puts|printf|fprintf|send|cout|copy_from_user|copy_to_user|"
    r"printk|_printk|exit|abort|system|execve|popen)\b"
)
_CMP_CALL_RE = re.compile(
    r"\b(?:strcmp|strncmp|strcasecmp|memcmp|bcmp|compare|operator==)\b|^\s*case\s+[^:]+:|\bFUN_[0-9a-fA-F]+\s*\([^)]*\""
)
_STR_LIT_RE = re.compile(r'"((?:[^"\\]|\\.){2,60})"')
_CALLEE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_:~<>]{1,64})\s*\(")
_DECL_LINE_RE = re.compile(
    r"^\s*(?!return\b|goto\b|break\b|continue\b)(?:const\s+|unsigned\s+|signed\s+|struct\s+|enum\s+|union\s+|volatile\s+)*"
    r"[A-Za-z_][A-Za-z0-9_:<>*\s\[\]]{1,80}\s+\**\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:\[[^\]]*\])?\s*;\s*$"
)


def detect_cgroup_memory_mb() -> tuple[int, int | None]:
    """Read container cgroup v2/v1 memory limit and available headroom in MB (falling back to /proc/meminfo)."""
    limit_mb: int | None = None
    headroom_mb: int | None = None

    # cgroup v2
    cg2_max = Path("/sys/fs/cgroup/memory.max")
    cg2_cur = Path("/sys/fs/cgroup/memory.current")
    cg2_stat = Path("/sys/fs/cgroup/memory.stat")
    try:
        if cg2_max.is_file():
            raw = cg2_max.read_text(encoding="utf-8").strip()
            if raw.isdigit():
                val = int(raw)
                if 64 * 1024 * 1024 <= val < (1 << 50):
                    limit_mb = val // (1024 * 1024)
            if limit_mb and cg2_cur.is_file():
                cur_b = int(cg2_cur.read_text(encoding="utf-8").strip())
                inact_b = 0
                if cg2_stat.is_file():
                    for ln in cg2_stat.read_text(encoding="utf-8").splitlines():
                        if ln.startswith("inactive_file "):
                            inact_b = int(ln.split()[1])
                            break
                used_b = max(0, cur_b - inact_b)
                headroom_mb = max(0, (limit_mb * 1024 * 1024 - used_b) // (1024 * 1024))
    except Exception:
        pass

    # cgroup v1 fallback
    if limit_mb is None:
        cg1_max = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        cg1_cur = Path("/sys/fs/cgroup/memory/memory.usage_in_bytes")
        cg1_stat = Path("/sys/fs/cgroup/memory/memory.stat")
        try:
            if cg1_max.is_file():
                raw = cg1_max.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    val = int(raw)
                    if 64 * 1024 * 1024 <= val < (1 << 50):
                        limit_mb = val // (1024 * 1024)
                if limit_mb and cg1_cur.is_file():
                    cur_b = int(cg1_cur.read_text(encoding="utf-8").strip())
                    inact_b = 0
                    if cg1_stat.is_file():
                        for ln in cg1_stat.read_text(encoding="utf-8").splitlines():
                            if ln.startswith("total_inactive_file "):
                                inact_b = int(ln.split()[1])
                                break
                    used_b = max(0, cur_b - inact_b)
                    headroom_mb = max(0, (limit_mb * 1024 * 1024 - used_b) // (1024 * 1024))
        except Exception:
            pass

    # /proc/meminfo fallback
    if limit_mb is None:
        try:
            mem_total_kb = 0
            mem_avail_kb = 0
            for ln in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if ln.startswith("MemTotal:"):
                    mem_total_kb = int(ln.split()[1])
                elif ln.startswith("MemAvailable:"):
                    mem_avail_kb = int(ln.split()[1])
            if mem_total_kb > 0:
                limit_mb = mem_total_kb // 1024
            if mem_avail_kb > 0:
                headroom_mb = mem_avail_kb // 1024
        except Exception:
            pass

    return (limit_mb or 2048), headroom_mb


def detect_cpu_quota() -> int:
    """Detect effective container vCPU quota clamped to [1, 2] for Ghidra thread/GC bounds."""
    try:
        cg2_cpu = Path("/sys/fs/cgroup/cpu.max")
        if cg2_cpu.is_file():
            parts = cg2_cpu.read_text(encoding="utf-8").strip().split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
                cpus = max(1, round(int(parts[0]) / int(parts[1])))
                return max(1, min(2, cpus))
    except Exception:
        pass
    try:
        q_p = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        p_p = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        if q_p.is_file() and p_p.is_file():
            q = int(q_p.read_text(encoding="utf-8").strip())
            p = int(p_p.read_text(encoding="utf-8").strip())
            if q > 0 and p > 0:
                return max(1, min(2, round(q / p)))
    except Exception:
        pass
    return max(1, min(2, os.cpu_count() or 2))


def build_structural_outline(clean_body: str) -> tuple[str, str]:
    """Pure-Python (<5ms) 1-indexed structural index footer for large decompiled C functions (>=250 lines).
    Returns (full_footer_block, compact_1line_summary). Scans strictly before Ghidra's data/stack footers."""
    lines = clean_body.splitlines()
    if len(lines) < 250 or "/* === Structural Outline" in clean_body:
        return "", ""

    # Locate code body end strictly before Ghidra's trailing stack/strings comments
    code_end = len(lines)
    for idx, ln in enumerate(lines):
        if ln.startswith("/* Stack Frame Layout") or ln.startswith("/* Referenced Data / Strings:"):
            code_end = idx
            break
    if code_end < 100:
        return "", ""

    # 1. Opening brace & local declaration prefix
    open_brace_ln = 1
    for i in range(min(40, code_end)):
        if "{" in lines[i]:
            open_brace_ln = i + 1
            break
    exec_start = open_brace_ln + 1
    decl_start = open_brace_ln + 1
    decl_end = open_brace_ln
    for i in range(open_brace_ln, code_end):
        s = lines[i].strip()
        if not s or s.startswith("//") or s.startswith("/*") or _DECL_LINE_RE.match(lines[i]):
            if s and not s.startswith("//") and not s.startswith("/*"):
                decl_end = i + 1
            exec_start = i + 2
        else:
            exec_start = i + 1
            break
    if exec_start > code_end:
        exec_start = open_brace_ln + 1

    # 2. Control-flow skeletons (switch + outer loops)
    cf_items: list[str] = []
    loop_candidates: list[tuple[int, int, str]] = []
    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        s = ln.strip()
        if s.startswith("switch ") or s.startswith("switch("):
            # Count case labels within next 250 lines
            case_cnt = sum(1 for j in range(i + 1, min(code_end, i + 250)) if re.match(r"^\s*case\s+[^:]+:", lines[j]))
            cf_items.append(f"L{i + 1}: {s[:64]} ({case_cnt} cases)")
        elif re.match(r"^(?:while\s*\(|for\s*\(|do\s*\{)", s):
            indent = len(ln) - len(ln.lstrip(" \t"))
            loop_candidates.append((indent, i + 1, s[:64]))
    if loop_candidates:
        min_indent = min(x[0] for x in loop_candidates)
        for indent, lno, snip in loop_candidates:
            if indent <= min_indent + 4 and len(cf_items) < 10:
                cf_items.append(f"L{lno}: {snip}")
    cf_items = cf_items[:10]

    # 3. I/O, File, Network, Kernel-Copy & Exit sites (collapse bursts within 3 lines)
    io_items: list[str] = []
    last_io_ln = -10
    for i in range(exec_start - 1, code_end):
        s = lines[i].strip()
        if not s or s.startswith("//") or s.startswith("/*"):
            continue
        if _IO_CALL_RE.search(s):
            if (i + 1) - last_io_ln >= 4:
                io_items.append(f"L{i + 1}: {s[:72]}")
                last_io_ln = i + 1
                if len(io_items) >= 12:
                    break

    # 4. Comparison / Dispatch Hubs (40-line windows merged when dense >= 6 hits)
    win_hits: list[tuple[int, int, int]] = []
    step = 40
    for start_0 in range(exec_start - 1, code_end, step):
        end_0 = min(code_end, start_0 + step)
        hits = 0
        for i in range(start_0, end_0):
            s = lines[i].strip()
            if _CMP_CALL_RE.search(s) or (s.startswith("if (") and ('"' in s or "0x" in s)):
                hits += 1
        if hits >= 6:
            if win_hits and start_0 <= win_hits[-1][1] + 5:
                prev_s, _prev_e, prev_h = win_hits[-1]
                win_hits[-1] = (prev_s, end_0, prev_h + hits)
            else:
                win_hits.append((start_0, end_0, hits))
    win_hits.sort(key=lambda x: -x[2])
    hub_items: list[str] = []
    for ws, we, wh in win_hits[:6]:
        callees_w: dict[str, int] = {}
        lits_w: list[str] = []
        for i in range(ws, we):
            for cm in _CALLEE_RE.finditer(lines[i]):
                cname = cm.group(1)
                if cname not in _C_KEYWORDS and not cname.startswith(_STD_CALLEE_PREFIXES):
                    callees_w[cname] = callees_w.get(cname, 0) + 1
            for sm in _STR_LIT_RE.finditer(lines[i]):
                val = sm.group(1)
                if val not in lits_w and len(lits_w) < 3:
                    lits_w.append(f'"{val[:20]}"')
        top_c = max(callees_w.items(), key=lambda x: x[1])[0] if callees_w else ""
        extra = []
        if top_c:
            extra.append(f"top={top_c}")
        if lits_w:
            extra.append(f"samples={','.join(lits_w)}")
        extra_s = f"; {'; '.join(extra)}" if extra else ""
        hub_items.append(f"[L{ws + 1}..L{we}] ({wh} cmp/branch ops{extra_s})")

    # 5. String-Literal Clusters (gap <= 15 lines, cluster size >= 4)
    str_lines: list[tuple[int, list[str]]] = []
    for i in range(exec_start - 1, code_end):
        found = [m.group(1) for m in _STR_LIT_RE.finditer(lines[i])]
        if found:
            str_lines.append((i + 1, found))
    clusters: list[tuple[int, int, int, list[str]]] = []
    if str_lines:
        cs, ce, total_lits, uniq_lits = str_lines[0][0], str_lines[0][0], len(str_lines[0][1]), list(dict.fromkeys(str_lines[0][1]))
        for lno, lits in str_lines[1:]:
            if lno - ce <= 15:
                ce = lno
                total_lits += len(lits)
                for v in lits:
                    if v not in uniq_lits:
                        uniq_lits.append(v)
            else:
                if total_lits >= 4:
                    clusters.append((cs, ce, total_lits, uniq_lits))
                cs, ce, total_lits, uniq_lits = lno, lno, len(lits), list(dict.fromkeys(lits))
        if total_lits >= 4:
            clusters.append((cs, ce, total_lits, uniq_lits))
    clusters.sort(key=lambda x: -x[2])
    cluster_items = [
        f"[L{cs}..L{ce}] ({tot} literals, {len(ul)} unique; e.g. {', '.join(repr(x[:22]) for x in ul[:4])})"
        for cs, ce, tot, ul in clusters[:6]
    ]

    # 6. Non-Stdlib User Callees (top 14 by count with first 5 line numbers + last line)
    callee_lines: dict[str, list[int]] = {}
    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        if ln.lstrip().startswith(("//", "/*")):
            continue
        for cm in _CALLEE_RE.finditer(ln):
            cname = cm.group(1)
            if cname in _C_KEYWORDS or cname.startswith(_STD_CALLEE_PREFIXES) or len(cname) <= 2:
                continue
            callee_lines.setdefault(cname, []).append(i + 1)
    top_callees = sorted(callee_lines.items(), key=lambda x: (-len(x[1]), x[1][0]))[:14]
    callee_items: list[str] = []
    for cname, lnos in top_callees:
        if len(lnos) <= 6:
            pos_s = ", ".join(f"L{n}" for n in lnos)
        else:
            pos_s = ", ".join(f"L{n}" for n in lnos[:5]) + f", ..., L{lnos[-1]}"
        callee_items.append(f"{cname} (x{len(lnos)}: {pos_s})")

    footer_lines: list[str] = [
        "",
        f"/* === Structural Outline (1-indexed lines; total={len(lines)}L) ===",
        f" * Code body: L{exec_start}..L{code_end}"
        + (f" (local decls: L{decl_start}..L{decl_end})" if decl_end >= decl_start else ""),
    ]
    if cf_items:
        footer_lines.append(" * Control flow: " + " | ".join(cf_items[:6]))
        if len(cf_items) > 6:
            footer_lines.append(" *   more CF: " + " | ".join(cf_items[6:10]))
    if io_items:
        footer_lines.append(" * I/O & Exit sites:")
        for it in io_items[:8]:
            footer_lines.append(f" *   {it}")
    if hub_items:
        footer_lines.append(" * Comparison/Dispatch hubs: " + " | ".join(hub_items[:4]))
        if len(hub_items) > 4:
            footer_lines.append(" *   more hubs: " + " | ".join(hub_items[4:6]))
    if cluster_items:
        footer_lines.append(" * String-literal clusters: " + " | ".join(cluster_items[:3]))
        if len(cluster_items) > 3:
            footer_lines.append(" *   more clusters: " + " | ".join(cluster_items[3:6]))
    if callee_items:
        footer_lines.append(" * User callees:")
        for ci in callee_items[:10]:
            footer_lines.append(f" *   {ci}")
    footer_lines.append(" */")

    full_footer = "\n".join(footer_lines)
    if len(full_footer) > 2_400:
        full_footer = full_footer[:2_380].rsplit("\n", 1)[0] + "\n */"

    summary_bits = [f"body=L{exec_start}..L{code_end}"]
    if hub_items:
        summary_bits.append(f"hubs={','.join(h.split(' ', 1)[0] for h in hub_items[:3])}")
    if cluster_items:
        summary_bits.append(f"str_clusters={','.join(c.split(' ', 1)[0] for c in cluster_items[:2])}")
    if top_callees:
        summary_bits.append(f"top_callees={','.join(f'{c}(x{len(ls)})' for c, ls in top_callees[:4])}")
    compact_1line = "; ".join(summary_bits)[:220]
    return full_footer, compact_1line


def export_query_text(
    base_dir: Path,
    action: str,
    target: str,
    body: str,
    limit: int = 0,
    overwrite: bool = True,
) -> str:
    """Save full decompile/disasm text to /tmp/ghidra_cache/<sha>/exports/ and prepend a 1-line header
    so large functions (>24KB) stay 100% greppable/sliceable via bash/read even after tool truncation.
    For large decompiled functions (>=250 lines), appends a 1-indexed Structural Outline footer."""
    if action not in ("decompile", "disasm"):
        return body
    exports_dir = base_dir / "exports"
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", (target or "target").strip())[:48].strip("_") or "target"
    th = hashlib.sha256(f"{action}|{target}|{limit if action == 'disasm' else 0}".encode("utf-8")).hexdigest()[:8]
    ext = "c" if action == "decompile" else "asm"
    exp_path = exports_dir / f"{action}_{safe}_{th}.{ext}"
    clean_body = body
    if clean_body.startswith("// Full output saved ("):
        _, _, rest = clean_body.partition("\n")
        clean_body = rest
    has_outline = False
    if action == "decompile":
        outline_footer, _ = build_structural_outline(clean_body)
        if outline_footer:
            clean_body = clean_body.rstrip("\n") + "\n" + outline_footer
            has_outline = True
        elif "/* === Structural Outline" in clean_body:
            has_outline = True
    try:
        if overwrite or not exp_path.is_file():
            atomic_write_text(exp_path, clean_body + ("\n" if not clean_body.endswith("\n") else ""))
        nlines = clean_body.count("\n") + 1
        outline_hint = "; tail -n 45 for structural outline" if action == "decompile" and has_outline else ""
        header = (
            f"// Full output saved ({nlines} lines, {len(clean_body)} chars): {exp_path} "
            f"(use bash grep/sed/python3 or read(offset,limit) for slices{outline_hint})\n"
        )
        return header + clean_body
    except Exception:
        return body


def resolve_script_dir() -> str:
    self_dir = Path(__file__).resolve().parent
    for cand in (self_dir, self_dir / "ghidra_scripts", Path("/opt/claptheflag/ghidra_scripts")):
        if (cand / "DecompileQuery.java").is_file():
            return str(cand)
    return "/opt/claptheflag/ghidra_scripts"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:32]


def query_cache_path(results_dir: Path, action: str, target: str, limit: int) -> Path:
    eff_limit = 0 if action == "decompile" else limit
    key = f"{CACHE_SCHEMA_VERSION}|{action}|{target}|{eff_limit}"
    qh = hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
    return results_dir / f"{qh}.json"


def atomic_write_text(dest: Path, text: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_cached_result(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("text"), str) and data["text"].strip():
            return data
    except Exception:
        return None
    return None


def cleanup_orphan_java(pgid_file: Path, marker: str) -> None:
    if not pgid_file.is_file():
        return
    try:
        pgid = int(pgid_file.read_text(encoding="utf-8").strip())
        cmdline_path = Path(f"/proc/{pgid}/cmdline")
        if cmdline_path.is_file():
            cmdline = cmdline_path.read_bytes().decode("utf-8", errors="ignore")
            if marker in cmdline or "ghidra" in cmdline.lower():
                os.killpg(pgid, signal.SIGKILL)
                time.sleep(0.2)
    except (ValueError, ProcessLookupError, PermissionError, OSError):
        pass
    try:
        pgid_file.unlink(missing_ok=True)
    except OSError:
        pass


def stage_canonical_binary(bin_path: Path) -> tuple[str, Path]:
    tmp_dir = tempfile.mkdtemp(prefix="ghidra_imp_")
    dst = Path(tmp_dir) / CANONICAL_PROG_NAME
    try:
        os.link(bin_path, dst)
    except OSError:
        shutil.copy2(bin_path, dst)
    return tmp_dir, dst


def run_ghidra_batch(
    bin_path: Path,
    digest: str,
    queries: list[dict[str, Any]],
    analysis_timeout_sec: int,
    run_timeout_sec: int,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], str | None]:
    base_dir = CACHE_ROOT / digest
    results_dir = base_dir / "results"
    proj_dir = base_dir / "project"
    base_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    resolved: dict[str, dict[str, Any]] = {}
    auto_cached: dict[str, str] = {}
    misses: list[dict[str, Any]] = []

    def _hydrate_overview_auto_cached(overview_text: str) -> None:
        if "## Auto-Exported Full Pseudo-C Files" not in overview_text:
            return
        for m_auto in re.finditer(
            r"^- (.+?) \(\d+ lines, \d+ chars\): (/tmp/ghidra_cache/[0-9a-f]+/exports/[A-Za-z0-9_.-]+)$",
            overview_text,
            re.MULTILINE,
        ):
            fn_name = m_auto.group(1).strip()
            if not fn_name or fn_name in auto_cached:
                continue
            cp_auto = query_cache_path(results_dir, "decompile", fn_name, 0)
            auto_hit = read_cached_result(cp_auto)
            if auto_hit is not None:
                exp_txt = export_query_text(base_dir, "decompile", fn_name, auto_hit["text"], 0, overwrite=False)
                auto_cached[fn_name] = exp_txt

    # 1. Lockless fast path: serve already-cached queries directly from SHA-256 disk cache
    for q in queries:
        cp = query_cache_path(results_dir, q["action"], q["target"], q["limit"])
        hit = read_cached_result(cp)
        if hit is not None:
            txt = export_query_text(base_dir, q["action"], q["target"], hit["text"], q["limit"], overwrite=False)
            resolved[q["id"]] = {"ok": True, "cached": True, "text": txt}
            if q["action"] == "overview":
                _hydrate_overview_auto_cached(txt)
        else:
            misses.append(q)

    if not misses:
        return resolved, auto_cached, None

    if not GHIDRA_HEADLESS.exists():
        return resolved, auto_cached, f"ERROR: Ghidra analyzeHeadless not found at {GHIDRA_HEADLESS}"

    # 2. Container-side exclusive lock per binary SHA-256
    lock_path = base_dir / "project.lock"
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o666)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        # Double-check disk cache after acquiring lock (sibling/subagent may have populated it)
        still_missing: list[dict[str, Any]] = []
        for q in misses:
            cp = query_cache_path(results_dir, q["action"], q["target"], q["limit"])
            hit = read_cached_result(cp)
            if hit is not None:
                txt = export_query_text(base_dir, q["action"], q["target"], hit["text"], q["limit"], overwrite=False)
                resolved[q["id"]] = {"ok": True, "cached": True, "text": txt}
                if q["action"] == "overview":
                    _hydrate_overview_auto_cached(txt)
            else:
                still_missing.append(q)

        if not still_missing:
            return resolved, auto_cached, None

        pgid_file = base_dir / "java.pgid"
        cleanup_orphan_java(pgid_file, digest)

        proj_name = "proj"
        gpr_file = proj_dir / f"{proj_name}.gpr"
        rep_dir = proj_dir / f"{proj_name}.rep"
        ready_marker = proj_dir / ".ready"

        is_cached_project = ready_marker.is_file() and gpr_file.is_file() and rep_dir.is_dir()
        if is_cached_project:
            for lf in proj_dir.glob("*.lock*"):
                try:
                    lf.unlink()
                except OSError:
                    pass
        else:
            shutil.rmtree(proj_dir, ignore_errors=True)
            proj_dir.mkdir(parents=True, exist_ok=True)

        script_dir = resolve_script_dir()
        out_dir = tempfile.mkdtemp(prefix="ghidra_out_")
        manifest_fd, manifest_path = tempfile.mkstemp(prefix="ghidra_req_", suffix=".tsv")
        imp_tmp_dir: str | None = None
        proc: subprocess.Popen[str] | None = None

        try:
            with os.fdopen(manifest_fd, "w", encoding="utf-8") as mf:
                for q in still_missing:
                    safe_target = str(q["target"] or "-").replace("\t", " ").replace("\n", " ").replace("\r", "")
                    mf.write(f"{q['id']}\t{q['action']}\t{int(q['limit'])}\t{safe_target}\n")

            # Bound JVM heap, Metaspace, CodeCache & Ghidra worker threads dynamically to container cgroup
            # limits so Ghidra never OOMs (exit 137) inside 2GB-4GB containers on high-RAM hosts!
            limit_mb, headroom_mb = detect_cgroup_memory_mb()
            cpus = detect_cpu_quota()
            safe_heap_mb = min(1536, max(384, int(limit_mb * 0.40)))
            if headroom_mb is not None:
                safe_heap_mb = min(safe_heap_mb, max(384, int(headroom_mb * 0.55)))
            vmargs = (
                f"-Djava.awt.headless=true -XX:ParallelGCThreads={cpus} -XX:CICompilerCount=2 "
                f"-XX:MaxMetaspaceSize=256m -XX:ReservedCodeCacheSize=128m -XX:+UseContainerSupport"
            )
            headless_args: list[str] = [str(proj_dir), proj_name]
            if is_cached_project:
                headless_args.extend(["-process", CANONICAL_PROG_NAME, "-noanalysis"])
            else:
                imp_tmp_dir, imp_bin = stage_canonical_binary(bin_path)
                headless_args.extend([
                    "-import", str(imp_bin),
                    "-overwrite",
                    "-analysisTimeoutPerFile", str(max(10, analysis_timeout_sec)),
                ])
                # Large binaries (>1.5MB, e.g. Rust/C++) often time out in O(N^2) Ghidra analyzers;
                # apply FastAnalysisPreset.java to keep disassembly/functions/strings/xrefs fast (~15-30s).
                try:
                    if bin_path.stat().st_size > 1_500_000 and (Path(script_dir) / "FastAnalysisPreset.java").is_file():
                        headless_args.extend(["-scriptPath", script_dir, "-preScript", "FastAnalysisPreset.java"])
                except OSError:
                    pass

            headless_args.extend([
                "-max-cpu", str(cpus),
                "-scriptPath", script_dir,
                "-postScript", "DecompileQuery.java",
                "--batch",
                manifest_path,
                out_dir,
                bin_path.name,
            ])

            launch_sh = GHIDRA_HEADLESS.parent / "launch.sh"
            use_launch_sh = False
            launch_java_type: str | None = None
            if launch_sh.is_file():
                try:
                    ah_txt = GHIDRA_HEADLESS.read_text(encoding="utf-8", errors="ignore")
                    if "launch.sh" in ah_txt and "Ghidra-Headless" in ah_txt:
                        use_launch_sh = True
                        m_jt = re.search(r"launch\.sh[^\n]+\b(jdk|jre)\s+Ghidra-Headless", ah_txt)
                        if m_jt:
                            launch_java_type = m_jt.group(1)
                except OSError:
                    pass

            proc_env = os.environ.copy()
            proc_env["MAXMEM"] = f"{safe_heap_mb}M"
            if use_launch_sh:
                cmd = [
                    str(launch_sh),
                    "fg",
                    *([launch_java_type] if launch_java_type else []),
                    "Ghidra-Headless",
                    f"{safe_heap_mb}M",
                    vmargs,
                    "ghidra.app.util.headless.AnalyzeHeadless",
                    *headless_args,
                ]
            else:
                extra_jto = f"-Xmx{safe_heap_mb}m {vmargs}"
                proc_env["JAVA_TOOL_OPTIONS"] = (
                    f"{proc_env['JAVA_TOOL_OPTIONS']} {extra_jto}".strip()
                    if proc_env.get("JAVA_TOOL_OPTIONS")
                    else extra_jto
                )
                cmd = [str(GHIDRA_HEADLESS), *headless_args]

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=proc_env,
                start_new_session=True,
            )
            pgid_file.write_text(str(proc.pid), encoding="utf-8")

            def _terminate_child(*_args: Any) -> None:
                if proc and proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass

            prev_sigterm = signal.signal(signal.SIGTERM, lambda s, f: (_terminate_child(), sys.exit(143)))
            timed_out = False
            stdout = ""
            stderr = ""
            try:
                stdout, stderr = proc.communicate(timeout=max(3, run_timeout_sec))
            except subprocess.TimeoutExpired:
                timed_out = True
                _terminate_child()
                try:
                    stdout, stderr = proc.communicate(timeout=3)
                except Exception:
                    pass
            finally:
                signal.signal(signal.SIGTERM, prev_sigterm)
                pgid_file.unlink(missing_ok=True)

            any_output = False
            salvaged = 0
            # Collect any side-exported full decompiles emitted by `overview` (main + top 2 helpers)
            auto_export_lines: list[str] = []
            for sf in sorted(Path(out_dir).glob("auto_decompile__*.out")):
                try:
                    sraw = sf.read_text(encoding="utf-8", errors="replace")
                    fn_name, _, full_body = sraw.partition("\n")
                    fn_name = fn_name.strip()
                    full_clean = full_body.strip()
                    if not fn_name or not full_clean or fn_name in auto_cached:
                        continue
                    _, outline_1line = build_structural_outline(full_clean)
                    exp_txt = export_query_text(base_dir, "decompile", fn_name, full_clean, 0, overwrite=True)
                    auto_cached[fn_name] = exp_txt
                    cp_auto = query_cache_path(results_dir, "decompile", fn_name, 0)
                    atomic_write_text(cp_auto, json.dumps({
                        "ok": True,
                        "action": "decompile",
                        "target": fn_name,
                        "limit": 0,
                        "text": exp_txt,
                    }))
                    first_hdr = exp_txt.splitlines()[0] if exp_txt else ""
                    m_exp = re.search(r"Full output saved \(([^)]+)\): (\S+)", first_hdr)
                    if m_exp:
                        auto_export_lines.append(f"- {fn_name} ({m_exp.group(1)}): {m_exp.group(2)}")
                        if outline_1line:
                            auto_export_lines.append(f"  outline: {outline_1line} (tail -n 45 file for full index)")
                except Exception:
                    pass

            auto_export_footer = (
                "\n\n## Auto-Exported Full Pseudo-C Files (0ms cached — grep/sed/read directly)\n"
                + "\n".join(auto_export_lines)
                if auto_export_lines
                else ""
            )

            for q in still_missing:
                of = Path(out_dir) / f"{q['id']}.out"
                if of.is_file():
                    any_output = True
                    raw = of.read_text(encoding="utf-8", errors="replace")
                    status, _, body = raw.partition("\n")
                    ok = status.strip() == "OK" and bool(body.strip())
                    body_clean = body.strip()
                    if ok and q["action"] == "overview" and auto_export_footer:
                        body_clean = body_clean + auto_export_footer
                    exported_text = (
                        export_query_text(base_dir, q["action"], q["target"], body_clean, q["limit"], overwrite=True)
                        if ok
                        else (body_clean or "(empty output)")
                    )
                    resolved[q["id"]] = {"ok": ok, "cached": False, "text": exported_text}
                    if ok:
                        salvaged += 1
                        cp = query_cache_path(results_dir, q["action"], q["target"], q["limit"])
                        atomic_write_text(cp, json.dumps({
                            "ok": True,
                            "action": q["action"],
                            "target": q["target"],
                            "limit": q["limit"],
                            "text": exported_text,
                        }))

            if not is_cached_project:
                if not timed_out and proc.returncode == 0 and gpr_file.is_file() and rep_dir.is_dir() and any_output:
                    atomic_write_text(ready_marker, json.dumps({
                        "prog": CANONICAL_PROG_NAME,
                        "digest": digest,
                        "ts": int(time.time()),
                    }))
            elif not timed_out and not any_output and proc.returncode not in (0, -9, -15, 137, 143):
                ready_marker.unlink(missing_ok=True)

            if timed_out:
                if salvaged > 0:
                    return resolved, auto_cached, (
                        f"ERROR: Ghidra headless timed out after {run_timeout_sec}s "
                        f"(salvaged {salvaged}/{len(still_missing)} queries)"
                    )
                return resolved, auto_cached, f"ERROR: Ghidra headless timed out after {run_timeout_sec}s"

            if not any_output:
                diag = "\n".join(p for p in [stderr[-1500:].strip(), stdout[-1500:].strip()] if p)
                return resolved, auto_cached, f"ERROR: Ghidra headless exited {proc.returncode}\n{diag}"

            return resolved, auto_cached, None
        finally:
            pgid_file.unlink(missing_ok=True)
            shutil.rmtree(out_dir, ignore_errors=True)
            if imp_tmp_dir:
                shutil.rmtree(imp_tmp_dir, ignore_errors=True)
            try:
                os.unlink(manifest_path)
            except OSError:
                pass
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--batch-b64", help="Base64 JSON payload: {binary, queries:[{id,action,target,limit}]}")
    parser.add_argument("--binary")
    parser.add_argument("--action", choices=sorted(VALID_ACTIONS))
    parser.add_argument("--target", default="-")
    parser.add_argument("--limit", type=int, default=80)
    parser.add_argument("--analysis-timeout", type=int, default=35)
    parser.add_argument("--timeout", type=int, default=95)
    args = parser.parse_args()

    if args.batch_b64:
        payload = json.loads(base64.b64decode(args.batch_b64).decode("utf-8"))
        bin_path = Path(payload["binary"])
        if not bin_path.is_file():
            print(json.dumps({"ok": False, "error": f"ERROR: Binary not found at {bin_path}", "results": {}}))
            sys.exit(1)
        digest = sha256_file(bin_path)
        queries = payload.get("queries", [])
        results, auto_cached, err = run_ghidra_batch(
            bin_path, digest, queries,
            analysis_timeout_sec=int(payload.get("analysis_timeout", args.analysis_timeout)),
            run_timeout_sec=int(payload.get("timeout", args.timeout)),
        )
        project_ready = (CACHE_ROOT / digest / "project" / ".ready").is_file()
        out = {
            "ok": err is None,
            "binary_sha256": digest,
            "project_ready": project_ready,
            "results": results,
            **({"auto_cached": auto_cached} if auto_cached else {}),
            **({"error": err} if err else {}),
        }
        print(json.dumps(out))
        sys.exit(0 if err is None else 1)

    if not args.binary or not args.action:
        parser.error("--binary and --action are required when --batch-b64 is not used")

    bin_path = Path(args.binary)
    if not bin_path.is_file():
        print(f"ERROR: Binary not found at {bin_path}", file=sys.stderr)
        sys.exit(1)

    digest = sha256_file(bin_path)
    targets = (
        [t.strip() for t in args.target.split(",") if t.strip()]
        if args.action in ("decompile", "xrefs", "disasm") and "," in args.target
        else [args.target or "-"]
    )
    queries = [{"id": f"q{i}", "action": args.action, "target": t, "limit": args.limit} for i, t in enumerate(targets)]
    results, _auto_cached, err = run_ghidra_batch(bin_path, digest, queries, args.analysis_timeout, args.timeout)
    if err and not results:
        print(err, file=sys.stderr)
        sys.exit(1)
    parts = [results[q["id"]]["text"] for q in queries if q["id"] in results]
    if err:
        label = "PARTIAL TIMEOUT WARNING" if "timed out" in err.lower() else "PARTIAL ERROR WARNING"
        parts.append(f"[{label}] {err}")
    print(("\n\n" + "=" * 60 + "\n\n").join(parts))


if __name__ == "__main__":
    main()
