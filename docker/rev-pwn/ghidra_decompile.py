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
CACHE_SCHEMA_VERSION = "v12"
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
    "operator_new", "operator_delete",
    "CONCAT", "SUB", "ZEXT", "SEXT", "CARRY", "SCARRY", "SBORROW",
)
_IO_CALL_RE = re.compile(
    r"\b(?:getline|fgets|gets|scanf|__isoc99_scanf|sscanf|read|fread|recv|recvfrom|cin|ifstream|"
    r"fopen|open|openat|write|fwrite|puts|printf|fprintf|send|cout|copy_from_user|copy_to_user|"
    r"printk|_printk|system|execve|popen)\b"
)
_EXIT_CALL_RE = re.compile(r"\b(?:exit|_exit|abort)\s*\(")
_DISPATCH_LIT_CALL_RE = re.compile(
    r"\b(?!while\b|for\b|switch\b|return\b|sizeof\b|typeof\b|catch\b)"
    r"((?:[A-Za-z_][A-Za-z0-9_:~<>]{1,48}::)?operator==|[A-Za-z_][A-Za-z0-9_:~<>]{2,48})"
    r"\s*\((?:(?![;\"\n]|&&|\|\||==|!=).){0,120}\"((?:[^\"\\]|\\.){2,36})\""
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

    # 3. I/O, File, Network, Kernel-Copy sites (separate from exit/abort so error guards NEVER evict getline/scanf!)
    # Annotate with nearest enclosing Ghidra VA (`try from 0x...` or `LAB_...`), searching backwards first and
    # strictly excluding `end try from` and unreachable `catch from` exception handler addresses!
    _NEARBY_TRY_VA_RE = re.compile(r"(?<!end )try from (0x[0-9a-fA-F]{4,16}|[0-9a-fA-F]{6,16})")
    _NEARBY_LAB_VA_RE = re.compile(r"\bLAB_(0x[0-9a-fA-F]{4,16}|[0-9a-fA-F]{6,16})\b")

    def _find_nearby_va(line_idx: int) -> str:
        lo = max(exec_start - 1, line_idx - 12)
        hi = min(code_end, line_idx + 6)
        # Prefer nearest backward enclosing `try from` or `LAB_`
        for k in range(line_idx, lo - 1, -1):
            ln_k = lines[k]
            m_va = _NEARBY_TRY_VA_RE.search(ln_k) or _NEARBY_LAB_VA_RE.search(ln_k)
            if m_va:
                raw_va = m_va.group(1)
                return f" [@{raw_va if raw_va.startswith('0x') else '0x' + raw_va}]"
        # Fallback to forward `LAB_` only (never forward `catch from`)
        for k in range(line_idx + 1, hi):
            m_va = _NEARBY_LAB_VA_RE.search(lines[k])
            if m_va:
                raw_va = m_va.group(1)
                return f" [@{raw_va if raw_va.startswith('0x') else '0x' + raw_va}]"
        return ""

    io_items: list[str] = []
    exit_items: list[str] = []
    last_io_ln = -10
    last_exit_ln = -10
    for i in range(exec_start - 1, code_end):
        s = lines[i].strip()
        if not s or s.startswith("//") or s.startswith("/*"):
            continue
        if _IO_CALL_RE.search(s):
            if (i + 1) - last_io_ln >= 4 and len(io_items) < 10:
                io_items.append(f"L{i + 1}{_find_nearby_va(i)}: {s[:70]}")
                last_io_ln = i + 1
        elif _EXIT_CALL_RE.search(s):
            if (i + 1) - last_exit_ln >= 4 and len(exit_items) < 4:
                exit_items.append(f"L{i + 1}: {s[:60]}")
                last_exit_ln = i + 1

    # Precompute global string-literal frequencies so hub scoring rewards RARE/unique dispatch handlers
    # rather than letting 16x repeated helper/register chains evict unique opcode/check blocks!
    global_lit_freq: dict[str, int] = {}
    for i in range(exec_start - 1, code_end):
        for sm in _STR_LIT_RE.finditer(lines[i]):
            lv = sm.group(1)[:24]
            global_lit_freq[lv] = global_lit_freq.get(lv, 0) + 1

    # 4. Comparison / Dispatch Hubs (40-line windows merged when dense >= 6 hits, capped at <= 200L span)
    win_hits: list[tuple[int, int, int, float]] = []
    step = 40
    for start_0 in range(exec_start - 1, code_end, step):
        end_0 = min(code_end, start_0 + step)
        hits = 0
        for i in range(start_0, end_0):
            s = lines[i].strip()
            if _CMP_CALL_RE.search(s) or (s.startswith("if (") and ('"' in s or "0x" in s)):
                hits += 1
        if hits >= 6:
            if win_hits and start_0 <= win_hits[-1][1] + 5 and (end_0 - win_hits[-1][0]) <= 200:
                prev_s, _prev_e, prev_h, _prev_sc = win_hits[-1]
                win_hits[-1] = (prev_s, end_0, prev_h + hits, 0.0)
            else:
                win_hits.append((start_0, end_0, hits, 0.0))
    scored_wins: list[tuple[int, int, int, float]] = []
    for ws, we, wh, _ in win_hits:
        uniq_in_win: set[str] = set()
        for i in range(ws, we):
            for sm in _STR_LIT_RE.finditer(lines[i]):
                uniq_in_win.add(sm.group(1)[:24])
        rarity_score = sum(1.0 / max(1, global_lit_freq.get(lv, 1)) for lv in uniq_in_win)
        score = rarity_score * 10.0 + min(wh, 20) * 0.25
        scored_wins.append((ws, we, wh, score))
    scored_wins.sort(key=lambda x: (-x[3], -x[2], x[0]))
    hub_items: list[str] = []
    for ws, we, wh, _ in scored_wins[:6]:
        callees_w: dict[str, int] = {}
        lits_w: list[str] = []
        for i in range(ws, we):
            for cm in _CALLEE_RE.finditer(lines[i]):
                cname = cm.group(1)
                if cname not in _C_KEYWORDS and not cname.startswith(_STD_CALLEE_PREFIXES):
                    callees_w[cname] = callees_w.get(cname, 0) + 1
            for sm in _STR_LIT_RE.finditer(lines[i]):
                qval = f'"{sm.group(1)[:20]}"'
                if qval not in lits_w and len(lits_w) < 6:
                    lits_w.append(qval)
        top_cs = [c for c, _ in sorted(callees_w.items(), key=lambda x: -x[1])[:2]]
        extra = []
        if top_cs:
            extra.append(f"top={','.join(top_cs)}")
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

    # 6. Non-Stdlib User Callees — split into High-Frequency (>5 calls, top 6) AND Low-Frequency Core Callees
    # (1-5 calls, up to 10 in first-line order) so repetitive container/cmp wrappers NEVER evict 1-3x loaders/decoders!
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

    def _fmt_callee_entry(cname: str, lnos: list[int]) -> str:
        if len(lnos) <= 5:
            pos_s = ", ".join(f"L{n}" for n in lnos)
        else:
            pos_s = ", ".join(f"L{n}" for n in lnos[:4]) + f", ..., L{lnos[-1]}"
        return f"{cname} (x{len(lnos)}: {pos_s})"

    # 6b. General Comparator / Dispatch Literal Index (exposes VM/interpreter/protocol/CLI command tables on Turn 0!)
    disp_map: dict[str, dict[str, list[int]]] = {}
    _NON_DISP_CALLEES = {"printf", "fprintf", "sprintf", "snprintf", "puts", "fputs", "fopen", "open", "system", "popen", "sscanf"}
    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        if ln.lstrip().startswith(("//", "/*")):
            continue
        for dm in _DISPATCH_LIT_CALL_RE.finditer(ln):
            cname, lit = dm.group(1), dm.group(2)
            is_std_cmp = cname.endswith(("::compare", "::operator==")) or cname == "operator=="
            if cname in _C_KEYWORDS or cname in _NON_DISP_CALLEES or (cname.startswith(_STD_CALLEE_PREFIXES) and not is_std_cmp):
                continue
            if cname.endswith("::compare") and ("allocator" in cname or "basic_string" in cname):
                cname = "std::string::compare"
            disp_map.setdefault(cname, {}).setdefault(lit, []).append(i + 1)
    dispatch_items: list[str] = []
    branch_selector_items: list[str] = []
    for cname, lits_dict in sorted(disp_map.items(), key=lambda x: -sum(len(v) for v in x[1].values())):
        total_c = sum(len(v) for v in lits_dict.values())
        if total_c >= 8 and len(lits_dict) >= 4:
            ranked_lits = sorted(lits_dict.items(), key=lambda x: (-len(x[1]), x[1][0]))[:24]
            lit_strs = [f'"{k[:20]}"(x{len(v)}@L{v[0]})' for k, v in ranked_lits]
            more_s = f" (+{len(lits_dict) - len(ranked_lits)} more)" if len(lits_dict) > len(ranked_lits) else ""
            dispatch_items.append(f"{cname} ({total_c} calls, {len(lits_dict)} distinct literals): {', '.join(lit_strs)}{more_s}")
            # Group rare/branch-selector literals (1-5 occurrences) in line order into contiguous blocks (gap <= 35L)
            # so unique opcode/command handlers stand out immediately from repeated boilerplate lookups!
            rare_entries = sorted(
                [(lnos[0], k, len(lnos)) for k, lnos in lits_dict.items() if len(lnos) <= 5],
                key=lambda x: x[0],
            )
            if rare_entries and len(branch_selector_items) < 2:
                blocks: list[tuple[int, int, list[str]]] = []
                for ln0, lit_k, cnt_k in rare_entries:
                    tag = f'"{lit_k[:18]}"' + (f"(x{cnt_k})" if cnt_k > 1 else "")
                    if blocks and ln0 - blocks[-1][1] <= 35:
                        bs, _be, tags = blocks[-1]
                        if len(tags) < 8:
                            tags.append(tag)
                        blocks[-1] = (bs, ln0, tags)
                    else:
                        blocks.append((ln0, ln0, [tag]))
                blk_strs = [
                    f"[L{bs}..L{be}] {', '.join(tags)}" if be > bs else f"[L{bs}] {', '.join(tags)}"
                    for bs, be, tags in blocks[:8]
                ]
                branch_selector_items.append(f"{cname} rare/branch-selector literals by line: " + " | ".join(blk_strs))
            if len(dispatch_items) >= 2:
                break

    high_freq_callees = sorted(
        [(c, ls) for c, ls in callee_lines.items() if len(ls) > 5],
        key=lambda x: (-len(x[1]), x[1][0]),
    )[:6]
    low_freq_callees = sorted(
        [(c, ls) for c, ls in callee_lines.items() if len(ls) <= 5],
        key=lambda x: (x[1][0], x[0]),
    )[:16]
    hi_callee_items = [_fmt_callee_entry(c, ls) for c, ls in high_freq_callees]
    lo_callee_items = [_fmt_callee_entry(c, ls) for c, ls in low_freq_callees]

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
        footer_lines.append(" * I/O sites:")
        for it in io_items[:8]:
            footer_lines.append(f" *   {it}")
    if exit_items:
        footer_lines.append(" * Exit sites: " + " | ".join(exit_items[:4]))
    if lo_callee_items:
        footer_lines.append(" * Low-freq / core user callees (1-5 calls, by line):")
        for ci in lo_callee_items:
            footer_lines.append(f" *   {ci}")
    if hi_callee_items:
        footer_lines.append(" * High-freq user callees:")
        for ci in hi_callee_items:
            footer_lines.append(f" *   {ci}")
    if dispatch_items:
        footer_lines.append(" * Dispatch/Comparator literal index:")
        for di in dispatch_items:
            footer_lines.append(f" *   {di}")
    if branch_selector_items:
        footer_lines.append(" * Branch-selector literals (1-5x, grouped by line):")
        for bi in branch_selector_items:
            footer_lines.append(f" *   {bi}")
    if hub_items:
        footer_lines.append(" * Comparison/Dispatch hubs: " + " | ".join(hub_items[:4]))
        if len(hub_items) > 4:
            footer_lines.append(" *   more hubs: " + " | ".join(hub_items[4:6]))
    if cluster_items:
        footer_lines.append(" * String-literal clusters: " + " | ".join(cluster_items[:3]))
        if len(cluster_items) > 3:
            footer_lines.append(" *   more clusters: " + " | ".join(cluster_items[3:6]))
    footer_lines.append(" */")

    full_footer = "\n".join(footer_lines)
    if len(full_footer) > 4_000:
        full_footer = full_footer[:3_980].rsplit("\n", 1)[0] + "\n */"

    summary_bits = [f"body=L{exec_start}..L{code_end}"]
    if cf_items:
        summary_bits.append(f"cf={','.join(c.split(':', 1)[0] for c in cf_items[:3])}")
    if io_items:
        summary_bits.append(f"io={','.join(it.split(':', 1)[0] for it in io_items[:3])}")
    if hub_items:
        summary_bits.append(f"hubs={','.join(h.split(' ', 1)[0] for h in hub_items[:3])}")
    if cluster_items:
        summary_bits.append(f"str_clusters={','.join(c.split(' ', 1)[0] for c in cluster_items[:2])}")
    if high_freq_callees:
        summary_bits.append(f"hi={','.join(f'{c}(x{len(ls)})' for c, ls in high_freq_callees[:3])}")
    if low_freq_callees:
        summary_bits.append(f"core={','.join(f'{c}@L{ls[0]}' for c, ls in low_freq_callees[:5])}")
    compact_1line = "; ".join(summary_bits)[:360]
    return full_footer, compact_1line


_SKEL_NOISE_RE = re.compile(
    r"^(?:/\*\s*try\s*\{|/\*\s*\}\s*catch|std::allocator|std::basic_string<[^>]+>::~basic_string|"
    r"std::__cxx11::basic_string<[^>]+>::~basic_string|std::string::~string|~allocator|"
    r"__cxa_|_Unwind_Resume|/\*\s*WARNING:)"
)


def build_denoised_skeleton(clean_body: str) -> str:
    """Pure-Python (<5ms) de-noised control-flow skeleton sidecar for large decompiled C/C++ functions (>=600L).
    Strips local declaration blocks, C++ RAII/allocator/destructor noise, and collapses >4 consecutive
    same-callee boilerplate blocks while preserving original 1-indexed `L<n>:` line numbers."""
    lines = clean_body.splitlines()
    code_end = len(lines)
    for idx, ln in enumerate(lines):
        if ln.startswith("/* Stack Frame Layout") or ln.startswith("/* Referenced Data / Strings:") or ln.startswith("/* === Structural Outline"):
            code_end = idx
            break
    if code_end < 600:
        return ""

    open_brace_ln = 1
    for i in range(min(40, code_end)):
        if "{" in lines[i]:
            open_brace_ln = i + 1
            break
    exec_start = open_brace_ln + 1
    for i in range(open_brace_ln, code_end):
        s = lines[i].strip()
        if not s or s.startswith("//") or s.startswith("/*") or _DECL_LINE_RE.match(lines[i]):
            exec_start = i + 2
        else:
            exec_start = i + 1
            break
    if exec_start > code_end:
        exec_start = open_brace_ln + 1

    out: list[str] = []
    # Keep signature header
    for i in range(0, min(open_brace_ln, code_end)):
        out.append(f"L{i + 1}: {lines[i]}")
    if exec_start > open_brace_ln + 2:
        out.append(f"  /* ... L{open_brace_ln + 1}..L{exec_start - 1} local declarations omitted ... */")

    # Filter C++ RAII noise lines and collapse runs of >4 repetitive same-callee statements/branches
    kept: list[tuple[int, str, str]] = []  # (lno, line, primary_callee_or_empty)
    for i in range(exec_start - 1, code_end):
        raw = lines[i]
        s = raw.strip()
        if not s:
            continue
        if _SKEL_NOISE_RE.search(s):
            continue
        if ("allocator<char>" in s or "::~basic_string" in s or "::~allocator" in s) and not _IO_CALL_RE.search(s):
            continue
        m_c = _CALLEE_RE.search(s)
        pc = m_c.group(1) if m_c and m_c.group(1) not in _C_KEYWORDS else ""
        kept.append((i + 1, raw, pc))

    idx = 0
    n = len(kept)
    while idx < n:
        lno, raw, pc = kept[idx]
        # Detect repetitive run sharing the same non-empty callee with identical literal-free or lookup structure
        if pc and not _IO_CALL_RE.search(raw):
            j = idx + 1
            same_cnt = 1
            while (
                j < n
                and not _IO_CALL_RE.search(kept[j][1])
                and (kept[j][2] == pc or kept[j][1].strip() in ("{", "}", "} else {", "else {"))
            ):
                if kept[j][2] == pc:
                    same_cnt += 1
                j += 1
            if same_cnt >= 6 and (j - idx) >= 8:
                # Keep first 2 and last 1 lines of the repetitive chain with exact omitted-call count
                for k in range(idx, min(idx + 2, j)):
                    out.append(f"L{kept[k][0]}: {kept[k][1]}")
                omitted_calls = sum(1 for k in range(idx + 2, j - 1) if kept[k][2] == pc)
                out.append(f"  /* ... L{kept[idx + 2][0]}..L{kept[j - 2][0]} ({omitted_calls} repeated {pc} calls/branches omitted) ... */")
                out.append(f"L{kept[j - 1][0]}: {kept[j - 1][1]}")
                idx = j
                continue
        out.append(f"L{lno}: {raw}")
        idx += 1

    # Preserve structural outline footer if present
    for idx_f, ln in enumerate(lines):
        if ln.startswith("/* === Structural Outline"):
            out.append("")
            out.extend(lines[idx_f:])
            break
    return "\n".join(out) + "\n"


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
    For large decompiled functions (>=250 lines), appends a 1-indexed Structural Outline footer,
    and for >=600L functions also writes a 0ms de-noised `.skel.c` control-flow skeleton sidecar."""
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
        skel_hint = ""
        if action == "decompile" and nlines >= 600:
            skel_text = build_denoised_skeleton(clean_body)
            if skel_text:
                skel_path = exports_dir / f"{action}_{safe}_{th}.skel.c"
                if overwrite or not skel_path.is_file():
                    atomic_write_text(skel_path, skel_text)
                skel_lines = skel_text.count("\n")
                skel_hint = f"; de-noised skeleton ({skel_lines}L with L<n>: refs): {skel_path}"
        outline_hint = "; tail -n 55 for structural outline" if action == "decompile" and has_outline else ""
        header = (
            f"// Full output saved ({nlines} lines, {len(clean_body)} chars): {exp_path} "
            f"(use bash grep/sed/python3 or read(offset,limit) for slices{outline_hint}{skel_hint})\n"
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
            # Collect any side-exported full decompiles emitted by `overview` (main + top helpers + small callees)
            auto_export_lines: list[str] = []
            inline_outline_blocks: list[str] = []

            def _side_sort_key(p: Path) -> tuple[int, str]:
                m_idx = re.search(r"__(\d+)\.out$", p.name)
                return (int(m_idx.group(1)) if m_idx else 9999, p.name)

            for sf in sorted(Path(out_dir).glob("auto_decompile__*.out"), key=_side_sort_key):
                try:
                    sraw = sf.read_text(encoding="utf-8", errors="replace")
                    fn_name, _, full_body = sraw.partition("\n")
                    fn_name = fn_name.strip()
                    full_clean = full_body.strip()
                    if not fn_name or not full_clean or fn_name in auto_cached:
                        continue
                    outline_footer, outline_1line = build_structural_outline(full_clean)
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
                        m_skel = re.search(r"de-noised skeleton \((\d+L) with L<n>: refs\): ([^\s)]+)", first_hdr)
                        skel_note = f" | skeleton ({m_skel.group(1)}): {m_skel.group(2)}" if m_skel else ""
                        auto_export_lines.append(f"- {fn_name} ({m_exp.group(1)}): {m_exp.group(2)}{skel_note}")
                        if outline_1line:
                            auto_export_lines.append(f"  outline: {outline_1line} (tail -n 55 file for full index)")
                    if outline_footer and len(inline_outline_blocks) < 2:
                        inline_outline_blocks.append(f"### {fn_name}\n{outline_footer.strip()}")
                except Exception:
                    pass

            inline_outline_section = (
                "\n\n## Structural Outline of Large Auto-Exported Function(s)\n"
                + "\n\n".join(inline_outline_blocks)
                if inline_outline_blocks
                else ""
            )
            auto_export_footer = (
                inline_outline_section
                + (
                    "\n\n## Auto-Exported Full Pseudo-C Files (0ms cached — grep/sed/read directly)\n"
                    + "\n".join(auto_export_lines)
                    if auto_export_lines
                    else ""
                )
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
