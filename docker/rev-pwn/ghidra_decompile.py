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
CACHE_SCHEMA_VERSION = "v14"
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


def _brace_scan(line_txt: str, start_depth: int, in_block_comment: bool = False) -> tuple[int, int, bool]:
    """Scan `{`/`}` outside string/char literals and `//` or `/* ... */` comments,
    returning `(end_depth, min_depth_seen, end_in_block_comment)`."""
    d = start_depth
    min_d = start_depth
    in_str = ""
    esc = False
    in_blk = in_block_comment
    idx_c = 0
    ln_len = len(line_txt)
    while idx_c < ln_len:
        ch = line_txt[idx_c]
        if in_blk:
            if ch == "*" and idx_c + 1 < ln_len and line_txt[idx_c + 1] == "/":
                in_blk = False
                idx_c += 2
                continue
            idx_c += 1
            continue
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch == "/" and idx_c + 1 < ln_len:
                nxt = line_txt[idx_c + 1]
                if nxt == "/":
                    break
                if nxt == "*":
                    in_blk = True
                    idx_c += 2
                    continue
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                d += 1
            elif ch == "}":
                d -= 1
                if d < min_d:
                    min_d = d
        idx_c += 1
    return d, min_d, in_blk


_C_CAST_PREFIX_RE = re.compile(r"^(?:\(\s*[A-Za-z_][A-Za-z0-9_*\s]*\)\s*)+")
_C_CHAR_LIT_RE = re.compile(r"^'((?:\\x[0-9a-fA-F]{2}|\\[0-7]{1,3}|\\[nrt0'\"\\abfv]|[^'\\]))'$")
_C_INT_LIT_RE = re.compile(r"^([+-]?(?:0x[0-9a-fA-F]+|\d+))[uUlL]*$")


def _parse_c_int_lit(expr: str) -> int | None:
    s = _C_CAST_PREFIX_RE.sub("", expr.strip()).strip()
    if not s:
        return None
    mc = _C_CHAR_LIT_RE.match(s)
    if mc:
        tok = mc.group(1)
        if tok.startswith("\\x"):
            return int(tok[2:], 16)
        if tok.startswith("\\") and len(tok) >= 2 and tok[1] in "01234567":
            return int(tok[1:], 8)
        esc_map = {"\\n": 10, "\\r": 13, "\\t": 9, "\\0": 0, "\\'": 39, '\\"': 34, "\\\\": 92, "\\a": 7, "\\b": 8, "\\f": 12, "\\v": 11}
        if tok in esc_map:
            return esc_map[tok]
        if len(tok) == 1:
            return ord(tok)
        return None
    mi = _C_INT_LIT_RE.match(s)
    if mi:
        try:
            return int(mi.group(1), 0)
        except ValueError:
            return None
    return None


def _unescape_c_str(raw: str) -> str:
    """Safe C string-literal unescaper (no Latin-1 UTF-8 mojibake, no unpaired-surrogate JSON crashes)."""
    esc_simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}

    def _repl(m: re.Match[str]) -> str:
        tok = m.group(1)
        if tok in esc_simple:
            return esc_simple[tok]
        if tok.startswith("x") and len(tok) >= 2:
            val = int(tok[1:], 16)
            return chr(val) if 0 <= val <= 0x7F else m.group(0)
        if tok[0] in "01234567":
            val = int(tok, 8)
            return chr(val) if 0 <= val <= 0x7F else m.group(0)
        return m.group(0)

    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|[nrt0\\'\"abfv])", _repl, raw)


def extract_static_lookup_tables(clean_body: str) -> tuple[dict[str, Any] | None, str]:
    """Pure-Python (<5ms) deterministic static lookup-table extractor for C/C++ table-init functions.
    Pairs keys and values strictly per statement block (never separate-list zip), handling hex (`0x62`),
    decimal (`99`, `100`), and char (`'c'`) literals uniformly across C++ map inits and C arrays.
    Requires container/accessor evidence on C++ map inits so unrelated error-handling functions never false-positive.
    Returns `(table_dict_or_None, compact_summary_str)`."""
    lines = clean_body.splitlines()
    code_end = len(lines)
    for idx, ln in enumerate(lines):
        if ln.startswith(("/* Stack Frame Layout", "/* Referenced Data / Strings:", "/* === Structural Outline")):
            code_end = idx
            break
    if code_end < 20:
        return None, ""

    str_ctor_re = re.compile(
        r"(?:basic_string|std::string::string|::string)\s*\(\s*&?([A-Za-z_][A-Za-z0-9_]{1,32})\s*,\s*\"((?:[^\"\\]|\\.){1,64})\""
    )
    str_assign_re = re.compile(
        r"(?:::operator=|::assign)\s*\([^,\n;]{1,80},\s*\"((?:[^\"\\]|\\.){1,64})\""
    )
    deref_int_re = re.compile(
        r"^\s*(?:\*\s*(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*0\s*\])\s*=\s*([^;]+);\s*$"
    )
    local_int_re = re.compile(
        r"^\s*([A-Za-z_][A-Za-z0-9_]{1,32})\s*=\s*([^;=]+);\s*$"
    )
    arr_init_re = re.compile(
        r"^\s*([A-Za-z_][A-Za-z0-9_.\->]{1,40})\s*\[\s*([^\]]{1,24})\s*\]\s*=\s*([^;]+);\s*$"
    )
    map_access_re = re.compile(
        r"\b(?:FUN_[0-9a-fA-F]+|operator\[\]|::insert|::emplace|::at)\s*\(([^;\n]{1,120})\)"
    )

    str_to_int: dict[str, int] = {}
    int_to_str: dict[int, str] = {}
    str_to_str: dict[str, str] = {}
    arr_int_to_int: dict[str, dict[int, int]] = {}
    arr_int_to_str: dict[str, dict[int, str]] = {}

    recent_str_vars: dict[str, tuple[int, str]] = {}
    recent_int_vars: dict[str, tuple[int, int]] = {}
    active_str_lookup: tuple[int, str, str] | None = None
    active_int_lookup: tuple[int, str, int] | None = None
    stmt_idx = 0

    for i in range(code_end):
        ln = lines[i]
        s = ln.strip()
        if not s or s.startswith(("//", "/*")):
            continue
        stmt_idx += 1

        # 1. Pointer-deref write FIRST (`*puVar1 = 99;` OR `puVar1[0] = 0x62;`) when a string-key lookup is active!
        md = deref_int_re.match(s)
        if md:
            ptr_name = md.group(1) or md.group(2) or ""
            val_i = _parse_c_int_lit(md.group(3))
            if val_i is not None and active_str_lookup is not None and (stmt_idx - active_str_lookup[0]) <= 8:
                if not active_str_lookup[1] or active_str_lookup[1] == ptr_name:
                    str_to_int[active_str_lookup[2]] = val_i
                    active_str_lookup = None
                    continue

        # 2. C array indexed literal init: `arr[idx] = val` or `arr[idx] = "str"`
        ma = arr_init_re.match(s)
        if ma:
            arr_name, idx_expr, rhs_expr = ma.group(1), ma.group(2), ma.group(3).strip()
            idx_val = _parse_c_int_lit(idx_expr)
            if idx_val is not None:
                if rhs_expr.startswith('"') and rhs_expr.endswith('"') and len(rhs_expr) >= 2:
                    arr_int_to_str.setdefault(arr_name, {})[idx_val] = _unescape_c_str(rhs_expr[1:-1])
                    continue
                rhs_val = _parse_c_int_lit(rhs_expr)
                if rhs_val is not None:
                    arr_int_to_int.setdefault(arr_name, {})[idx_val] = rhs_val
                    continue

        # 3. Map/container lookup call (`ptr = FUN_xxx(map, local_key)` or `*(byte*)FUN_xxx(map, local_str) = 97`)
        mma = map_access_re.search(s)
        if mma:
            arg_txt = mma.group(1)
            m_lhs = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", s)
            ret_var = m_lhs.group(1) if m_lhs else ""
            matched_str_key: str | None = None
            for vname, (v_st, v_lit) in list(recent_str_vars.items()):
                if (stmt_idx - v_st) <= 8 and re.search(rf"\b{re.escape(vname)}\b", arg_txt):
                    matched_str_key = v_lit
                    break
            if matched_str_key is None:
                m_inl = re.search(r'"((?:[^"\\]|\\.){1,64})"', arg_txt)
                if m_inl:
                    matched_str_key = _unescape_c_str(m_inl.group(1))
            if matched_str_key is not None:
                m_eq_tail = re.search(r"\)\s*=\s*([^;]+);\s*$", s)
                if m_eq_tail:
                    vi = _parse_c_int_lit(m_eq_tail.group(1))
                    if vi is not None:
                        str_to_int[matched_str_key] = vi
                        continue
                active_str_lookup = (stmt_idx, ret_var, matched_str_key)
                continue
            for vname, (v_st, v_val) in list(recent_int_vars.items()):
                if (stmt_idx - v_st) <= 8 and re.search(rf"\b{re.escape(vname)}\b", arg_txt):
                    active_int_lookup = (stmt_idx, ret_var, v_val)
                    break
            continue

        # 4. C++ string assignment (`operator=(ptr, "VAL")` / `assign(ptr, "VAL")`)
        msa = str_assign_re.search(s)
        if msa:
            val_lit = _unescape_c_str(msa.group(1))
            if active_int_lookup is not None and (stmt_idx - active_int_lookup[0]) <= 8:
                if not active_int_lookup[1] or re.search(rf"\b{re.escape(active_int_lookup[1])}\b", s):
                    int_to_str[active_int_lookup[2]] = val_lit
                    active_int_lookup = None
                    continue
            if active_str_lookup is not None and (stmt_idx - active_str_lookup[0]) <= 8 and active_str_lookup[2] != val_lit:
                if not active_str_lookup[1] or re.search(rf"\b{re.escape(active_str_lookup[1])}\b", s):
                    str_to_str[active_str_lookup[2]] = val_lit
                    active_str_lookup = None
                    continue

        # 5. C++ string constructor (`basic_string(var, "LIT")`)
        msc = str_ctor_re.search(s)
        if msc:
            var_s, lit_s = msc.group(1), _unescape_c_str(msc.group(2))
            if active_int_lookup is not None and (stmt_idx - active_int_lookup[0]) <= 8:
                int_to_str[active_int_lookup[2]] = lit_s
                active_int_lookup = None
            recent_str_vars[var_s] = (stmt_idx, lit_s)
            if len(recent_str_vars) > 32:
                oldest_k = min(recent_str_vars, key=lambda k: recent_str_vars[k][0])
                recent_str_vars.pop(oldest_k, None)
            continue

        # 6. Local scalar int/char key assignment (`local_key = 99;` / `local_key = 'c';`)
        ml = local_int_re.match(s)
        if ml:
            vname, rhs = ml.group(1), ml.group(2)
            val_i = _parse_c_int_lit(rhs)
            if val_i is not None and not vname.startswith(("cVar", "bVar")):
                recent_int_vars[vname] = (stmt_idx, val_i)
                if len(recent_int_vars) > 32:
                    oldest_k = min(recent_int_vars, key=lambda k: recent_int_vars[k][0])
                    recent_int_vars.pop(oldest_k, None)

    # Select dominant table with >= 16 distinct entries
    candidates: list[tuple[int, str, dict[Any, Any]]] = [
        (len(str_to_int), "str_to_int", str_to_int),
        (len(int_to_str), "int_to_str", int_to_str),
        (len(str_to_str), "str_to_str", str_to_str),
    ]
    for arr_name, tbl in arr_int_to_int.items():
        candidates.append((len(tbl), f"array_int_to_int:{arr_name}", tbl))
    for arr_name, tbl in arr_int_to_str.items():
        candidates.append((len(tbl), f"array_int_to_str:{arr_name}", tbl))
    candidates.sort(key=lambda x: -x[0])
    if not candidates or candidates[0][0] < 16:
        return None, ""

    count, kind, tbl = candidates[0]
    if kind == "str_to_int":
        entries_json: dict[str, Any] = dict(tbl)
        ascii_map = {k: chr(v) for k, v in tbl.items() if isinstance(v, int) and 32 <= v <= 126}
        samples = [
            f'{json.dumps(k)}->{v}' + (f"[{chr(v)!r}]" if 32 <= v <= 126 else "")
            for k, v in list(tbl.items())[:4]
        ]
        result = {"kind": kind, "count": count, "entries": entries_json}
        if len(ascii_map) >= count // 2:
            result["ascii_entries"] = ascii_map
        return result, f"{count} {kind}, e.g. {', '.join(samples)}"
    if kind in ("int_to_str",) or kind.startswith("array_int_to_str:"):
        entries_json = {str(k): v for k, v in tbl.items()}
        ascii_map = {chr(k): v for k, v in tbl.items() if isinstance(k, int) and 32 <= k <= 126}
        samples = [
            (f"{k}[{chr(k)!r}]" if 32 <= k <= 126 else str(k)) + f"->{json.dumps(v)}"
            for k, v in list(tbl.items())[:4]
        ]
        result = {"kind": kind, "count": count, "entries": entries_json}
        if len(ascii_map) >= count // 2:
            result["ascii_entries"] = ascii_map
        return result, f"{count} {kind}, e.g. {', '.join(samples)}"
    if kind == "str_to_str":
        samples = [f"{json.dumps(k)}->{json.dumps(v)}" for k, v in list(tbl.items())[:4]]
        return {"kind": kind, "count": count, "entries": dict(tbl)}, f"{count} {kind}, e.g. {', '.join(samples)}"
    # array_int_to_int
    entries_json = {str(k): v for k, v in tbl.items()}
    samples = [f"[{k}]={hex(v) if v >= 16 else v}" for k, v in list(tbl.items())[:5]]
    return {"kind": kind, "count": count, "entries": entries_json}, f"{count} {kind}, e.g. {', '.join(samples)}"


def build_dispatcher_handler_map(clean_body: str) -> tuple[str, list[str]]:
    """Pure-Python (<8ms) dispatcher handler-map for large functions (>=400L).
    Maps `switch/case` AND `if`/`else if` comparator branches (resolving constructor-bound string vars)
    into compact 1-line handler summaries `[Lstart..Lend] | guard | sub-guards | ops | io | calls | data`
    so workers & Oracles see EVERY VM/protocol handler in one glance instead of missing middle spans!"""
    lines = clean_body.splitlines()
    code_end = len(lines)
    for idx, ln in enumerate(lines):
        if ln.startswith(("/* Stack Frame Layout", "/* Referenced Data / Strings:", "/* === Structural Outline")):
            code_end = idx
            break
    if code_end < 400:
        return "", []

    open_brace_ln = 1
    for i in range(min(40, code_end)):
        if "{" in lines[i]:
            open_brace_ln = i + 1
            break
    exec_start = open_brace_ln + 1
    for i in range(open_brace_ln, code_end):
        s = lines[i].strip()
        if not s or s.startswith(("//", "/*")) or _DECL_LINE_RE.match(lines[i]):
            exec_start = i + 2
        else:
            exec_start = i + 1
            break
    if exec_start > code_end:
        exec_start = open_brace_ln + 1

    # 1. Precompute line-scoped constructor string bindings + global literal frequencies
    # Avoid bare `>>` in `var_mut_re` because C++11 nested templates (`allocator<char>>::~basic_string`) end in `>>`!
    var_ctor_re = re.compile(
        r"(?:basic_string|std::string::string|::string)\s*\(\s*&?([A-Za-z_][A-Za-z0-9_]{1,32})\s*,\s*\"((?:[^\"\\]|\\.){2,36})\""
    )
    var_mut_re = re.compile(
        r"\b(?:getline|operator=|::assign|::append|::clear|::erase|::replace|::push_back)\b|\b(?:cin|istream|ifstream|istringstream|operator)\s*>>"
    )
    var_str_bindings: dict[str, tuple[int, str]] = {}
    mutated_vars: set[str] = set()
    global_lit_freq: dict[str, int] = {}
    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        if ln.lstrip().startswith(("//", "/*")):
            continue
        for sm in _STR_LIT_RE.finditer(ln):
            lv = sm.group(1)[:24]
            global_lit_freq[lv] = global_lit_freq.get(lv, 0) + 1
        ctor_here: set[str] = set()
        for vm in var_ctor_re.finditer(ln):
            vname, vlit = vm.group(1), vm.group(2)
            ctor_here.add(vname)
            if vname in mutated_vars:
                continue
            if vname in var_str_bindings and var_str_bindings[vname][1] != vlit:
                var_str_bindings.pop(vname, None)
                mutated_vars.add(vname)
            elif vname not in var_str_bindings and len(var_str_bindings) < 64:
                var_str_bindings[vname] = (i + 1, vlit)
        if var_str_bindings and var_mut_re.search(ln):
            for vname in list(var_str_bindings.keys()):
                if vname in ctor_here:
                    continue
                if re.search(rf"\b{re.escape(vname)}\b", ln):
                    var_str_bindings.pop(vname, None)
                    mutated_vars.add(vname)

    def _trace_brace_block(start_line_0: int, start_col: int = 0) -> int | None:
        """Trace `{` on start_line_0..start_line_0+2 (starting at start_col so leading `}` in `} else if (...) {`
        is skipped!) to its matching `}`, returning 0-idx end line (including `} else if` / `} else` closing lines!)."""
        depth = 0
        opened = False
        in_blk = False
        for k in range(start_line_0, min(code_end, start_line_0 + 950)):
            ln_k = lines[k][start_col:] if k == start_line_0 and start_col > 0 else lines[k]
            if not opened and k > start_line_0 + 2:
                return None
            was_opened = opened
            new_d, min_d, in_blk = _brace_scan(ln_k, depth, in_blk)
            if not opened:
                if new_d > depth or (min_d < 0 and "{" in ln_k):
                    opened = True
            depth = new_d
            if (was_opened and min_d <= 0) or (opened and depth <= 0):
                return k
        return None

    def _trace_if_or_inverted_else(if_line_0: int) -> tuple[int, int] | None:
        """Trace the handler branch for `if (...) { ... }`. Handles `} else if (...) {` cleanly, AND
        handles Ghidra's inverted `if (cVar == '\\0') { /* rest */ } else { /* handler */ }` idiom!"""
        ln_if = lines[if_line_0]
        m_ifpos = re.search(r"\bif\s*\(", ln_if)
        start_col = m_ifpos.start() if m_ifpos else 0
        end_if = _trace_brace_block(if_line_0, start_col=start_col)
        is_inverted = bool(re.search(r"\bif\s*\(\s*(?:![A-Za-z_]|[^()]{1,40}==\s*(?:'\\0'|0\b))", ln_if))
        if is_inverted and end_if is not None:
            for cand_ln in (end_if, min(code_end - 1, end_if + 1)):
                m_el = re.search(r"\belse\s*\{", lines[cand_ln])
                if m_el and not re.search(r"\belse\s+if\b", lines[cand_ln]):
                    end_el = _trace_brace_block(cand_ln, start_col=m_el.start())
                    if end_el is not None and (end_el - cand_ln) >= 3:
                        return cand_ln, end_el
            return None
        if end_if is None:
            return None
        return if_line_0, end_if

    raw_handlers: list[tuple[int, int, str]] = []
    # 2a. Switch/case handlers (strictly bounded within each enclosing `switch { ... }`)
    case_re = re.compile(r"^\s*case\s+([^:]{1,32}):")
    for i in range(exec_start - 1, code_end):
        s_sw = lines[i].strip()
        if not (s_sw.startswith("switch ") or s_sw.startswith("switch(")):
            continue
        sw_end = _trace_brace_block(i)
        if sw_end is None:
            continue
        sw_cases: list[tuple[int, str]] = []
        for k in range(i + 1, sw_end):
            mc = case_re.match(lines[k])
            if mc:
                sw_cases.append((k, mc.group(1).strip()))
        if len(sw_cases) < 5:
            continue
        idx_c = 0
        while idx_c < len(sw_cases):
            ci, clabel = sw_cases[idx_c]
            labels = [clabel]
            j = idx_c + 1
            while j < len(sw_cases):
                between_has_code = any(
                    lines[b].strip() and not lines[b].strip().startswith(("//", "/*"))
                    for b in range(sw_cases[j - 1][0] + 1, sw_cases[j][0])
                )
                if between_has_code:
                    break
                labels.append(sw_cases[j][1])
                j += 1
            end_0 = sw_cases[j][0] - 1 if j < len(sw_cases) else sw_end - 1
            if end_0 - ci >= 1:
                raw_handlers.append((ci + 1, end_0 + 1, "case " + "/".join(labels[:3])))
            idx_c = j

    # 2b. Comparator `if`/`else if` handlers (rare string literals, bound string vars, or int constants)
    _NON_DISP_CALLEES_H = {"printf", "fprintf", "sprintf", "snprintf", "puts", "fputs", "fopen", "open", "system", "popen", "sscanf"}
    var_call_re = re.compile(
        r"\b(?!while\b|for\b|switch\b|return\b|sizeof\b|typeof\b|catch\b)"
        r"((?:[A-Za-z_][A-Za-z0-9_:~<>,]{1,120}::)?operator==|[A-Za-z_][A-Za-z0-9_:~<>,]{2,120})\s*\(([^;()\n]{1,120})\)"
    )
    ident_tok_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,32})\b")
    int_eq_if_re = re.compile(r"\b(?:else\s+)?if\s*\([^;\n]{1,60}==\s*(0x[0-9a-fA-F]{1,16}|\d+|'[^'\\]')")
    assign_cmp_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]{0,20})\s*=\s*")
    raii_skip_re = re.compile(r"^(?:/\*|//|std::allocator|.*::~basic_string|.*::~allocator|.*::~string)")

    def _find_following_if(start_i: int, lhs_var: str) -> int:
        """Scan up to 6 lines ahead (skipping C++ RAII dtor/comment lines) for `if (... lhs_var ...)`."""
        for look in range(start_i + 1, min(code_end, start_i + 7)):
            sl = lines[look].strip()
            if not sl or raii_skip_re.match(sl):
                continue
            if sl.startswith(("if (", "if(", "} else if", "else if")) and re.search(rf"\b{re.escape(lhs_var)}\b", sl):
                return look
            if re.match(rf"^{re.escape(lhs_var)}\s*=", sl):
                break
        return -1

    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        s = ln.strip()
        if not s or s.startswith(("//", "/*")):
            continue
        guard_str = ""
        if_line_0 = -1

        dm = _DISPATCH_LIT_CALL_RE.search(ln)
        if dm:
            cname1, lit_v = dm.group(1), dm.group(2)
            is_std_cmp1 = cname1.endswith(("::compare", "::operator==")) or cname1 == "operator=="
            is_valid_cmp1 = (
                cname1 not in _C_KEYWORDS
                and cname1 not in _NON_DISP_CALLEES_H
                and (not cname1.startswith(_STD_CALLEE_PREFIXES) or is_std_cmp1)
            )
            if is_valid_cmp1 and global_lit_freq.get(lit_v[:24], 0) <= 5:
                if s.startswith(("if (", "if(", "} else if", "else if")):
                    guard_str = f'"{lit_v[:22]}"'
                    if_line_0 = i
                else:
                    am = assign_cmp_re.match(s)
                    if am:
                        found_if = _find_following_if(i, am.group(1))
                        if found_if >= 0:
                            guard_str = f'"{lit_v[:22]}"'
                            if_line_0 = found_if
        if not guard_str and var_str_bindings:
            for vc in var_call_re.finditer(ln):
                cname, arg_s = vc.group(1), vc.group(2)
                is_std_cmp = cname.endswith(("::compare", "::operator==")) or cname == "operator=="
                if cname in _C_KEYWORDS or cname in _NON_DISP_CALLEES_H or (cname.startswith(_STD_CALLEE_PREFIXES) and not is_std_cmp):
                    continue
                for tok in ident_tok_re.findall(_STR_LIT_RE.sub("", arg_s)):
                    bi = var_str_bindings.get(tok)
                    if bi and (i + 1) > bi[0] and global_lit_freq.get(bi[1][:24], 0) <= 5:
                        if s.startswith(("if (", "if(", "} else if", "else if")):
                            guard_str = f'"{bi[1][:22]}" (via {tok})'
                            if_line_0 = i
                            break
                        am = assign_cmp_re.match(s)
                        if am:
                            found_if = _find_following_if(i, am.group(1))
                            if found_if >= 0:
                                guard_str = f'"{bi[1][:22]}" (via {tok})'
                                if_line_0 = found_if
                                break
                if guard_str:
                    break
        if not guard_str and s.startswith(("if (", "if(", "} else if", "else if")):
            mi = int_eq_if_re.search(s)
            if mi:
                cval = mi.group(1)
                if cval not in ("0", "1", "0x0", "0x1", "'\\0'"):
                    guard_str = f"== {cval}"
                    if_line_0 = i

        if guard_str and if_line_0 >= 0:
            traced = _trace_if_or_inverted_else(if_line_0)
            if traced is not None:
                br_start_0, br_end_0 = traced
                if (br_end_0 - br_start_0) >= 3:
                    raw_handlers.append((min(i, br_start_0) + 1, br_end_0 + 1, guard_str))

    if len(raw_handlers) < 5:
        return "", []

    raw_handlers.sort(key=lambda h: (h[0], -(h[1] - h[0])))
    top_handlers: list[tuple[int, int, str, list[str]]] = []
    for s1, e1, g in raw_handlers:
        if top_handlers and s1 >= top_handlers[-1][0] and e1 <= top_handlers[-1][1]:
            if g != top_handlers[-1][2] and g not in top_handlers[-1][3] and len(top_handlers[-1][3]) < 6:
                top_handlers[-1][3].append(g)
        else:
            top_handlers.append((s1, e1, g, []))

    if len(top_handlers) < 5 and len(raw_handlers) >= 5:
        outer_spans = {(s1, e1) for s1, e1, _, _ in top_handlers if (e1 - s1) > 450}
        children = [(s1, e1, g) for s1, e1, g in raw_handlers if (s1, e1) not in outer_spans]
        deduped: list[tuple[int, int, str, list[str]]] = []
        for s1, e1, g in children:
            if deduped and s1 >= deduped[-1][0] and e1 <= deduped[-1][1]:
                if g != deduped[-1][2] and g not in deduped[-1][3] and len(deduped[-1][3]) < 6:
                    deduped[-1][3].append(g)
            else:
                deduped.append((s1, e1, g, []))
        if len(deduped) >= 5:
            top_handlers = deduped

    if len(top_handlers) < 5:
        return "", []

    data_ref_re = re.compile(r"\b((?:DAT|PTR|s)_[0-9a-fA-F]{4,16})\b")
    io_name_re = re.compile(r"\b(getline|fgets|gets|scanf|read|fread|recv|cin|cout|printf|puts|write|fwrite|send|exit|abort)\b")
    tmpl_angle_re = re.compile(r"<[A-Za-z0-9_:,*\s<>]{1,120}>")
    out_lines: list[str] = []
    for s1, e1, g, subs in top_handlers[:45]:
        span_lines = lines[s1 - 1 : e1]
        body_txt = "\n".join(span_lines)
        body_no_tmpl = tmpl_angle_re.sub("", body_txt)
        ops: list[str] = []
        if re.search(r"\b(?:for|while)\s*\(", body_txt):
            ops.append("loop")
        if re.search(r"(?:\^=|\s\^\s|[^\s]\^[^\s])", body_no_tmpl):
            ops.append("xor(^)")
        if "<<" in body_no_tmpl and "operator<<" not in body_no_tmpl and "cout" not in body_no_tmpl:
            ops.append("shl(<<)")
        if ">>" in body_no_tmpl and "operator>>" not in body_no_tmpl and "cin" not in body_no_tmpl:
            ops.append("shr(>>)")
        if re.search(r"(?:\+=|\s\+\s)", body_txt):
            ops.append("add(+)")
        if re.search(r"(?:-=|\s-\s)", body_txt):
            ops.append("sub(-)")
        if re.search(r"(?:\*=|\s\*\s|%=|\s%\s)", body_txt):
            ops.append("mul/mod")
        if re.search(r"(?:&=|\|=)", body_txt):
            ops.append("bit(&/|)")
        if "operator[]" in body_txt or re.search(r"\[\s*[A-Za-z_]\w*\s*\]", body_txt):
            ops.append("idx[]")

        ios = list(dict.fromkeys(m.group(1) for m in io_name_re.finditer(body_txt)))[:3]
        callees: list[str] = []
        for cm in _CALLEE_RE.finditer(body_txt):
            cn = cm.group(1)
            if cn not in _C_KEYWORDS and not cn.startswith(_STD_CALLEE_PREFIXES) and len(cn) > 2 and cn not in callees:
                callees.append(cn)
                if len(callees) >= 3:
                    break
        datas = list(dict.fromkeys(m.group(1) for m in data_ref_re.finditer(body_txt)))[:3]

        bits = [f"L{s1}..L{e1} ({e1 - s1 + 1}L) | guard: {g}"]
        if subs:
            bits.append(f"sub: {', '.join(subs[:5])}")
        if ops:
            bits.append(f"ops: {','.join(ops[:5])}")
        if ios:
            bits.append(f"io: {','.join(ios)}")
        if callees:
            bits.append(f"calls: {','.join(callees)}")
        if datas:
            bits.append(f"data: {','.join(datas)}")
        out_lines.append(" | ".join(bits))

    header = f"/* === Dispatcher Handler Map ({len(out_lines)} handlers; 1-indexed lines into full .c) === */\n"
    return header + "\n".join(out_lines) + "\n", out_lines


def build_structural_outline(clean_body: str, handler_lines: list[str] | None = None) -> tuple[str, str]:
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
                io_items.append(f"L{i + 1}{_find_nearby_va(i)}: {s[:110]}")
                last_io_ln = i + 1
        elif _EXIT_CALL_RE.search(s):
            if (i + 1) - last_exit_ln >= 4 and len(exit_items) < 4:
                exit_items.append(f"L{i + 1}: {s[:60]}")
                last_exit_ln = i + 1

    # Precompute variable-bound string constructor bindings (`std::string::string(var, "lit")`)
    # with line scoping and mutation invalidation so comparator calls like `cmp(x, this_00)` inherit
    # their bound constant literals ONLY after initialization and never after mutation/overwrite!
    _VAR_STR_CTOR_RE = re.compile(
        r"(?:basic_string|std::string::string|::string)\s*\(\s*&?([A-Za-z_][A-Za-z0-9_]{1,32})\s*,\s*\"((?:[^\"\\]|\\.){2,36})\""
    )
    _VAR_MUTATION_RE = re.compile(
        r"\b(?:getline|operator=|::assign|::append|::clear|::erase|::replace|::push_back)\b|\b(?:cin|istream|ifstream|istringstream|operator)\s*>>"
    )
    var_str_bindings: dict[str, tuple[int, str]] = {}  # vname -> (init_line_1idx, literal)
    mutated_str_vars: set[str] = set()
    for i in range(exec_start - 1, code_end):
        ln_b = lines[i]
        if ln_b.lstrip().startswith(("//", "/*")):
            continue
        ctor_vars_here: set[str] = set()
        for vm in _VAR_STR_CTOR_RE.finditer(ln_b):
            vname, vlit = vm.group(1), vm.group(2)
            ctor_vars_here.add(vname)
            if vname in mutated_str_vars:
                continue
            if vname in var_str_bindings and var_str_bindings[vname][1] != vlit:
                var_str_bindings.pop(vname, None)
                mutated_str_vars.add(vname)
            elif vname not in var_str_bindings and len(var_str_bindings) < 64:
                var_str_bindings[vname] = (i + 1, vlit)
        if var_str_bindings and _VAR_MUTATION_RE.search(ln_b):
            for vname in list(var_str_bindings.keys()):
                if vname in ctor_vars_here:
                    continue
                if re.search(rf"\b{re.escape(vname)}\b", ln_b):
                    var_str_bindings.pop(vname, None)
                    mutated_str_vars.add(vname)

    # Precompute global string-literal frequencies so hub scoring rewards RARE/unique dispatch handlers
    # rather than letting 16x repeated helper/register chains evict unique opcode/check blocks!
    global_lit_freq: dict[str, int] = {}
    for i in range(exec_start - 1, code_end):
        for sm in _STR_LIT_RE.finditer(lines[i]):
            lv = sm.group(1)[:24]
            global_lit_freq[lv] = global_lit_freq.get(lv, 0) + 1

    # 4. Comparison / Dispatch Hubs (40-line windows; accept >= 6 hits OR >= 3 hits when >= 2 rare literals present)
    win_hits: list[tuple[int, int, int, float]] = []
    step = 40
    for start_0 in range(exec_start - 1, code_end, step):
        end_0 = min(code_end, start_0 + step)
        hits = 0
        rare_lits_in_win: set[str] = set()
        for i in range(start_0, end_0):
            s = lines[i].strip()
            if _CMP_CALL_RE.search(s) or (s.startswith("if (") and ('"' in s or "0x" in s)):
                hits += 1
            for sm in _STR_LIT_RE.finditer(lines[i]):
                lv = sm.group(1)[:24]
                if global_lit_freq.get(lv, 0) <= 5:
                    rare_lits_in_win.add(lv)
        if hits >= 6 or (hits >= 3 and len(rare_lits_in_win) >= 2):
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

    # 6b. General Comparator / Dispatch Literal Index (inline literals + constructor-bound string variables!)
    disp_map: dict[str, dict[str, list[int]]] = {}
    var_bound_callees: set[str] = set()
    _NON_DISP_CALLEES = {"printf", "fprintf", "sprintf", "snprintf", "puts", "fputs", "fopen", "open", "system", "popen", "sscanf"}
    _VAR_CALL_RE = re.compile(
        r"\b(?!while\b|for\b|switch\b|return\b|sizeof\b|typeof\b|catch\b)"
        r"((?:[A-Za-z_][A-Za-z0-9_:~<>]{1,48}::)?operator==|[A-Za-z_][A-Za-z0-9_:~<>]{2,48})"
        r"\s*\(([^;()\n]{1,120})\)"
    )
    _IDENT_TOK_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{1,32})\b")
    _FIELD_ACCESS_RE = re.compile(r"(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*")
    for i in range(exec_start - 1, code_end):
        ln = lines[i]
        if ln.lstrip().startswith(("//", "/*")):
            continue
        matched_inline: set[tuple[str, str]] = set()
        for dm in _DISPATCH_LIT_CALL_RE.finditer(ln):
            cname, lit = dm.group(1), dm.group(2)
            is_std_cmp = cname.endswith(("::compare", "::operator==")) or cname == "operator=="
            if cname in _C_KEYWORDS or cname in _NON_DISP_CALLEES or (cname.startswith(_STD_CALLEE_PREFIXES) and not is_std_cmp):
                continue
            if cname.endswith("::compare") and ("allocator" in cname or "basic_string" in cname):
                cname = "std::string::compare"
            disp_map.setdefault(cname, {}).setdefault(lit, []).append(i + 1)
            matched_inline.add((cname, lit))
        if var_str_bindings:
            for vc in _VAR_CALL_RE.finditer(ln):
                cname, arg_str = vc.group(1), vc.group(2)
                is_std_cmp = cname.endswith(("::compare", "::operator==")) or cname == "operator=="
                if cname in _C_KEYWORDS or cname in _NON_DISP_CALLEES or (cname.startswith(_STD_CALLEE_PREFIXES) and not is_std_cmp):
                    continue
                if not is_std_cmp and ("basic_string" in cname or "::string" in cname):
                    continue
                if len(callee_lines.get(cname, ())) < 3 and not is_std_cmp:
                    continue
                if cname.endswith("::compare") and ("allocator" in cname or "basic_string" in cname):
                    cname = "std::string::compare"
                clean_args = _FIELD_ACCESS_RE.sub("", _STR_LIT_RE.sub("", arg_str))
                for tok in _IDENT_TOK_RE.findall(clean_args):
                    bind_info = var_str_bindings.get(tok)
                    if bind_info and (i + 1) > bind_info[0]:
                        lit_v = bind_info[1]
                        if (cname, lit_v) not in matched_inline:
                            disp_map.setdefault(cname, {}).setdefault(lit_v, []).append(i + 1)
                            var_bound_callees.add(cname)
                            matched_inline.add((cname, lit_v))
    dispatch_items: list[str] = []
    branch_selector_items: list[str] = []
    for cname, lits_dict in sorted(disp_map.items(), key=lambda x: -sum(len(v) for v in x[1].values())):
        total_c = sum(len(v) for v in lits_dict.values())
        qualifies = (total_c >= 8 and len(lits_dict) >= 4) or (
            cname in var_bound_callees and total_c >= 4 and len(lits_dict) >= 3
        )
        if qualifies:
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
            if rare_entries and len(branch_selector_items) < 3:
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
            if len(dispatch_items) >= 3:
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
    if handler_lines:
        footer_lines.append(f" * Dispatcher handler map ({len(handler_lines)} handlers; top {min(14, len(handler_lines))} shown):")
        for hl in handler_lines[:14]:
            footer_lines.append(f" *   {hl[:180]}")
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
    if len(full_footer) > 5_800:
        full_footer = full_footer[:5_780].rsplit("\n", 1)[0] + "\n */"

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

    # Helper: detect multi-line repeating selector ladders (e.g. 8-way C++ register/key if/else lookup chains).
    # Ultra-conservative against folding real multi-opcode dispatchers: strictly forbids loops, jumps, `return`,
    # arithmetic/bitwise ops (`+`, `-`, `*`, `/`, `%`, `^`, `<<`, `>>`, `&`, `|`, `~`), mutating C++ string ops
    # (`append`/`erase`/`clear`/`replace`/`substr`/`insert`/`push_back`), and non-uniform I/O!
    _LADDER_FORBID_RE = re.compile(
        r"\b(?:while|for|switch|do|goto|break|continue|return)\b|"
        r"(?:\^=|<<|>>|\^|\*=|/=|%=|\+=|-=|&=|\|=|~|::(?:append|erase|clear|replace|substr|insert|push_back)\b)|"
        r"(?:\s[+\-*/%&|]\s)"
    )
    _LADDER_NON_CMP_CALLEES = {
        "printf", "fprintf", "sprintf", "snprintf", "puts", "fputs", "fopen", "open", "system", "popen", "sscanf",
    }
    _LADDER_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_.\->\[\]]{0,32})\s*=\s*([^=][^;]{0,60});\s*$")
    _LADDER_UNIFORM_GETLINE_RE = re.compile(r"\bgetline\b")

    def _try_fold_selector_ladder(start_idx: int) -> tuple[int, str] | None:
        raw0 = kept[start_idx][1]
        if _EXIT_CALL_RE.search(raw0) or _LADDER_FORBID_RE.search(raw0):
            return None
        if _IO_CALL_RE.search(raw0) and not _LADDER_UNIFORM_GETLINE_RE.search(raw0):
            return None
        dm0 = _DISPATCH_LIT_CALL_RE.search(raw0)
        if not dm0:
            return None
        cmp_callee = dm0.group(1)
        if cmp_callee in _C_KEYWORDS or cmp_callee in _LADDER_NON_CMP_CALLEES or (
            cmp_callee.startswith(_STD_CALLEE_PREFIXES)
            and not (cmp_callee.endswith(("::compare", "::operator==")) or cmp_callee == "operator==")
        ):
            return None
        branch_starts: list[tuple[int, str]] = [(start_idx, dm0.group(2))]
        cur = start_idx + 1
        last_cmp_idx = start_idx
        while cur < n and (cur - last_cmp_idx) <= 10:
            raw_c = kept[cur][1]
            if _EXIT_CALL_RE.search(raw_c) or _LADDER_FORBID_RE.search(raw_c):
                break
            if _IO_CALL_RE.search(raw_c) and not _LADDER_UNIFORM_GETLINE_RE.search(raw_c):
                break
            dm_c = _DISPATCH_LIT_CALL_RE.search(raw_c)
            if dm_c:
                if dm_c.group(1) == cmp_callee:
                    branch_starts.append((cur, dm_c.group(2)))
                    last_cmp_idx = cur
                    cur += 1
                    continue
                break
            cur += 1
        if len(branch_starts) < 4:
            return None
        brace_depth = 0
        in_blk = False
        for k in range(start_idx, last_cmp_idx + 1):
            brace_depth, min_d, in_blk = _brace_scan(kept[k][1], brace_depth, in_blk)
            if min_d < 0:
                return None
        last_line_s = kept[last_cmp_idx][1].strip()
        is_complete_single_line_if = (
            brace_depth == 0 and last_line_s.startswith(("if (", "if(", "else if")) and last_line_s.endswith(";")
        )
        end_idx = last_cmp_idx + 1
        if not is_complete_single_line_if:
            max_tail_stmts = min(32, max(8, len(branch_starts) * 3))
            tail_stmts = 0
            while end_idx < n:
                raw_t = kept[end_idx][1]
                s_t = raw_t.strip()
                if _EXIT_CALL_RE.search(raw_t) or _LADDER_FORBID_RE.search(raw_t):
                    break
                if _IO_CALL_RE.search(raw_t) and not _LADDER_UNIFORM_GETLINE_RE.search(raw_t):
                    break
                if _DISPATCH_LIT_CALL_RE.search(raw_t):
                    break
                new_depth, min_d, in_blk = _brace_scan(raw_t, brace_depth, in_blk)
                if min_d < 0:
                    break
                if s_t == "}" and brace_depth > 0:
                    brace_depth = new_depth
                    end_idx += 1
                    if brace_depth == 0:
                        break
                    continue
                if tail_stmts >= max_tail_stmts:
                    break
                brace_depth = new_depth
                end_idx += 1
                if s_t not in ("{", "}", "} else {", "else {"):
                    tail_stmts += 1
                if brace_depth == 0 and tail_stmts >= 1:
                    break
        if brace_depth != 0:
            return None
        total_span = end_idx - start_idx
        if total_span < 12 or total_span > len(branch_starts) * 11:
            return None
        helper_callees: set[str] = set()
        target_vars: list[str] = []
        getline_hits = 0
        for k in range(start_idx, end_idx):
            raw_k = kept[k][1]
            pc_k = kept[k][2]
            if _IO_CALL_RE.search(raw_k):
                if not _LADDER_UNIFORM_GETLINE_RE.search(raw_k):
                    return None
                getline_hits += 1
            if pc_k and pc_k != cmp_callee and not pc_k.startswith(_STD_CALLEE_PREFIXES) and not _IO_CALL_RE.search(pc_k):
                helper_callees.add(pc_k)
            am = _LADDER_ASSIGN_RE.match(raw_k)
            if am:
                lhs = am.group(1)
                if lhs not in target_vars and not lhs.startswith(("cVar", "bVar", "iVar", "uVar")):
                    target_vars.append(lhs)
        if getline_hits > 0 and (getline_hits < max(3, len(branch_starts) - 1) or len(helper_callees) > 1):
            return None
        if len(helper_callees) > 2 or len(target_vars) > 2:
            return None
        lits_ordered: list[str] = []
        for _, lit_v in branch_starts:
            q = f'"{lit_v[:20]}"'
            if q not in lits_ordered:
                lits_ordered.append(q)
        lit_preview = ", ".join(lits_ordered[:12]) + (f" (+{len(lits_ordered) - 12} more)" if len(lits_ordered) > 12 else "")
        tgt_s = f"; targets={','.join(target_vars[:6])}" if target_vars else ""
        h_s = f"; helpers={','.join(sorted(helper_callees)[:3])}" if helper_callees else ""
        io_s = "; io=getline" if getline_hits > 0 else ""
        orig_line_span = kept[end_idx - 1][0] - kept[start_idx][0] + 1
        summary = (
            f"  /* ... L{kept[start_idx][0]}..L{kept[end_idx - 1][0]}: "
            f"{len(branch_starts)}-way selector ladder via {cmp_callee} "
            f"(literals: {lit_preview}{tgt_s}{h_s}{io_s}; {orig_line_span} lines folded) ... */"
        )
        return end_idx, summary

    idx = 0
    n = len(kept)
    while idx < n:
        lno, raw, pc = kept[idx]
        # 1. Try multi-line repeating selector ladder folding first (collapses 8-way C++ lookup ladders cleanly!)
        ladder = _try_fold_selector_ladder(idx)
        if ladder is not None:
            end_idx, summary_line = ladder
            out.append(summary_line)
            idx = end_idx
            continue
        # 2. Detect repetitive run sharing the same non-empty callee with identical literal-free or lookup structure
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
    handler_text = ""
    handler_lines: list[str] = []
    table_data: dict[str, Any] | None = None
    table_summary = ""
    if action == "decompile":
        handler_text, handler_lines = build_dispatcher_handler_map(clean_body)
        table_data, table_summary = extract_static_lookup_tables(clean_body)
        outline_footer, _ = build_structural_outline(clean_body, handler_lines=handler_lines)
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
        handler_hint = ""
        if action == "decompile" and handler_text and handler_lines:
            handler_path = exports_dir / f"{action}_{safe}_{th}.handlers.txt"
            if overwrite or not handler_path.is_file():
                atomic_write_text(handler_path, handler_text)
            handler_hint = f"; handler map ({len(handler_lines)} handlers): {handler_path}"
        table_hint = ""
        if action == "decompile" and table_data is not None:
            table_path = exports_dir / f"{action}_{safe}_{th}.tables.json"
            if overwrite or not table_path.is_file():
                atomic_write_text(table_path, json.dumps(table_data, indent=2, ensure_ascii=True) + "\n")
            table_hint = f"; extracted lookup table ({table_summary}): {table_path}"
        outline_hint = "; tail -n 65 for structural outline" if action == "decompile" and has_outline else ""
        header = (
            f"// Full output saved ({nlines} lines, {len(clean_body)} chars): {exp_path} "
            f"(use bash grep/sed/python3 or read(offset,limit) for slices{outline_hint}{skel_hint}{handler_hint}{table_hint})\n"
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
            r"^- (.+?) \(\d+ lines, \d+ chars\): (/tmp/ghidra_cache/[0-9a-f]+/exports/[A-Za-z0-9_.-]+)(?:\s|$)",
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
                    _h_txt, h_lines = build_dispatcher_handler_map(full_clean)
                    outline_footer, outline_1line = build_structural_outline(full_clean, handler_lines=h_lines)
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
                        m_skel = re.search(r"de-noised skeleton \((\d+L) with L<n>: refs\): (/tmp/ghidra_cache/[0-9a-f]+/exports/[A-Za-z0-9_.-]+)", first_hdr)
                        m_hand = re.search(r"handler map \((\d+ handlers)\): (/tmp/ghidra_cache/[0-9a-f]+/exports/[A-Za-z0-9_.-]+)", first_hdr)
                        m_tbl = re.search(r"extracted lookup table \((.+?)\): (/tmp/ghidra_cache/[0-9a-f]+/exports/[A-Za-z0-9_.-]+)", first_hdr)
                        extras = []
                        if m_skel:
                            extras.append(f"skeleton ({m_skel.group(1)}): {m_skel.group(2)}")
                        if m_hand:
                            extras.append(f"handlers ({m_hand.group(1)}): {m_hand.group(2)}")
                        if m_tbl:
                            extras.append(f"tables ({m_tbl.group(1)}): {m_tbl.group(2)}")
                        extra_note = (" | " + " | ".join(extras)) if extras else ""
                        auto_export_lines.append(f"- {fn_name} ({m_exp.group(1)}): {m_exp.group(2)}{extra_note}")
                        if outline_1line:
                            auto_export_lines.append(f"  outline: {outline_1line} (tail -n 65 file for full index)")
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
        auto_sidecars: dict[str, str] = {}
        exports_dir_out = CACHE_ROOT / digest / "exports"
        if exports_dir_out.is_dir():
            sidecar_bytes = 0
            for pat in ("*.tables.json", "*.handlers.txt", "*.skel.c"):
                for sc_f in sorted(exports_dir_out.glob(pat)):
                    try:
                        sz = sc_f.stat().st_size
                        if sz <= 0 or sidecar_bytes + sz > 300_000 or len(auto_sidecars) >= 12:
                            continue
                        auto_sidecars[str(sc_f)] = sc_f.read_text(encoding="utf-8", errors="replace")
                        sidecar_bytes += sz
                    except OSError:
                        pass
        out = {
            "ok": err is None,
            "binary_sha256": digest,
            "project_ready": project_ready,
            "results": results,
            **({"auto_cached": auto_cached} if auto_cached else {}),
            **({"auto_sidecars": auto_sidecars} if auto_sidecars else {}),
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
