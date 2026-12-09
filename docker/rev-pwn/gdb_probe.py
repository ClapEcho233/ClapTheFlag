#!/usr/bin/env python3
"""
Deterministic, non-interactive GDB dynamic triage tool (`gdb_probe`) for ClapTheFlag.
Runs `gdb -nx -batch` with an embedded GDB Python driver so Pwn/Rev workers get exact
crash offsets (cyclic De Bruijn), PIE/libc/ld/heap/stack bases, `rsp % 16` alignment,
PIE-relative `*+0x...` breakpoints, stack annotations, disassembly, and program I/O in ~1s.
"""
import argparse
import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


def make_cyclic(length: int) -> bytes:
    """Generate a deterministic 4-byte De Bruijn cyclic pattern (compatible with pwntools cyclic)."""
    length = max(4, min(int(length), 16384))
    try:
        from pwnlib.util.cyclic import cyclic  # type: ignore

        return bytes(cyclic(length))
    except Exception:
        alphabet = b"abcdefghijklmnopqrstuvwxyz"
        k = len(alphabet)
        n = 4
        a = [0] * (k * n)
        seq: list[int] = []

        def db(t: int, p: int) -> None:
            if len(seq) >= length:
                return
            if t > n:
                if n % p == 0:
                    seq.extend(a[1 : p + 1])
            else:
                a[t] = a[t - p]
                db(t + 1, p)
                for j in range(a[t - p] + 1, k):
                    if len(seq) >= length:
                        return
                    a[t] = j
                    db(t + 1, t)

        db(1, 1)
        return bytes(alphabet[i] for i in seq[:length])


def maybe_resolve_pwn_env(bin_path: Path, use_pwn_env: bool) -> tuple[Path, str | None]:
    """Use `/tmp/pwn_env/<basename>` if prepared by Phase 0 Recon (or lazily prepare if bundled libc exists)."""
    if not use_pwn_env:
        return bin_path, None
    pwn_dir = Path("/tmp/pwn_env")
    cand = pwn_dir / bin_path.name
    if cand.is_file() and os.access(cand, os.X_OK):
        return cand, f"Using patched pwn_env binary: {cand}"

    # Lazy preparation in fresh Racer #2 containers when bundled libc sits next to binary
    parent = bin_path.parent
    bundled_libc = None
    bundled_ld = None
    try:
        for child in sorted(parent.iterdir()):
            if not child.is_file():
                continue
            low = child.name.lower()
            if re.match(r"^libc[-._].*\.so", low) or low == "libc.so.6":
                bundled_libc = child
            elif re.match(r"^ld[-._].*\.so", low):
                bundled_ld = child
    except OSError:
        return bin_path, None

    if bundled_libc and bundled_ld and shutil.which("patchelf"):
        try:
            pwn_dir.mkdir(parents=True, exist_ok=True)
            dst_bin = pwn_dir / bin_path.name
            shutil.copy2(bin_path, dst_bin)
            os.chmod(dst_bin, 0o755)
            dst_libc = pwn_dir / bundled_libc.name
            shutil.copy2(bundled_libc, dst_libc)
            os.chmod(dst_libc, 0o755)
            canon_libc = pwn_dir / "libc.so.6"
            if dst_libc.name != "libc.so.6" and not canon_libc.exists():
                canon_libc.symlink_to(dst_libc.name)
            dst_ld = pwn_dir / bundled_ld.name
            shutil.copy2(bundled_ld, dst_ld)
            os.chmod(dst_ld, 0o755)
            for extra in parent.glob("*.so*"):
                if extra.is_file() and not (pwn_dir / extra.name).exists():
                    shutil.copy2(extra, pwn_dir / extra.name)
            r = subprocess.run(
                ["patchelf", "--set-interpreter", str(dst_ld), "--set-rpath", str(pwn_dir), str(dst_bin)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            if r.returncode == 0:
                return dst_bin, f"Auto-prepared patched pwn_env binary: {dst_bin}"
        except Exception:
            pass
    return bin_path, None


GDB_DRIVER_TEMPLATE = r'''
import gdb
import json
import os
import re
import struct
import time

SCRIPT_START = time.monotonic()
CFG = json.loads(open(__CFG_PATH__, "r", encoding="utf-8").read())
CYCLIC_BYTES = open(__CYCLIC_PATH__, "rb").read() if __CYCLIC_PATH__ and os.path.isfile(__CYCLIC_PATH__) else b""
OUT_LINES = []
RESULT_FILE = None

def log(s=""):
    OUT_LINES.append(str(s))

def safe_exec(cmd):
    try:
        return gdb.execute(cmd, to_string=True)
    except gdb.error as e:
        return f"<gdb error: {e}>"

def get_pid():
    try:
        inf = gdb.selected_inferior()
        if inf and inf.pid:
            return inf.pid
    except Exception:
        pass
    return None

def parse_maps(pid, bin_basename):
    regions = []
    bases = {}
    if not pid:
        return regions, bases
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+(\S+)\s+[0-9a-fA-F]+\s+\S+\s+\d+\s*(.*)$", line.strip())
                if not m:
                    continue
                lo, hi, perms, path = int(m.group(1), 16), int(m.group(2), 16), m.group(3), m.group(4).strip()
                regions.append((lo, hi, perms, path))
                base_name = os.path.basename(path) if path else ""
                if path and (base_name == bin_basename or path == CFG["exec_binary"]):
                    bases.setdefault("pie", lo)
                elif re.search(r"(^|/)libc(?:[-._][-\w.]*)?\.so\b", path):
                    bases.setdefault("libc", lo)
                elif re.search(r"(^|/)ld(?:[-._][-\w.]*)?\.so\b", path):
                    bases.setdefault("ld", lo)
                elif path == "[heap]":
                    bases.setdefault("heap", lo)
                elif path == "[stack]":
                    bases.setdefault("stack", lo)
    except OSError:
        pass
    return regions, bases

def annotate_addr(val, regions, bases):
    notes = []
    if CYCLIC_BYTES:
        for sz in (4, 8):
            try:
                packed = struct.pack("<I" if sz == 4 else "<Q", val & ((1 << (sz * 8)) - 1))
                idx = CYCLIC_BYTES.find(packed)
                if idx >= 0:
                    notes.append(f"cyclic+{idx}({sz}B)")
                    break
            except Exception:
                pass
    for lo, hi, perms, path in regions:
        if lo <= val < hi:
            label = os.path.basename(path) if path and not path.startswith("[") else (path or "anon")
            if "pie" in bases and label == os.path.basename(CFG["exec_binary"]):
                notes.append(f"pie+0x{val - bases['pie']:x}")
            elif "libc" in bases and re.search(r"^libc(?:[-._][-\w.]*)?\.so\b", label):
                notes.append(f"libc+0x{val - bases['libc']:x}")
            else:
                notes.append(f"{label}+0x{val - lo:x}")
            break
    return " [" + ", ".join(notes) + "]" if notes else ""

def detect_arch():
    try:
        arch = gdb.selected_frame().architecture().name().lower()
    except Exception:
        arch = safe_exec("show architecture").lower()
    if "aarch64" in arch or "arm64" in arch:
        return "arm64", 8
    if "x86-64" in arch or "amd64" in arch:
        return "amd64", 8
    if "i386" in arch or "x86" in arch:
        return "i386", 4
    return arch, 8

def read_reg(name):
    try:
        v = gdb.parse_and_eval(f"${name}")
        return int(v) & ((1 << 64) - 1)
    except Exception:
        return None

def read_mem_safe(addr, size):
    try:
        inf = gdb.selected_inferior()
        if not inf:
            return None
        return bytes(inf.read_memory(addr, size))
    except Exception:
        return None

def dump_state(header_label, include_inspect=True):
    pid = get_pid()
    regions, bases = parse_maps(pid, os.path.basename(CFG["exec_binary"]))
    arch, ptr_sz = detect_arch()
    log(f"=== {header_label} (arch={arch}, pid={pid or 'exited'}) ===")

    if bases:
        b_parts = [f"{k}=0x{v:x}" for k, v in bases.items()]
        log("Mappings: " + " | ".join(b_parts))

    # Signal / fault info
    try:
        sig = int(gdb.parse_and_eval("$_siginfo.si_signo"))
        si_addr = int(gdb.parse_and_eval("$_siginfo._sifields._sigfault.si_addr")) & ((1 << 64) - 1)
        log(f"Signal: signo={sig}, fault_addr=0x{si_addr:x}{annotate_addr(si_addr, regions, bases)}")
    except Exception:
        pass

    # Registers & alignment
    if arch == "amd64":
        reg_names = ["rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
        sp_reg, pc_reg = "rsp", "rip"
    elif arch == "i386":
        reg_names = ["eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi", "edi"]
        sp_reg, pc_reg = "esp", "eip"
    elif arch == "arm64":
        reg_names = ["pc", "sp", "x29", "x30", "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
        sp_reg, pc_reg = "sp", "pc"
    else:
        reg_names = ["pc", "sp"]
        sp_reg, pc_reg = "sp", "pc"

    reg_vals = {}
    cyclic_hits = []
    log("\n## Registers")
    for rn in reg_names:
        rv = read_reg(rn)
        if rv is None:
            continue
        reg_vals[rn] = rv
        width = ptr_sz * 2
        note = annotate_addr(rv, regions, bases)
        if "cyclic+" in note:
            cyclic_hits.append(f"${rn} -> {note.strip(' []')}")
        log(f"  {rn:4s} = 0x{rv:0{width}x}{note}")

    sp_val = reg_vals.get(sp_reg)
    if sp_val is not None:
        rem16 = sp_val % 16
        if arch in ("amd64", "arm64"):
            align_msg = "ALIGNED (rsp % 16 == 0)" if rem16 == 0 else f"MISALIGNED (rsp % 16 == {rem16} — insert a single `ret` gadget before system()/printf() if movaps crashes)"
            log(f"Stack Alignment: {align_msg}")

    # Stack words (top 16)
    if sp_val is not None and pid:
        log(f"\n## Stack (top 16 words from ${sp_reg}=0x{sp_val:x})")
        try:
            inf = gdb.selected_inferior()
            mem = bytes(inf.read_memory(sp_val, ptr_sz * 16))
            fmt = "<Q" if ptr_sz == 8 else "<I"
            for i in range(16):
                off = i * ptr_sz
                w = struct.unpack(fmt, mem[off : off + ptr_sz])[0]
                note = annotate_addr(w, regions, bases)
                if i == 0 and "cyclic+" in note:
                    cyclic_hits.append(f"[${sp_reg}] -> {note.strip(' []')}")
                log(f"  +0x{off:02x} (0x{sp_val + off:x}): 0x{w:0{ptr_sz*2}x}{note}")
        except Exception as e:
            log(f"  <unable to read stack: {e}>")

    if cyclic_hits:
        log("\n## Cyclic Pattern Matches (EXACT OFFSETS)")
        for ch in cyclic_hits:
            log(f"  * {ch}")

    # Disassembly around PC
    pc_val = reg_vals.get(pc_reg)
    if pc_val is not None and pid:
        log(f"\n## Code Around ${pc_reg}")
        dis = safe_exec(f"x/8i ${pc_reg}")
        for dl in dis.strip().splitlines()[:10]:
            log("  " + dl)

    # Backtrace
    if pid:
        bt = safe_exec("bt 8").strip()
        if bt:
            log("\n## Backtrace")
            for bl in bt.splitlines()[:10]:
                log("  " + bl)

    # User inspect commands
    if include_inspect:
        for icmd in CFG.get("inspect_cmds") or []:
            icmd = str(icmd).strip()
            if not icmd:
                continue
            log(f"\n## Inspect: {icmd}")
            res = safe_exec(icmd).strip()
            log(res[:2500] if res else "(empty)")


safe_exec("set pagination off")
safe_exec("set confirm off")
safe_exec("set debuginfod enabled off")
safe_exec("set disable-randomization off")
safe_exec("set print elements 64")
safe_exec("handle SIGALRM nostop noprint ignore")
safe_exec("handle SIGPIPE nostop noprint pass")
safe_exec("set follow-fork-mode parent")
if CFG.get("env"):
    for k, v in CFG["env"].items():
        safe_exec(f"set environment {k} = {v}")

run_args = CFG.get("run_args_str", "")
bps = CFG.get("breakpoints") or []
has_rel_bp = any(re.match(r"^\*?\+0x[0-9a-fA-F]+$", str(b).strip()) for b in bps)
max_hits = max(1, min(int(CFG.get("max_hits", 1)), 500))
is_trace_mode = (CFG.get("action") == "trace" or max_hits > 1) and bool(bps)
is_script_mode = CFG.get("action") == "script" and bool(CFG.get("inspect_cmds") or []) and not bps


def _flush_line(s):
    global RESULT_FILE
    try:
        if RESULT_FILE is None:
            RESULT_FILE = open(__RESULT_PATH__, "w", encoding="utf-8", buffering=1)
        RESULT_FILE.write(s + "\n")
        RESULT_FILE.flush()
    except Exception:
        pass


def _read_pc():
    for r in ("rip", "eip", "pc"):
        v = read_reg(r)
        if v is not None:
            return r, v
    return "pc", 0


def _read_ret_reg():
    for r in ("rax", "eax", "x0", "r0"):
        v = read_reg(r)
        if v is not None:
            return f"{r}=0x{v:x}"
    return ""


def _read_caller_ret_addr():
    # Prefer GDB's own frame unwinder first: works accurately BOTH before prologue (`break *addr`)
    # AND after prologue (`break func_name` with DWARF debug info) across all architectures!
    try:
        cur_frame = gdb.selected_frame()
        older = cur_frame.older() if cur_frame else None
        if older is not None:
            older_pc = int(older.pc()) & ((1 << 64) - 1)
            if older_pc > 0x1000:
                return older_pc
    except Exception:
        pass
    arch, _ = detect_arch()
    if arch == "amd64":
        rsp = read_reg("rsp")
        if rsp is not None:
            raw = read_mem_safe(rsp, 8)
            if raw and len(raw) == 8:
                return struct.unpack("<Q", raw)[0]
        return None
    if arch == "i386":
        esp = read_reg("esp")
        if esp is not None:
            raw = read_mem_safe(esp, 4)
            if raw and len(raw) == 4:
                return struct.unpack("<I", raw)[0]
        return None
    if arch == "arm64":
        x30 = read_reg("x30")
        if x30 is not None and (x30 % 4 == 0):
            return x30
        return None
    return None


def _eval_trace_cmds(cmds):
    parts = []
    for tc in cmds:
        out = safe_exec(tc).strip()
        if out:
            compact = " ".join(ln.strip() for ln in out.splitlines()[:2])[:140]
            parts.append(f"{tc} => {compact}")
    return parts


def _run_trace_loop(first_stop_out):
    trace_cmds = [str(c).strip() for c in (CFG.get("trace_cmds") or CFG.get("inspect_cmds") or []) if str(c).strip()][:6]
    log_return = bool(CFG.get("log_return", False))
    dedup = bool(CFG.get("dedup", CFG.get("action") == "trace"))
    soft_deadline = SCRIPT_START + max(2.0, float(CFG.get("timeout_sec", 20)) - 2.0)

    header = f"=== GDB TRACE (bps={bps[:8]}, max_hits={max_hits}, dedup={dedup}, log_return={log_return}) ==="
    log(header)
    _flush_line(header)

    hits = 0
    unique_records = []
    dedup_counts = {}
    dedup_order = []
    stop_reason = "completed"
    cur_stop = first_stop_out

    while hits < max_hits:
        if time.monotonic() >= soft_deadline:
            stop_reason = "soft_deadline"
            break
        if not get_pid():
            stop_reason = "exited"
            break
        if "Program received signal SIG" in cur_stop and "SIGTRAP" not in cur_stop:
            stop_reason = "signal"
            sig_line = next((ln.strip() for ln in cur_stop.splitlines() if "Program received" in ln), "signal")
            msg = f"[STOP SIGNAL] {sig_line[:180]}"
            log(msg)
            _flush_line(msg)
            break

        hits += 1
        pc_name, pc_val = _read_pc()
        sym_out = safe_exec(f"info symbol 0x{pc_val:x}").strip().splitlines()
        sym_str = sym_out[0][:60] if sym_out and "No symbol matches" not in sym_out[0] else ""
        cmd_parts = _eval_trace_cmds(trace_cmds)

        ret_part = ""
        already_advanced_stop = None
        if log_return and time.monotonic() < soft_deadline:
            ret_addr = _read_caller_ret_addr()
            if ret_addr and ret_addr > 0x1000:
                tb_out = safe_exec(f"tbreak *0x{ret_addr:x}")
                tb_m = re.search(r"Temporary breakpoint\s+(\d+)", tb_out)
                if not tb_m or "<gdb error:" in tb_out:
                    ret_part = "tbreak_err"
                else:
                    tb_num = tb_m.group(1)
                    ret_stop = safe_exec("continue")
                    if not get_pid():
                        ret_part = "exited_in_callee"
                        cur_stop = ret_stop
                    elif "Program received signal SIG" in ret_stop and "SIGTRAP" not in ret_stop:
                        ret_part = "signal_in_callee"
                        already_advanced_stop = ret_stop
                    else:
                        _, post_pc = _read_pc()
                        if post_pc == ret_addr:
                            ret_part = _read_ret_reg()
                        else:
                            # Stopped at a nested/recursive user breakpoint before reaching caller return address:
                            # remove stale temporary return breakpoint and process this stop on the next loop iteration!
                            safe_exec(f"delete {tb_num}")
                            ret_part = "nested_bp"
                            already_advanced_stop = ret_stop

        loc = f"0x{pc_val:x}" + (f" ({sym_str})" if sym_str else "")
        body = " | ".join(p for p in [*cmd_parts, (f"ret:{ret_part}" if ret_part else "")] if p)
        rec = f"{loc}" + (f" :: {body}" if body else "")

        if dedup:
            if rec not in dedup_counts:
                dedup_counts[rec] = 1
                dedup_order.append(rec)
                _flush_line(f"#{hits} {rec}")
            else:
                dedup_counts[rec] += 1
        else:
            unique_records.append(f"#{hits} {rec}")
            _flush_line(f"#{hits} {rec}")

        if not get_pid():
            stop_reason = "exited"
            break
        if hits >= max_hits or time.monotonic() >= soft_deadline:
            if time.monotonic() >= soft_deadline and hits < max_hits:
                stop_reason = "soft_deadline"
            break
        if already_advanced_stop is not None:
            cur_stop = already_advanced_stop
        else:
            cur_stop = safe_exec("continue")

    if dedup:
        for idx, rec in enumerate(dedup_order[:200], 1):
            cnt = dedup_counts[rec]
            prefix = f"[x{cnt}] " if cnt > 1 else ""
            log(f"{idx}. {prefix}{rec}")
    else:
        for line in unique_records[:250]:
            log(line)

    if stop_reason == "soft_deadline":
        footer = f"=== TRACE STOPPED AT SOFT DEADLINE (captured {hits} hits, {len(dedup_order) if dedup else len(unique_records)} unique) ==="
    else:
        footer = f"=== TRACE END ({stop_reason}; captured {hits} hits, {len(dedup_order) if dedup else len(unique_records)} unique) ==="
    log(footer)
    _flush_line(footer)


if is_script_mode:
    for icmd in (CFG.get("inspect_cmds") or [])[:12]:
        icmd = str(icmd).strip()
        if not icmd:
            continue
        log(f"\n## Script: {icmd}")
        res = safe_exec(icmd).strip()
        log(res[:2500] if res else "(empty)")
    if get_pid():
        dump_state("script_end", include_inspect=False)
elif has_rel_bp:
    start_out = safe_exec(f"starti {run_args}".strip())
    pid0 = get_pid()
    _, bases0 = parse_maps(pid0, os.path.basename(CFG["exec_binary"]))
    pie_base = bases0.get("pie", 0)
    for bp in bps[:8]:
        b = str(bp).strip()
        m_rel = re.match(r"^\*?\+(0x[0-9a-fA-F]+)$", b)
        if m_rel and pie_base:
            addr = pie_base + int(m_rel.group(1), 16)
            safe_exec(f"b *0x{addr:x}")
        else:
            safe_exec(f"b {b}")
    stop_out = safe_exec("continue")
else:
    for bp in bps[:8]:
        b = str(bp).strip()
        if b:
            safe_exec(f"b {b}")
    stop_out = safe_exec(f"run {run_args}".strip())

if is_trace_mode:
    _run_trace_loop(stop_out)
elif not is_script_mode:
    stop_summary = " | ".join(
        ln.strip() for ln in stop_out.splitlines()
        if ln.strip()
        and "Using host libthread_db" not in ln
        and ("Program received" in ln or "Breakpoint" in ln or "exited" in ln or "SIG" in ln)
    )[:240]
    if not stop_summary:
        clean_lines = [ln.strip() for ln in stop_out.splitlines() if ln.strip() and "Using host libthread_db" not in ln]
        stop_summary = (clean_lines[-1] if clean_lines else "stopped")[:240]

    if get_pid():
        dump_state(f"STOP: {stop_summary}")
    else:
        log(f"=== PROCESS EXITED: {stop_summary} ===")
        for icmd in CFG.get("inspect_cmds") or []:
            icmd = str(icmd).strip()
            if icmd:
                log(f"\n## Inspect: {icmd}")
                log(safe_exec(icmd).strip()[:1500])

try:
    if RESULT_FILE is not None:
        RESULT_FILE.close()
except Exception:
    pass
with open(__RESULT_PATH__, "w", encoding="utf-8") as rf:
    rf.write("\n".join(OUT_LINES))
'''


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--payload-b64", required=True)
    args = ap.parse_args()

    try:
        params = json.loads(base64.b64decode(args.payload_b64).decode("utf-8"))
    except Exception as e:
        print(f"ERROR: Invalid payload: {e}")
        sys.exit(1)

    raw_bin = str(params.get("binary_path", "")).strip()
    if not raw_bin:
        print("ERROR: binary_path is required")
        sys.exit(1)
    bin_path = Path(raw_bin if raw_bin.startswith("/") else f"/work/{raw_bin}")
    if not bin_path.is_file():
        print(f"ERROR: Binary not found at {bin_path}")
        sys.exit(1)
    if not shutil.which("gdb"):
        print("ERROR: gdb not installed in current container. Call upgrade_sandbox(target_profile='ctf-rev-pwn') first.")
        sys.exit(1)

    use_pwn_env = params.get("use_pwn_env", True) is not False
    exec_bin, env_note = maybe_resolve_pwn_env(bin_path, use_pwn_env)
    if not os.access(exec_bin, os.X_OK):
        try:
            if not str(exec_bin).startswith("/work/.orig"):
                os.chmod(exec_bin, os.stat(exec_bin).st_mode | 0o111)
        except OSError:
            pass
        if not os.access(exec_bin, os.X_OK):
            pwn_tmp = Path("/tmp/_ctf_pwn")
            pwn_tmp.mkdir(parents=True, exist_ok=True)
            copied = pwn_tmp / exec_bin.name
            shutil.copy2(exec_bin, copied)
            os.chmod(copied, 0o755)
            exec_bin = copied
    default_to = 20 if str(params.get("action", "")) == "trace" else 12
    timeout_sec = max(3, min(int(params.get("timeout_sec", default_to)), 45))

    tmp_dir = Path(tempfile.mkdtemp(prefix="ctf_gdb_probe_"))
    try:
        stdin_path = tmp_dir / "stdin.bin"
        stdout_path = tmp_dir / "prog.out"
        cyclic_path = tmp_dir / "cyclic.bin"
        cfg_path = tmp_dir / "cfg.json"
        driver_path = tmp_dir / "driver.py"
        result_path = tmp_dir / "result.txt"

        prefix_bytes = b""
        if params.get("stdin_b64"):
            prefix_bytes = base64.b64decode(str(params["stdin_b64"]))
        elif params.get("stdin_text") is not None:
            prefix_bytes = str(params["stdin_text"]).encode("utf-8", errors="surrogateescape")
        elif params.get("stdin_file"):
            sf = Path(str(params["stdin_file"]))
            if not sf.is_file():
                print(f"ERROR: stdin_file not found: {sf}")
                sys.exit(1)
            prefix_bytes = sf.read_bytes()

        stdin_bytes = prefix_bytes
        has_cyclic = False
        if params.get("cyclic_len"):
            cyc = make_cyclic(int(params["cyclic_len"]))
            cyclic_path.write_bytes(cyc)
            has_cyclic = True
            if b"{{CYCLIC}}" in prefix_bytes:
                stdin_bytes = prefix_bytes.replace(b"{{CYCLIC}}", cyc)
            elif prefix_bytes:
                sep = b"" if prefix_bytes.endswith(b"\n") else b"\n"
                stdin_bytes = prefix_bytes + sep + cyc + b"\n"
            else:
                stdin_bytes = cyc + b"\n"

        stdin_path.write_bytes(stdin_bytes)

        prog_args = [str(a) for a in (params.get("args") or [])]
        def sh_quote(s: str) -> str:
            return "'" + s.replace("'", "'\\''") + "'"
        arg_tokens = [sh_quote(a) for a in prog_args]
        arg_tokens.extend(["<", sh_quote(str(stdin_path)), ">", sh_quote(str(stdout_path)), "2>&1"])
        run_args_str = " ".join(arg_tokens)

        inspect_cmds = [str(c) for c in (params.get("inspect_cmds") or [])][:10]
        trace_cmds = [str(c) for c in (params.get("trace_cmds") or [])][:6]
        breakpoints = [str(b) for b in (params.get("breakpoints") or [])][:8]
        env_map = params.get("env") if isinstance(params.get("env"), dict) else {}
        action_val = str(params.get("action", "crash_triage"))
        if action_val == "trace" and not breakpoints:
            print("ERROR: gdb_probe action='trace' requires at least one breakpoint in `breakpoints` (e.g. ['main'] or ['*+0x1234']).")
            sys.exit(1)
        default_max_hits = 100 if action_val == "trace" else 1
        max_hits_val = max(1, min(int(params.get("max_hits", default_max_hits)), 500))
        dedup_val = bool(params.get("dedup", action_val == "trace"))

        cfg = {
            "exec_binary": str(exec_bin),
            "orig_binary": str(bin_path),
            "action": action_val,
            "run_args_str": run_args_str,
            "breakpoints": breakpoints,
            "inspect_cmds": inspect_cmds,
            "trace_cmds": trace_cmds,
            "max_hits": max_hits_val,
            "log_return": bool(params.get("log_return", False)),
            "dedup": dedup_val,
            "timeout_sec": timeout_sec,
            "env": {str(k): str(v) for k, v in env_map.items()},
        }
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

        driver_code = (
            GDB_DRIVER_TEMPLATE
            .replace("__CFG_PATH__", json.dumps(str(cfg_path)))
            .replace("__CYCLIC_PATH__", json.dumps(str(cyclic_path) if has_cyclic else ""))
            .replace("__RESULT_PATH__", json.dumps(str(result_path)))
        )
        driver_path.write_text(driver_code, encoding="utf-8")

        cmd = [
            "gdb",
            "-nx",
            "-batch",
            "-q",
            "-ex", "set debuginfod enabled off",
            "-x", str(driver_path),
            str(exec_bin),
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            proc_stdout, proc_stderr = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.communicate(timeout=2)
            except Exception:
                pass
            print(f"ERROR: gdb_probe timed out after {timeout_sec}s (program likely blocked waiting for more stdin or infinite loop — send trailing newline/EOF, set a breakpoint, or shorten input).")
            if result_path.is_file():
                partial_res = result_path.read_text(encoding="utf-8", errors="replace").strip()
                if partial_res:
                    print(f"\n## Partial Flushed GDB Trace\n{partial_res[-4000:]}")
            if stdout_path.is_file():
                po = stdout_path.read_bytes()[-1000:].decode("utf-8", errors="replace").strip()
                if po:
                    print(f"\n## Partial Program Output\n{po}")
            sys.exit(1)

        out_parts: list[str] = []
        if env_note:
            out_parts.append(f"[{env_note}]")
        result_text = (
            result_path.read_text(encoding="utf-8", errors="replace").strip()
            if result_path.is_file()
            else ""
        )
        if result_text:
            out_parts.append(result_text)
        else:
            diag = ((proc_stdout or "") + "\n" + (proc_stderr or "")).strip()[-2000:]
            out_parts.append(f"ERROR: gdb_probe produced no structured result (rc={proc.returncode})\n{diag}")

        if stdout_path.is_file():
            raw_prog = stdout_path.read_bytes()
            if raw_prog:
                tail = raw_prog[-1500:].decode("utf-8", errors="replace")
                suffix = f" (showing last 1500/{len(raw_prog)} bytes)" if len(raw_prog) > 1500 else ""
                out_parts.append(f"\n## Program Stdout/Stderr{suffix}\n{tail}")

        print("\n".join(p for p in out_parts if p))
        if not result_text:
            sys.exit(1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
