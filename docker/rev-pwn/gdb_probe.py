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
import struct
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
safe_exec("set width 0")
safe_exec("set confirm off")
safe_exec("set debuginfod enabled off")
safe_exec("set disable-randomization off")
safe_exec("set print elements 200")
safe_exec("handle SIGALRM nostop noprint ignore")
safe_exec("handle SIGPIPE nostop noprint pass")
safe_exec("set follow-fork-mode parent")
if CFG.get("env"):
    for k, v in CFG["env"].items():
        safe_exec(f"set environment {k} = {v}")

run_args = CFG.get("run_args_str", "")
bps = CFG.get("breakpoints") or []
is_pie_bin = bool(CFG.get("is_pie", False))
skip_loader = bool(CFG.get("skip_loader", True))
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


def _snapshot_entry_arg_regs():
    arch, _ = detect_arch()
    if arch == "amd64":
        arg_regs = ("rdi", "rsi", "rdx", "rcx")
    elif arch == "arm64":
        arg_regs = ("x0", "x1", "x2", "x3")
    elif arch == "i386":
        esp = read_reg("esp")
        if esp is not None:
            raw = read_mem_safe(esp + 4, 16)
            if raw and len(raw) == 16:
                for idx, val in enumerate(struct.unpack("<4I", raw)):
                    safe_exec(f"set $__arg{idx} = 0x{val:x}")
        return
    else:
        return
    for idx, rn in enumerate(arg_regs):
        rv = read_reg(rn)
        if rv is not None:
            safe_exec(f"set $__arg{idx} = 0x{rv:x}")


def _get_loader_ranges(pid):
    if not pid:
        return []
    exec_path = os.path.realpath(CFG["exec_binary"])
    exec_base = os.path.basename(CFG["exec_binary"])
    regions, _ = parse_maps(pid, exec_base)
    out = []
    for s, e, p, path in regions:
        if "x" not in p or not path:
            continue
        base = os.path.basename(path)
        if path == CFG["exec_binary"] or path == exec_path or base == exec_base:
            continue
        if re.match(r"^ld(?:[-._][-\w.]*)?\.so\b", base) or "ld-linux" in base or "ld-musl" in base:
            out.append((s, e))
    return out


def _is_in_ranges(addr, ranges):
    for s, e in ranges:
        if s <= addr < e:
            return True
    return False


def _get_auxv_entry(pie_base=0):
    aux = safe_exec("info auxv")
    m = re.search(r"\bAT_ENTRY\b[^\n]*?(0x[0-9a-fA-F]+)", aux)
    if m:
        try:
            return int(m.group(1), 16)
        except Exception:
            pass
    info_f = safe_exec("info file")
    m2 = re.search(r"Entry point:\s*(0x[0-9a-fA-F]+)", info_f)
    if m2:
        try:
            val = int(m2.group(1), 16)
            if is_pie_bin and pie_base and val < 0x10000000 and pie_base >= 0x10000000:
                return pie_base + val
            return val
        except Exception:
            pass
    return 0


def _relocate_pie_va(val, pie_base, ptr_sz, allow_ghidra_base):
    if not (is_pie_bin and pie_base):
        return val
    # Support PIE binaries up to 256MB (64-bit) / 64MB (32-bit) without colliding with runtime pie_base
    if ptr_sz == 8 and pie_base >= 0x10000000 and val < 0x10000000:
        if allow_ghidra_base and val >= 0x100000:
            return pie_base + (val - 0x100000)
        return pie_base + val
    if ptr_sz == 4 and pie_base >= 0x04000000 and val < 0x04000000:
        if allow_ghidra_base and val >= 0x10000:
            return pie_base + (val - 0x10000)
        return pie_base + val
    if val < pie_base and val < 0x100000:
        return pie_base + val
    return val


def _resolve_bp_spec(raw_bp, pie_base, ptr_sz):
    b = str(raw_bp).strip()
    if not b:
        return "", None, None
    m_rel = re.match(r"^\*?\+(0x[0-9a-fA-F]+)$", b)
    if m_rel:
        if pie_base:
            addr = pie_base + int(m_rel.group(1), 16)
            return f"*0x{addr:x}", f"{b} -> *0x{addr:x}", addr
        return b, None, None
    m_gh = re.match(r"^(FUN|LAB|SUB|sub|loc)_([0-9a-fA-F]{4,16})$", b)
    if m_gh:
        prefix = m_gh.group(1)
        val = int(m_gh.group(2), 16)
        # Ghidra FUN_/LAB_/SUB_ default PIE base is 0x100000 (64-bit) / 0x10000 (32-bit); IDA sub_/loc_ uses base 0
        addr = _relocate_pie_va(val, pie_base, ptr_sz, allow_ghidra_base=(prefix in ("FUN", "LAB", "SUB")))
        return f"*0x{addr:x}", f"{b} -> *0x{addr:x}", addr
    m_hex = re.match(r"^0x([0-9a-fA-F]+)$", b)
    if m_hex:
        val = int(m_hex.group(1), 16)
        addr = _relocate_pie_va(val, pie_base, ptr_sz, allow_ghidra_base=True)
        return f"*0x{addr:x}", f"{b} -> *0x{addr:x}", addr
    m_star = re.match(r"^\*0x([0-9a-fA-F]+)$", b)
    if m_star:
        return b, None, int(m_star.group(1), 16)
    return b, None, None


_IFUNC_DYNSYM_CACHE = {}  # lib_path -> (dict[sym_name, set[int]], list[(p_off, p_vaddr, p_flags)])

def _parse_elf_ifuncs(lib_path):
    """Parse ELF32/ELF64 .dynsym for STT_GNU_IFUNC (st_type == 10) symbols via bounded seek reads (zero huge RAM spikes)."""
    if lib_path in _IFUNC_DYNSYM_CACHE:
        return _IFUNC_DYNSYM_CACHE[lib_path]
    res = {}
    load_segs = []
    try:
        file_sz = os.path.getsize(lib_path)
        if file_sz < 64:
            _IFUNC_DYNSYM_CACHE[lib_path] = (res, load_segs)
            return res, load_segs
        with open(lib_path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
                _IFUNC_DYNSYM_CACHE[lib_path] = (res, load_segs)
                return res, load_segs
            ei_class = hdr[4]
            endian = "<" if hdr[5] == 1 else ">"
            if ei_class == 2 and len(hdr) >= 64:
                e_phoff, e_shoff = struct.unpack_from(f"{endian}QQ", hdr, 32)
                e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", hdr, 54)
                if e_phentsize >= 56 and 0 < e_phnum <= 128 and e_phoff + e_phnum * e_phentsize <= file_sz:
                    f.seek(e_phoff)
                    ph_buf = f.read(e_phnum * e_phentsize)
                    for i in range(e_phnum):
                        off = i * e_phentsize
                        p_type, p_flags, p_offset, p_vaddr = struct.unpack_from(f"{endian}IIQQ", ph_buf, off)
                        if p_type == 1:
                            load_segs.append((p_offset, p_vaddr, p_flags))
                if e_shentsize >= 64 and 0 < e_shnum <= 4096 and e_shoff + e_shnum * e_shentsize <= file_sz:
                    f.seek(e_shoff)
                    sh_buf = f.read(e_shnum * e_shentsize)
                    shdrs = []
                    for i in range(e_shnum):
                        off = i * e_shentsize
                        sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                            f"{endian}IQQQQIIQQ", sh_buf, off + 4
                        )
                        shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
                    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in shdrs:
                        if sh_type == 11 and sh_entsize >= 24 and 0 < sh_size <= 8 * 1024 * 1024 and 0 <= sh_link < len(shdrs):
                            _, str_off, str_sz, _, _ = shdrs[sh_link]
                            if str_sz <= 0 or str_sz > 8 * 1024 * 1024 or str_off + str_sz > file_sz or sh_offset + sh_size > file_sz:
                                continue
                            f.seek(str_off)
                            strtab = f.read(str_sz)
                            f.seek(sh_offset)
                            sym_buf = f.read(sh_size)
                            count = sh_size // sh_entsize
                            for j in range(count):
                                soff = j * sh_entsize
                                st_name, st_info, _other, st_shndx, st_value, _sz = struct.unpack_from(f"{endian}IBBHQQ", sym_buf, soff)
                                if (st_info & 0xF) == 10 and st_shndx != 0 and st_value:
                                    end_z = strtab.find(b"\x00", st_name)
                                    if end_z > st_name:
                                        name = strtab[st_name:end_z].decode("ascii", errors="ignore")
                                        if name:
                                            res.setdefault(name, set()).add(st_value)
            elif ei_class == 1:
                e_phoff, e_shoff = struct.unpack_from(f"{endian}II", hdr, 28)
                e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(f"{endian}HHHH", hdr, 42)
                if e_phentsize >= 32 and 0 < e_phnum <= 128 and e_phoff + e_phnum * e_phentsize <= file_sz:
                    f.seek(e_phoff)
                    ph_buf = f.read(e_phnum * e_phentsize)
                    for i in range(e_phnum):
                        off = i * e_phentsize
                        p_type, p_offset, p_vaddr, _paddr, _fsz, _msz, p_flags = struct.unpack_from(f"{endian}IIIIIII", ph_buf, off)
                        if p_type == 1:
                            load_segs.append((p_offset, p_vaddr, p_flags))
                if e_shentsize >= 40 and 0 < e_shnum <= 4096 and e_shoff + e_shnum * e_shentsize <= file_sz:
                    f.seek(e_shoff)
                    sh_buf = f.read(e_shnum * e_shentsize)
                    shdrs = []
                    for i in range(e_shnum):
                        off = i * e_shentsize
                        sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = struct.unpack_from(
                            f"{endian}IIIIIIIII", sh_buf, off + 4
                        )
                        shdrs.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
                    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in shdrs:
                        if sh_type == 11 and sh_entsize >= 16 and 0 < sh_size <= 8 * 1024 * 1024 and 0 <= sh_link < len(shdrs):
                            _, str_off, str_sz, _, _ = shdrs[sh_link]
                            if str_sz <= 0 or str_sz > 8 * 1024 * 1024 or str_off + str_sz > file_sz or sh_offset + sh_size > file_sz:
                                continue
                            f.seek(str_off)
                            strtab = f.read(str_sz)
                            f.seek(sh_offset)
                            sym_buf = f.read(sh_size)
                            count = sh_size // sh_entsize
                            for j in range(count):
                                soff = j * sh_entsize
                                st_name, st_value, _sz, st_info, _other, st_shndx = struct.unpack_from(f"{endian}IIIBBH", sym_buf, soff)
                                if (st_info & 0xF) == 10 and st_shndx != 0 and st_value:
                                    end_z = strtab.find(b"\x00", st_name)
                                    if end_z > st_name:
                                        name = strtab[st_name:end_z].decode("ascii", errors="ignore")
                                        if name:
                                            res.setdefault(name, set()).add(st_value)
    except Exception:
        pass
    _IFUNC_DYNSYM_CACHE[lib_path] = (res, load_segs)
    return res, load_segs

def _find_dynsym_ifunc_addrs(sym_name, pid):
    """Return set of runtime GNU IFUNC resolver addresses for `sym_name` across mapped .so libraries."""
    out = set()
    if not pid or not sym_name:
        return out
    try:
        page_mask = ~(os.sysconf("SC_PAGE_SIZE") - 1)
    except Exception:
        page_mask = ~0xFFF
    maps_by_path = {}
    try:
        with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.match(r"^([0-9a-fA-F]+)-[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]+)\s+\S+\s+\d+\s+(/.*\.so(?:\.[\d.]+)?)$", line.strip())
                if not m:
                    continue
                lo, perms, foff, path = int(m.group(1), 16), m.group(2), int(m.group(3), 16), m.group(4).strip()
                maps_by_path.setdefault(path, []).append((lo, perms, foff))
    except OSError:
        return out
    ordered_paths = sorted(maps_by_path.keys(), key=lambda p: (0 if "libc" in os.path.basename(p) else 1, p))
    for path in ordered_paths[:16]:
        if not os.path.isfile(path):
            continue
        ifuncs, load_segs = _parse_elf_ifuncs(path)
        st_vals = ifuncs.get(sym_name)
        if not st_vals:
            continue
        load_bias = None
        segs = maps_by_path[path]
        # Prefer exact permission+offset PT_LOAD match (handles multi-segment pages and 64KB ARM64 pages)
        for lo, perms, foff in segs:
            for p_off, p_vaddr, pf in load_segs:
                if foff == (p_off & page_mask) and ("x" in perms) == bool(pf & 1) and ("w" in perms) == bool(pf & 2):
                    load_bias = lo - (p_vaddr & page_mask)
                    break
            if load_bias is not None:
                break
        if load_bias is None:
            for lo, perms, foff in segs:
                for p_off, p_vaddr, _pf in load_segs:
                    if foff == (p_off & page_mask):
                        load_bias = lo - (p_vaddr & page_mask)
                        break
                if load_bias is not None:
                    break
        if load_bias is None and segs:
            load_bias = segs[0][0] - segs[0][2]
        if load_bias is not None:
            for st_val in st_vals:
                if load_bias + st_val > 0x1000:
                    out.add(load_bias + st_val)
    return out


def _collect_bp_addrs(bp_out, bp_num):
    """Extract all bound addresses from `b` output AND `info breakpoint <num>` for multi-location breakpoints."""
    addrs = set()
    for am in re.finditer(r"\bat\s+(0x[0-9a-fA-F]+)", bp_out):
        try:
            addrs.add(int(am.group(1), 16))
        except Exception:
            pass
    if bp_num and ("locations)" in bp_out or not addrs):
        ib = safe_exec(f"info breakpoint {bp_num}")
        for am in re.finditer(r"\b(0x[0-9a-fA-F]{4,16})\b", ib):
            try:
                val = int(am.group(1), 16)
                if val > 0x1000:
                    addrs.add(val)
            except Exception:
                pass
    return addrs


def _install_breakpoints(raw_bps, pie_base, bp_cond=""):
    _, ptr_sz = detect_arch()
    bound = 0
    errors = []
    notes = []
    bound_addrs = set()
    ifunc_resolvers = {}  # addr -> (spec, bp_num, plt_bp_num_or_None)
    cur_pid = get_pid()
    for bp in raw_bps[:8]:
        spec, note, resolved_addr = _resolve_bp_spec(bp, pie_base, ptr_sz)
        if not spec:
            continue
        is_bare_sym = resolved_addr is None and not spec.startswith("*") and "@" not in spec
        resolver_addrs = set()
        if is_bare_sym:
            info_addr = safe_exec(f"info address {spec}").strip()
            if "indirect function" in info_addr.lower():
                m_ra = re.search(r"\bat\s+(0x[0-9a-fA-F]+)", info_addr)
                if m_ra:
                    try:
                        resolver_addrs.add(int(m_ra.group(1), 16))
                    except Exception:
                        pass
            if cur_pid:
                resolver_addrs.update(_find_dynsym_ifunc_addrs(spec, cur_pid))
        out = safe_exec(f"b {spec}").strip()
        if "Breakpoint " in out and "<gdb error:" not in out:
            bound += 1
            if note:
                notes.append(note)
            if resolved_addr is not None:
                bound_addrs.add(resolved_addr)
            bp_m = re.search(r"Breakpoint\s+(\d+)", out)
            bp_num = bp_m.group(1) if bp_m else None
            bp_locs = _collect_bp_addrs(out, bp_num)
            bound_addrs.update(bp_locs)
            matched_resolvers = [a for a in bp_locs if a in resolver_addrs] if bp_num else []
            if matched_resolvers and bp_num:
                plt_bp_num = None
                plt_out = safe_exec(f"b {spec}@plt").strip()
                if "Breakpoint " in plt_out and "<gdb error:" not in plt_out:
                    plt_m = re.search(r"Breakpoint\s+(\d+)", plt_out)
                    plt_bp_num = plt_m.group(1) if plt_m else None
                    if bp_cond and plt_bp_num:
                        pc_out = safe_exec(f"condition {plt_bp_num} {bp_cond}").strip()
                        if "<gdb error:" in pc_out:
                            notes.append(f"bp_cond '{bp_cond}' failed on {spec}@plt: {pc_out[:90]}")
                    notes.append(f"{spec} (GNU IFUNC) -> also bound {spec}@plt")
                    bound_addrs.update(_collect_bp_addrs(plt_out, plt_bp_num))
                for ra in matched_resolvers:
                    ifunc_resolvers[ra] = (spec, bp_num, plt_bp_num)
            elif bp_cond and bp_num:
                cond_out = safe_exec(f"condition {bp_num} {bp_cond}").strip()
                if "<gdb error:" in cond_out:
                    notes.append(f"bp_cond '{bp_cond}' failed on bp#{bp_num}: {cond_out[:90]}")
        else:
            compact_err = " ".join(ln.strip() for ln in out.splitlines()[:2])[:180]
            errors.append(f"{bp} ({spec}): {compact_err or 'failed to bind'}")
    return bound, notes, errors, bound_addrs, ifunc_resolvers


def _handle_ifunc_handoff(pc_val, ifunc_resolvers, bp_cond=""):
    """When stopped at a glibc GNU IFUNC resolver, step to caller return, bind the real resolved target
    address in $rax/$x0, delete both the resolver and any temporary @plt breakpoint, and return
    (handled, next_stop_output, resolved_bp_num_or_None)."""
    if not ifunc_resolvers or pc_val not in ifunc_resolvers:
        return False, None, None
    spec_if, bp_num_if, plt_bp_num_if = ifunc_resolvers.pop(pc_val)
    # Remove any sibling versioned resolver entries pointing to the same bp_num_if
    for k_ra in [k for k, v in ifunc_resolvers.items() if v[1] == bp_num_if]:
        ifunc_resolvers.pop(k_ra, None)
    ret_addr_if = _read_caller_ret_addr()
    safe_exec(f"delete {bp_num_if}")
    new_bp_num = None
    if ret_addr_if and ret_addr_if > 0x1000:
        tb_if = safe_exec(f"tbreak *0x{ret_addr_if:x}")
        if "Temporary breakpoint" in tb_if and "<gdb error:" not in tb_if:
            stop_if = safe_exec("continue")
            if get_pid() and _read_pc()[1] == ret_addr_if:
                arch_if, _ = detect_arch()
                rreg = "rax" if arch_if == "amd64" else ("eax" if arch_if == "i386" else "x0")
                real_target = read_reg(rreg)
                if real_target and real_target > 0x1000:
                    b_real = safe_exec(f"b *0x{real_target:x}").strip()
                    if "Breakpoint " in b_real and "<gdb error:" not in b_real:
                        rm = re.search(r"Breakpoint\s+(\d+)", b_real)
                        new_bp_num = rm.group(1) if rm else None
                        if bp_cond and new_bp_num:
                            rc_out = safe_exec(f"condition {new_bp_num} {bp_cond}").strip()
                            if "<gdb error:" in rc_out:
                                log(f"[BP WARNING] bp_cond '{bp_cond}' failed on IFUNC target *0x{real_target:x}: {rc_out[:90]}")
                        if plt_bp_num_if:
                            safe_exec(f"delete {plt_bp_num_if}")
                        log(f"[BP IFUNC RESOLVED] {spec_if} -> *0x{real_target:x}")
            elif not get_pid():
                return True, stop_if, new_bp_num
    nxt = safe_exec("continue") if get_pid() else ""
    return True, nxt, new_bp_num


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
        # Safe `const char*` fallback when tracing mixed `std::string*` and `const char*` comparators:
        # if `x/s *(char**)$reg` fails with Cannot access memory, retry `x/s $reg` once!
        if "Cannot access memory" in out or "<gdb error:" in out:
            m_deref = re.match(r"^x/s\s+\*\(\s*char\s*\*\*\s*\)\s*(\$[a-zA-Z0-9_]+)$", tc)
            if m_deref:
                fb = safe_exec(f"x/s {m_deref.group(1)}").strip()
                if fb and "Cannot access memory" not in fb and "<gdb error:" not in fb:
                    compact_fb = " ".join(ln.strip() for ln in fb.splitlines()[:2])[:220]
                    parts.append(f"{tc} => (cstr) {compact_fb}")
                    continue
        if out:
            compact = " ".join(ln.strip() for ln in out.splitlines()[:2])[:220]
            # Auto-deref C++ `std::string*` when `x/s $reg` prints non-printable pointer bytes
            # whose first pointer word `*(char**)$reg` points to a readable printable ASCII string!
            m_bare = re.match(r"^x/s\s+(\$[a-zA-Z0-9_]+)$", tc)
            if m_bare and ("Cannot access memory" not in out) and ("<gdb error:" not in out):
                m_q = re.search(r'"((?:[^"\\]|\\.)*)"', compact)
                if m_q is not None:
                    q_str = m_q.group(1)
                    looks_ptr_bytes = (not q_str) or bool(re.search(r"\\[0-7]{3}|\\x[0-9a-fA-F]{2}|\\[rntabfv]", q_str))
                    if looks_ptr_bytes:
                        dr = safe_exec(f"x/s *(char**){m_bare.group(1)}").strip()
                        if dr and "Cannot access memory" not in dr and "<gdb error:" not in dr:
                            # Extract quoted string BEFORE truncating so long >165-char C++ std::string*
                            # values are never silently dropped when the closing quote falls past col 180!
                            dr_one = " ".join(ln.strip() for ln in dr.splitlines()[:2])
                            m_dq = re.search(r'"((?:[^"\\]|\\.)*)(?:"|$)', dr_one)
                            dq = (m_dq.group(1) if m_dq else "")[:180]
                            if len(dq) >= 2 and not re.search(r"\\[0-7]{3}|\\x[0-9a-fA-F]{2}", dq):
                                printable = sum(1 for ch in dq if 32 <= ord(ch) <= 126)
                                if printable * 5 >= len(dq) * 4:
                                    compact_dr = dr_one[:180]
                                    compact = f"{compact} [std::string* -> {compact_dr}]"
            parts.append(f"{tc} => {compact}")
    return parts


def _normalize_dedup_key(rec):
    # Strip incrementing GDB value-history counters (`$1 = `, `$42 = `), dynamic heap pointers,
    # and raw pointer-byte prefixes before auto-dereferenced `[std::string* -> ...]` so identical hits collapse cleanly!
    k = re.sub(r"\$\d+\s*=\s*", "$N = ", rec)
    k = re.sub(r"0x[0-9a-fA-F]+(?::\s*|\s+)\"", "<ptr>: \"", k)
    k = re.sub(r'<ptr>: "(?:[^"\\]|\\.)*"\s*(\[std::string\* ->)', r'\1', k)
    return k


def _run_trace_loop(first_stop_out, loader_ranges, ifunc_resolvers=None, bp_cond=""):
    ifunc_resolvers = dict(ifunc_resolvers or {})
    trace_cmds = [str(c).strip() for c in (CFG.get("trace_cmds") or CFG.get("inspect_cmds") or []) if str(c).strip()][:6]
    ret_cmds = [str(c).strip() for c in (CFG.get("ret_cmds") or []) if str(c).strip()][:4]
    log_return = bool(CFG.get("log_return", False)) or bool(ret_cmds)
    dedup = bool(CFG.get("dedup", CFG.get("action") == "trace"))
    ignore_hits = max(0, min(int(CFG.get("ignore_hits", 0)), 5000))
    soft_deadline = SCRIPT_START + max(2.0, float(CFG.get("timeout_sec", 20)) - 2.0)
    # Under dedup=True, `max_hits` caps UNIQUE records (with a generous raw-hit safety cap bounded by soft_deadline)
    # so tight interpreter/init loops never starve post-input comparison hits!
    max_raw_hits = min(20000, max(max_hits * 25, 5000)) if dedup else max_hits

    header = f"=== GDB TRACE (bps={bps[:8]}, max_hits={max_hits}, dedup={dedup}, log_return={log_return}, skip_loader={skip_loader}{f', ignore_hits={ignore_hits}' if ignore_hits else ''}{f', bp_cond={bp_cond}' if bp_cond else ''}) ==="
    log(header)
    _flush_line(header)

    hits = 0
    ignored_so_far = 0
    loader_skips = 0
    unique_records = []
    dedup_counts = {}
    dedup_display = {}
    dedup_order = []
    stop_reason = "completed"
    cur_stop = first_stop_out

    while (len(dedup_order) < max_hits and hits < max_raw_hits) if dedup else (hits < max_hits):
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

        pc_name, pc_val = _read_pc()
        if skip_loader and loader_ranges and _is_in_ranges(pc_val, loader_ranges) and loader_skips < 250:
            loader_skips += 1
            cur_stop = safe_exec("continue")
            continue

        # Automatic GNU IFUNC resolver handoff
        handled_if, nxt_if, _ = _handle_ifunc_handoff(pc_val, ifunc_resolvers, bp_cond)
        if handled_if:
            cur_stop = nxt_if or ""
            continue

        if ignored_so_far < ignore_hits:
            ignored_so_far += 1
            cur_stop = safe_exec("continue")
            continue

        hits += 1
        sym_out = safe_exec(f"info symbol 0x{pc_val:x}").strip().splitlines()
        sym_str = sym_out[0][:60] if sym_out and "No symbol matches" not in sym_out[0] else ""
        cmd_parts = _eval_trace_cmds(trace_cmds)

        ret_part = ""
        ret_cmd_parts = []
        already_advanced_stop = None
        if log_return and time.monotonic() < soft_deadline:
            if ret_cmds:
                _snapshot_entry_arg_regs()
            ret_addr = _read_caller_ret_addr()
            if ret_addr and ret_addr > 0x1000:
                tb_out = safe_exec(f"tbreak *0x{ret_addr:x}")
                tb_m = re.search(r"Temporary breakpoint\s+(\d+)", tb_out)
                if not tb_m or "<gdb error:" in tb_out:
                    ret_part = "tbreak_err"
                else:
                    tb_num = tb_m.group(1)
                    ret_stop = safe_exec("continue")
                    while (
                        get_pid()
                        and not ("Program received signal SIG" in ret_stop and "SIGTRAP" not in ret_stop)
                        and skip_loader
                        and loader_ranges
                        and _is_in_ranges(_read_pc()[1], loader_ranges)
                        and loader_skips < 250
                        and time.monotonic() < soft_deadline
                    ):
                        loader_skips += 1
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
                            if ret_cmds:
                                ret_cmd_parts = _eval_trace_cmds(ret_cmds)
                        else:
                            # Stopped at a nested/recursive user breakpoint before reaching caller return address:
                            # remove stale temporary return breakpoint and process this stop on the next loop iteration!
                            safe_exec(f"delete {tb_num}")
                            ret_part = "nested_bp"
                            already_advanced_stop = ret_stop

        loc = f"0x{pc_val:x}" + (f" ({sym_str})" if sym_str else "")
        body = " | ".join(
            p for p in [*cmd_parts, (f"ret:{ret_part}" if ret_part else ""), *ret_cmd_parts] if p
        )
        rec = f"{loc}" + (f" :: {body}" if body else "")

        if dedup:
            dkey = _normalize_dedup_key(rec)
            if dkey not in dedup_counts:
                dedup_counts[dkey] = 1
                dedup_display[dkey] = rec
                dedup_order.append(dkey)
                _flush_line(f"#{hits} {rec}")
            else:
                dedup_counts[dkey] += 1
        else:
            unique_records.append(f"#{hits} {rec}")
            _flush_line(f"#{hits} {rec}")

        if not get_pid():
            stop_reason = "exited"
            break
        hit_cap_reached = (len(dedup_order) >= max_hits or hits >= max_raw_hits) if dedup else (hits >= max_hits)
        if hit_cap_reached or time.monotonic() >= soft_deadline:
            if time.monotonic() >= soft_deadline and not hit_cap_reached:
                stop_reason = "soft_deadline"
            elif dedup and hits >= max_raw_hits and len(dedup_order) < max_hits:
                stop_reason = f"max_raw_hits({max_raw_hits})"
            break
        if already_advanced_stop is not None:
            cur_stop = already_advanced_stop
        else:
            cur_stop = safe_exec("continue")

    if dedup:
        for idx, dkey in enumerate(dedup_order[:250], 1):
            cnt = dedup_counts[dkey]
            rec = dedup_display[dkey]
            prefix = f"[x{cnt}] " if cnt > 1 else ""
            log(f"{idx}. {prefix}{rec}")
    else:
        for line in unique_records[:250]:
            log(line)

    extra_notes = []
    if ignored_so_far > 0:
        extra_notes.append(f"ignored {ignored_so_far} initial hits")
    if loader_skips > 0:
        extra_notes.append(f"skipped {loader_skips} ld.so hits")
    skip_note = (", " + ", ".join(extra_notes)) if extra_notes else ""
    if stop_reason == "soft_deadline":
        footer = f"=== TRACE STOPPED AT SOFT DEADLINE (captured {hits} raw hits, {len(dedup_order) if dedup else len(unique_records)} unique{skip_note}) ==="
    else:
        footer = f"=== TRACE END ({stop_reason}; captured {hits} raw hits, {len(dedup_order) if dedup else len(unique_records)} unique{skip_note}) ==="
    log(footer)
    _flush_line(footer)


bp_bind_failed_all = False
loader_ranges = []
stop_out = ""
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
elif bps:
    # Start stopped at loader entry (`starti`), optionally advance past ld.so startup to the main binary's
    # AT_ENTRY (so libc/libstdc++ are mapped & ld.so startup calls like memcmp/strcmp are skipped in ~5ms),
    # then resolve & bind all breakpoints (including PIE +0x..., Ghidra FUN_<hex>, and bare 0x...) with
    # explicit error reporting!
    start_out = safe_exec(f"starti {run_args}".strip())
    pid0 = get_pid()
    if not pid0:
        stop_out = start_out
    else:
        _, bases0 = parse_maps(pid0, os.path.basename(CFG["exec_binary"]))
        pie_base = bases0.get("pie", 0)
        entry_addr = _get_auxv_entry(pie_base)
        start_after_bp = str(CFG.get("start_after_bp") or "").strip()
        wants_entry_bp = any(str(b).strip() in ("_start", "entry") for b in bps) and not start_after_bp
        startup_aborted = False
        if skip_loader and not wants_entry_bp:
            _, cur_pc0 = _read_pc()
            if entry_addr and entry_addr > 0x1000 and cur_pc0 != entry_addr:
                tb_e = safe_exec(f"tbreak *0x{entry_addr:x}")
                tb_em = re.search(r"Temporary breakpoint\s+(\d+)", tb_e)
                if tb_em and "<gdb error:" not in tb_e:
                    entry_stop = safe_exec("continue")
                    if not get_pid():
                        stop_out = entry_stop
                        startup_aborted = True
                    elif "Program received signal SIG" in entry_stop and "SIGTRAP" not in entry_stop:
                        safe_exec(f"delete {tb_em.group(1)}")
                        stop_out = entry_stop
                        startup_aborted = True
        if not startup_aborted:
            pid0 = get_pid()
            if pid0:
                _, bases0 = parse_maps(pid0, os.path.basename(CFG["exec_binary"]))
                pie_base = bases0.get("pie", pie_base)
                if skip_loader:
                    loader_ranges = _get_loader_ranges(pid0)
            trigger_aborted = False
            start_after_fired = False
            start_after_hits = max(1, min(int(CFG.get("start_after_hits", 1) or 1), 5000))
            start_after_cond = str(CFG.get("start_after_cond") or "").strip()
            bp_cond = str(CFG.get("bp_cond") or "").strip()
            start_after_bind_failed = False
            if start_after_bp and pid0:
                _, ptr_sz_t = detect_arch()
                trig_spec, trig_note, trig_res_addr = _resolve_bp_spec(start_after_bp, pie_base, ptr_sz_t)
                b_trig = safe_exec(f"b {trig_spec}").strip()
                b_tm = re.search(r"Breakpoint\s+(\d+)", b_trig)
                if (not b_tm or "<gdb error:" in b_trig) and trig_res_addr is None and not trig_spec.startswith("*") and "@" not in trig_spec:
                    # Try @plt fallback for stripped C/C++ imports before failing fast
                    b_plt = safe_exec(f"b {trig_spec}@plt").strip()
                    b_pm = re.search(r"Breakpoint\s+(\d+)", b_plt)
                    if b_pm and "<gdb error:" not in b_plt:
                        b_trig, b_tm = b_plt, b_pm
                        trig_spec = f"{trig_spec}@plt"
                if not b_tm or "<gdb error:" in b_trig:
                    tail_sym = trig_spec.rsplit("::", 1)[-1].split("@", 1)[0]
                    sugg = []
                    if tail_sym and len(tail_sym) >= 2:
                        esc = re.sub(r"[^A-Za-z0-9_]", "", tail_sym)
                        if len(esc) >= 2:
                            fn_out = safe_exec(f"info functions {esc}").splitlines()
                            for fln in fn_out:
                                fln_s = fln.strip()
                                if fln_s.startswith("0x") and len(sugg) < 5:
                                    sugg.append(fln_s[:90])
                    sugg_s = (" Matching symbols: " + " | ".join(sugg)) if sugg else ""
                    log(
                        f"[START_AFTER_BP ERROR] Failed to bind trigger '{start_after_bp}' ({trig_spec}): {b_trig[:140]}.{sugg_s} "
                        f"Tip: pass an exact VA '*0x...' from ghidra_decompile overview `I/O sites [@0x...]` or an exported symbol."
                    )
                    start_after_bind_failed = True
                    trigger_aborted = True
                else:
                    trig_bp_num = b_tm.group(1)
                    trig_addrs = _collect_bp_addrs(b_trig, trig_bp_num)
                    if trig_res_addr is not None:
                        trig_addrs.add(trig_res_addr)
                    # Detect GNU IFUNC resolvers BEFORE applying `start_after_cond` so we don't attach
                    # a user-argument condition onto the ld.so resolver (where $rdi is CPUID/hwcap)!
                    trig_ifunc = {}
                    if trig_res_addr is None and not trig_spec.startswith("*") and "@" not in trig_spec:
                        trig_res_set = set()
                        ia_t = safe_exec(f"info address {trig_spec}").strip()
                        if "indirect function" in ia_t.lower():
                            m_rat = re.search(r"\bat\s+(0x[0-9a-fA-F]+)", ia_t)
                            if m_rat:
                                try:
                                    trig_res_set.add(int(m_rat.group(1), 16))
                                except Exception:
                                    pass
                        if pid0:
                            trig_res_set.update(_find_dynsym_ifunc_addrs(trig_spec, pid0))
                        for rat_val in trig_res_set:
                            if rat_val in trig_addrs:
                                trig_ifunc[rat_val] = (trig_spec, trig_bp_num, None)
                    if start_after_cond and not trig_ifunc:
                        cond_out = safe_exec(f"condition {trig_bp_num} {start_after_cond}").strip()
                        if "<gdb error:" in cond_out:
                            log(f"[START_AFTER_BP WARNING] Condition '{start_after_cond}' failed: {cond_out[:120]}")
                    if trig_note:
                        log(f"[START_AFTER_BP RESOLVED] {trig_note}")
                    _, cur_pc_pre = _read_pc()
                    trig_deadline = SCRIPT_START + max(2.0, float(CFG.get("timeout_sec", 20)) - 2.0)

                    def _caller_note():
                        c_ret = _read_caller_ret_addr()
                        if not c_ret:
                            return ""
                        csym = safe_exec(f"info symbol 0x{c_ret:x}").strip().splitlines()
                        cs_s = csym[0][:50] if csym and "No symbol matches" not in csym[0] else ""
                        return f" (caller=0x{c_ret:x}{f' {cs_s}' if cs_s else ''})"

                    trig_hits_seen = 0
                    if (
                        start_after_hits == 1
                        and not start_after_cond
                        and not trig_ifunc
                        and cur_pc_pre
                        and (cur_pc_pre in trig_addrs or (start_after_bp in ("_start", "entry") and entry_addr and cur_pc_pre == entry_addr))
                    ):
                        safe_exec(f"delete {trig_bp_num}")
                        start_after_fired = True
                        log(f"[START_AFTER_BP] Trigger '{start_after_bp}' hit #1 at 0x{cur_pc_pre:x}{_caller_note()}; arming trace breakpoints now.")
                    else:
                        # When `skip_loader` is active and multi-location or `start_after_hits <= 50` or IFUNC,
                        # count non-loader hits in Python so `ld.so` / resolver hits NEVER decrement GDB's `ignore`!
                        has_loader_loc = bool(loader_ranges and any(_is_in_ranges(a, loader_ranges) for a in trig_addrs))
                        use_py_hit_count = (
                            start_after_hits > 1
                            and (
                                bool(trig_ifunc)
                                or (
                                    skip_loader
                                    and bool(loader_ranges)
                                    and (has_loader_loc or "locations)" in b_trig or start_after_hits <= 50)
                                )
                            )
                        )
                        if start_after_hits > 1 and not use_py_hit_count:
                            safe_exec(f"ignore {trig_bp_num} {start_after_hits - 1}")
                        trig_stop = safe_exec("continue")
                        trig_skips = 0
                        py_valid_hits = 0
                        while (
                            get_pid()
                            and not ("Program received signal SIG" in trig_stop and "SIGTRAP" not in trig_stop)
                            and time.monotonic() < trig_deadline
                        ):
                            _, t_pc = _read_pc()
                            h_if, nxt_t, resolved_trig_bp = _handle_ifunc_handoff(t_pc, trig_ifunc, start_after_cond)
                            if h_if:
                                if resolved_trig_bp:
                                    trig_bp_num = resolved_trig_bp
                                trig_stop = nxt_t or ""
                                continue
                            if skip_loader and loader_ranges and _is_in_ranges(t_pc, loader_ranges) and trig_skips < 250:
                                trig_skips += 1
                                trig_stop = safe_exec("continue")
                                continue
                            if use_py_hit_count:
                                py_valid_hits += 1
                                if py_valid_hits < start_after_hits:
                                    trig_stop = safe_exec("continue")
                                    continue
                            break
                        safe_exec(f"delete {trig_bp_num}")
                        if not get_pid():
                            log(f"[START_AFTER_BP] Process exited before trigger '{start_after_bp}' (hit #{start_after_hits}) was reached.")
                            stop_out = trig_stop
                            trigger_aborted = True
                        elif "Program received signal SIG" in trig_stop and "SIGTRAP" not in trig_stop:
                            stop_out = trig_stop
                            trigger_aborted = True
                        elif time.monotonic() >= trig_deadline:
                            log(f"[START_AFTER_BP WARNING] Soft deadline reached before trigger '{start_after_bp}' hit outside ld.so (skipped {trig_skips} ld.so hits).")
                            stop_out = trig_stop
                            trigger_aborted = True
                        elif skip_loader and loader_ranges and _is_in_ranges(_read_pc()[1], loader_ranges):
                            log(f"[START_AFTER_BP WARNING] Exceeded {trig_skips} ld.so skips on trigger '{start_after_bp}'; arming trace breakpoints now.")
                            start_after_fired = True
                        else:
                            _, trig_pc = _read_pc()
                            start_after_fired = True
                            trig_hits_seen = start_after_hits
                            log(f"[START_AFTER_BP] Trigger '{start_after_bp}' hit #{trig_hits_seen} at 0x{trig_pc:x}{_caller_note()}; arming trace breakpoints now.")
            if not trigger_aborted:
                bound_cnt, bp_notes, bp_errors, bound_addrs, ifunc_resolvers = _install_breakpoints(bps, pie_base, bp_cond)
                for note in bp_notes:
                    log(f"[BP RESOLVED] {note}")
                for err in bp_errors:
                    log(f"[BP WARNING] {err}")
                if bound_cnt == 0:
                    bp_bind_failed_all = True
                    log(f"[BREAKPOINT ERROR] 0/{len(bps)} breakpoints bound. Use valid symbol names (e.g. 'main', 'memcmp'), absolute '*0x<va>', PIE-relative '*+0x<off>', or Ghidra 'FUN_<hex>'.")
                else:
                    _, cur_pc_post = _read_pc()
                    # If a user breakpoint sits directly on the current $pc (e.g. static `_start` or `FUN_<entry>`
                    # after `tbreak *AT_ENTRY`) AND we did NOT just fire `start_after_bp`, report this hit immediately
                    # instead of stepping past it with `continue`!
                    if not start_after_fired and cur_pc_post and (cur_pc_post in bound_addrs or (wants_entry_bp and entry_addr and cur_pc_post == entry_addr)):
                        stop_out = f"Breakpoint 1, 0x{cur_pc_post:x}"
                    else:
                        stop_out = safe_exec("continue")
                    if not is_trace_mode:
                        nt_deadline = SCRIPT_START + max(2.0, float(CFG.get("timeout_sec", 20)) - 2.0)
                        nt_ignore = max(0, min(int(CFG.get("ignore_hits", 0) or 0), 5000))
                        nt_ignored = 0
                        non_trace_skips = 0
                        while (
                            get_pid()
                            and not ("Program received signal SIG" in stop_out and "SIGTRAP" not in stop_out)
                            and time.monotonic() < nt_deadline
                        ):
                            _, nt_pc = _read_pc()
                            h_nt_if, nxt_nt_if, _ = _handle_ifunc_handoff(nt_pc, ifunc_resolvers, bp_cond)
                            if h_nt_if:
                                stop_out = nxt_nt_if or ""
                                continue
                            if skip_loader and loader_ranges and _is_in_ranges(nt_pc, loader_ranges) and non_trace_skips < 250:
                                non_trace_skips += 1
                                stop_out = safe_exec("continue")
                                continue
                            if nt_ignored < nt_ignore:
                                nt_ignored += 1
                                stop_out = safe_exec("continue")
                                continue
                            break
else:
    stop_out = safe_exec(f"run {run_args}".strip())

if bp_bind_failed_all or locals().get("start_after_bind_failed"):
    pass
elif is_trace_mode:
    _run_trace_loop(stop_out, loader_ranges, locals().get("ifunc_resolvers"), str(CFG.get("bp_cond") or "").strip())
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
        ret_cmds = [str(c) for c in (params.get("ret_cmds") or [])][:4]
        breakpoints = [str(b) for b in (params.get("breakpoints") or [])][:8]
        env_map = params.get("env") if isinstance(params.get("env"), dict) else {}
        action_val = str(params.get("action", "crash_triage"))
        if action_val == "trace" and not breakpoints:
            print("ERROR: gdb_probe action='trace' requires at least one breakpoint in `breakpoints` (e.g. ['main'] or ['*+0x1234']).")
            sys.exit(1)
        default_max_hits = 100 if action_val == "trace" else 1
        max_hits_val = max(1, min(int(params.get("max_hits") or default_max_hits), 500))
        dedup_val = bool(params.get("dedup", action_val == "trace"))
        skip_loader_val = params.get("skip_loader", True) is not False

        is_pie_bin = False
        try:
            with open(exec_bin, "rb") as ef:
                hdr = ef.read(20)
            if len(hdr) >= 18 and hdr[:4] == b"\x7fELF":
                endian = "<" if hdr[5] == 1 else ">"
                e_type = struct.unpack(f"{endian}H", hdr[16:18])[0]
                is_pie_bin = e_type == 3
        except Exception:
            pass

        cfg = {
            "exec_binary": str(exec_bin),
            "orig_binary": str(bin_path),
            "is_pie": is_pie_bin,
            "action": action_val,
            "run_args_str": run_args_str,
            "breakpoints": breakpoints,
            "inspect_cmds": inspect_cmds,
            "trace_cmds": trace_cmds,
            "ret_cmds": ret_cmds,
            "max_hits": max_hits_val,
            "ignore_hits": max(0, min(int(params.get("ignore_hits") or 0), 5000)),
            "start_after_bp": str(params.get("start_after_bp") or "").strip(),
            "start_after_hits": max(1, min(int(params.get("start_after_hits") or 1), 5000)),
            "start_after_cond": str(params.get("start_after_cond") or "").strip(),
            "bp_cond": str(params.get("bp_cond") or "").strip(),
            "log_return": bool(params.get("log_return", False)),
            "skip_loader": skip_loader_val,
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
        if not result_text or "[BREAKPOINT ERROR] 0/" in result_text or "[START_AFTER_BP ERROR]" in result_text:
            sys.exit(1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
