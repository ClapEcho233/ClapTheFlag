#!/usr/bin/env python3
"""
Deterministic Phase 0 Recon Probe for ClapTheFlag (0 LLM tokens).
Inspects /work attachments, ELF/PE/.NET binaries & bundled libc/ld offsets, PCAP/pcapng summaries,
multi-file web/proxy topology, read-only archive TOCs, crypto/script parameter summaries,
manifest component versions, and cookie/redirect-aware HTTP/TCP target probes.
Outputs a single JSON document to stdout.
"""
import argparse
import http.cookiejar
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ALWAYS_SKIP_DIRS = {
    ".orig", ".logs", ".sub", ".prior_solver",
    "node_modules", ".git", "__pycache__", ".venv", "venv",
    "vendor", ".gradle", ".mvn", ".next",
}
NESTED_BUILD_DIRS = {"target", "build", "dist"}
BUILD_PROJECT_MARKERS = ("package.json", "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "node_modules")
MAX_FILES = 200
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def run_cmd(args: list[str], timeout: int = 5) -> str:
    try:
        res = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return (res.stdout or "") + (res.stderr or "")
    except Exception:
        return ""


def collect_files(root: Path) -> list[dict]:
    entries: list[tuple[Path, str, int]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        # Never skip top-level `/work/dist` or `/work/build` (many CTF handouts unpack there);
        # only skip nested `dist`/`build`/`target` inside actual build trees alongside project manifests.
        has_build_marker = cur != root and any((cur / mk).exists() for mk in BUILD_PROJECT_MARKERS)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in ALWAYS_SKIP_DIRS and not (has_build_marker and d in NESTED_BUILD_DIRS)
        )
        for fname in sorted(filenames):
            if len(entries) >= MAX_FILES:
                break
            full = Path(dirpath) / fname
            rel = str(full.relative_to(root))
            try:
                size = full.stat().st_size
            except OSError:
                size = 0
            entries.append((full, rel, size))
        if len(entries) >= MAX_FILES:
            break

    file_types: list[str] = [""] * len(entries)
    chunk_size = 50
    for start in range(0, len(entries), chunk_size):
        chunk = entries[start : start + chunk_size]
        paths = [str(e[0]) for e in chunk]
        out = run_cmd(["file", "-b", "--", *paths], timeout=8)
        lines = out.splitlines()
        if len(lines) == len(chunk):
            for idx, line in enumerate(lines):
                file_types[start + idx] = line.strip()
        else:
            for idx, p in enumerate(paths):
                file_types[start + idx] = run_cmd(["file", "-b", "--", p], timeout=3).strip()

    return [
        {"path": f"/work/{rel}", "sizeBytes": size, "fileType": file_types[i]}
        for i, (_full, rel, size) in enumerate(entries)
    ]


def is_bundled_shared_lib(path_str: str, ft: str) -> bool:
    name = Path(path_str).name.lower()
    if re.search(r"(?:^libc[-._]|^ld-linux|^ld-musl|^ld-\d|\.so(?:\.\d+)*$)", name):
        return "ELF" in ft
    return False


def compact_checksec_summary(checksec_out: str) -> str:
    if not checksec_out:
        return ""
    tags: list[str] = []
    m_relro = re.search(r"RELRO:\s*([^\n]+)", checksec_out)
    if m_relro:
        tags.append(f"RELRO={m_relro.group(1).strip()}")
    # Capture ALL `Stack:` lines so both `Stack: No canary found` AND `Stack: Executable` are preserved!
    for sv in re.findall(r"Stack:\s*([^\n]+)", checksec_out):
        sv_clean = sv.strip()
        if not sv_clean:
            continue
        if "canary" in sv_clean.lower():
            tags.append(f"Canary={sv_clean}")
        else:
            tags.append(f"Stack={sv_clean}")
    for pat, label in (
        (r"NX:\s*([^\n]+)", "NX"),
        (r"PIE:\s*([^\n]+)", "PIE"),
        (r"RWX:\s*([^\n]+)", "RWX"),
    ):
        m = re.search(pat, checksec_out)
        if m:
            tags.append(f"{label}={m.group(1).strip()}")
    if tags:
        return ", ".join(tags)
    return re.sub(r"\s+", " ", checksec_out).strip()[:240]


def file_offset_to_elf_vaddr(path: str, file_off: int) -> int | None:
    ph_out = run_cmd(["readelf", "-lW", path], timeout=4)
    for line in ph_out.splitlines():
        m = re.match(
            r"^\s*LOAD\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)",
            line,
        )
        if not m:
            continue
        p_off = int(m.group(1), 16)
        p_vaddr = int(m.group(2), 16)
        p_filesz = int(m.group(3), 16)
        if p_off <= file_off < p_off + p_filesz:
            return p_vaddr + (file_off - p_off)
    return None


def extract_libc_offsets(path: str) -> dict[str, str]:
    offsets: dict[str, str] = {}
    targets = {
        "system", "puts", "printf", "environ", "__libc_start_main",
        "read", "write", "open", "execve", "mprotect", "exit", "setcontext",
        "__free_hook", "__malloc_hook", "_IO_2_1_stdout_", "_IO_2_1_stdin_",
        "_IO_wfile_jumps", "_IO_list_all",
    }
    syms_out = run_cmd(["readelf", "-Ws", path], timeout=4)
    for line in syms_out.splitlines():
        parts = line.split()
        if len(parts) < 8:
            continue
        raw_name = parts[-1].split("@")[0]
        if raw_name in targets and raw_name not in offsets:
            try:
                val = int(parts[1], 16)
                if val > 0:
                    offsets[raw_name] = f"0x{val:x}"
            except ValueError:
                pass
    try:
        raw = Path(path).read_bytes()
        idx = raw.find(b"/bin/sh\x00")
        if idx >= 0:
            vaddr = file_offset_to_elf_vaddr(path, idx)
            offsets["/bin/sh"] = f"0x{(vaddr if vaddr is not None else idx):x}"
    except OSError:
        pass
    return offsets


def extract_one_gadgets(path: str) -> list[str]:
    if not shutil.which("one_gadget"):
        return []
    out = run_cmd(["one_gadget", "--raw", path], timeout=4).strip()
    if not out:
        out = run_cmd(["one_gadget", path], timeout=4)
        offs = re.findall(r"^(0x[0-9a-fA-F]+)\s", out, re.MULTILINE)
        return offs[:6]
    hex_offs: list[str] = []
    for tok in out.split():
        if re.match(r"^(?:0x[0-9a-fA-F]+|\d+)$", tok):
            try:
                hex_offs.append(f"0x{int(tok, 0):x}")
            except ValueError:
                pass
    return hex_offs[:6]


def scan_elf_rop_gadgets(path: str, arch: str | None) -> dict[str, str]:
    """Fast (<5ms) pure-Python PT_LOAD executable byte scan for canonical x86_64/i386 ROP gadgets."""
    if arch not in ("amd64", "i386"):
        return {}
    try:
        st = Path(path).stat()
        if st.st_size > 20_000_000:
            return {}
        raw = Path(path).read_bytes()
    except OSError:
        return {}
    ph_out = run_cmd(["readelf", "-lW", path], timeout=3)
    exec_segs: list[tuple[int, int, int]] = []
    for line in ph_out.splitlines():
        m = re.match(
            r"^\s*LOAD\s+0x([0-9a-fA-F]+)\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)\s+0x[0-9a-fA-F]+\s+([RWE ]{1,3})\s",
            line,
        )
        if not m:
            continue
        if "E" not in m.group(4):
            continue
        p_off, p_vaddr, p_filesz = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
        if p_filesz > 0:
            exec_segs.append((p_off, p_vaddr, p_filesz))
    if not exec_segs:
        return {}
    patterns = (
        [
            ("ret", b"\xc3"),
            ("pop_rdi", b"\x5f\xc3"),
            ("pop_rsi_r15", b"\x5e\x41\x5f\xc3"),
            ("pop_rsi", b"\x5e\xc3"),
            ("pop_rdx", b"\x5a\xc3"),
            ("pop_rax", b"\x58\xc3"),
            ("pop_rbp", b"\x5d\xc3"),
            ("leave_ret", b"\xc9\xc3"),
            ("syscall_ret", b"\x0f\x05\xc3"),
            ("jmp_rsp", b"\xff\xe4"),
        ]
        if arch == "amd64"
        else [
            ("ret", b"\xc3"),
            ("pop_ebx", b"\x5b\xc3"),
            ("pop_ebp", b"\x5d\xc3"),
            ("leave_ret", b"\xc9\xc3"),
            ("int80_ret", b"\xcd\x80\xc3"),
            ("jmp_esp", b"\xff\xe4"),
        ]
    )
    found: dict[str, str] = {}
    for p_off, p_vaddr, p_filesz in exec_segs:
        seg = raw[p_off : p_off + p_filesz]
        for name, pat in patterns:
            if name in found:
                continue
            idx = seg.find(pat)
            if idx >= 0:
                found[name] = f"0x{p_vaddr + idx:x}"
    return found


def detect_container_glibc() -> str | None:
    out = run_cmd(["ldd", "--version"], timeout=2)
    m = re.search(r"(?:GLIBC|GNU libc)[^\n]*?(\d+\.\d+)", out, re.IGNORECASE)
    return m.group(1) if m else None


def prepare_pwn_env(binaries: list[dict], bundled_libs: list[dict]) -> dict | None:
    """Auto-stage `/tmp/pwn_env/<bin>` with bundled libc/ld so local GDB matches target glibc without mutating /work."""
    if not binaries or not bundled_libs:
        return None
    elf_bins = [b for b in binaries if b.get("elfType") in ("ET_EXEC", "ET_DYN") and not b.get("static")]
    libc_entry = next((l for l in bundled_libs if l.get("role") == "libc"), None)
    if not elf_bins or not libc_entry:
        return None
    target_bin = Path(elf_bins[0]["path"])
    ld_entry = next((l for l in bundled_libs if l.get("role") == "ld"), None)
    container_glibc = detect_container_glibc()
    target_glibc = libc_entry.get("glibcSemver")

    if not ld_entry:
        if container_glibc and target_glibc and container_glibc == target_glibc:
            return {
                "containerGlibc": container_glibc,
                "targetGlibc": target_glibc,
                "parity": "same_glibc",
                "note": f"Container glibc ({container_glibc}) matches bundled libc ({target_glibc}).",
            }
        return {
            "containerGlibc": container_glibc,
            "targetGlibc": target_glibc,
            "parity": "mismatch_no_ld",
            "note": f"WARNING: Bundled libc is glibc {target_glibc or '?'} with NO bundled ld-linux, while container is glibc {container_glibc or '?'}. Do NOT rely on local glibc-internal offsets/hooks; derive offsets strictly from bundled {libc_entry['path']}.",
        }

    if not shutil.which("patchelf"):
        return {
            "containerGlibc": container_glibc,
            "targetGlibc": target_glibc,
            "parity": "mismatch_no_ld",
            "note": "patchelf not available in current profile; upgrade_sandbox('ctf-rev-pwn') to patch bundled libc/ld.",
        }

    pwn_dir = Path("/tmp/pwn_env")
    try:
        pwn_dir.mkdir(parents=True, exist_ok=True)
        dst_bin = pwn_dir / target_bin.name
        shutil.copy2(target_bin, dst_bin)
        os.chmod(dst_bin, 0o755)
        for l in bundled_libs:
            lp = Path(l["path"])
            if lp.is_file():
                dst_l = pwn_dir / lp.name
                shutil.copy2(lp, dst_l)
                os.chmod(dst_l, 0o755)
        libc_name = Path(libc_entry["path"]).name
        canon_libc = pwn_dir / "libc.so.6"
        if libc_name != "libc.so.6" and not canon_libc.exists():
            canon_libc.symlink_to(libc_name)
        dst_ld = pwn_dir / Path(ld_entry["path"]).name
        res = subprocess.run(
            ["patchelf", "--set-interpreter", str(dst_ld), "--set-rpath", str(pwn_dir), str(dst_bin)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if res.returncode == 0:
            env = dict(os.environ, LD_TRACE_LOADED_OBJECTS="1")
            chk = subprocess.run([str(dst_bin)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2)
            if str(pwn_dir) in (chk.stdout + chk.stderr):
                return {
                    "readyBinary": str(dst_bin),
                    "containerGlibc": container_glibc,
                    "targetGlibc": target_glibc,
                    "parity": "exact_patched",
                    "note": f"Patched {dst_bin} with bundled {libc_name} + {dst_ld.name} (original /work binary untouched).",
                }
    except Exception:
        pass
    return {
        "containerGlibc": container_glibc,
        "targetGlibc": target_glibc,
        "parity": "mismatch_no_ld",
        "note": f"Bundled libc ({target_glibc or '?'}) vs container ({container_glibc or '?'}); manual patchelf into /tmp/pwn_env may be needed.",
    }


def inspect_pe_or_dotnet(path: str, ft: str) -> dict:
    info: dict = {}
    try:
        import pefile  # type: ignore

        pe = pefile.PE(path, fast_load=True)
        try:
            machine = pe.FILE_HEADER.Machine
            if machine == 0x8664:
                info["arch"] = "amd64"
            elif machine == 0x14C:
                info["arch"] = "i386"
            elif machine == 0xAA64:
                info["arch"] = "arm64"
            secs = [s.Name.rstrip(b"\x00").decode("ascii", errors="ignore") for s in pe.sections[:8]]
            if secs:
                info["checksec"] = f"PE sections=[{','.join(secs)}]"
            # COM/CLR Directory #14 reliably detects .NET even when `file` misses it
            if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14:
                clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
                if clr.VirtualAddress != 0 and clr.Size != 0:
                    info["langHint"] = "dotnet"
        finally:
            pe.close()
    except Exception:
        pass

    if info.get("langHint") == "dotnet" or "Mono/.Net" in ft or ".Net assembly" in ft:
        info["langHint"] = "dotnet"
        try:
            import dnfile  # type: ignore

            dn = dnfile.dnPE(path)
            try:
                types: list[str] = []
                if dn.net and dn.net.mdtables and dn.net.mdtables.TypeDef:
                    for row in dn.net.mdtables.TypeDef.rows[:16]:
                        tname = str(row.TypeName or "")
                        tns = str(row.TypeNamespace or "")
                        if tname and tname != "<Module>":
                            types.append(f"{tns}.{tname}" if tns else tname)
                if types:
                    prev = info.get("checksec", "")
                    info["checksec"] = f"{prev} CLR types=[{','.join(types[:8])}]".strip()
            finally:
                dn.close()
        except Exception:
            pass
    return info


def inspect_binaries_and_libs(files: list[dict]) -> tuple[list[dict], list[dict]]:
    binaries: list[dict] = []
    bundled_libs: list[dict] = []

    for f in files:
        ft = f["fileType"]
        if "ELF" not in ft and "PE32" not in ft and "Mach-O" not in ft:
            continue
        path = f["path"]

        if is_bundled_shared_lib(path, ft):
            if len(bundled_libs) >= 8:
                continue
            name_low = Path(path).name.lower()
            role = "ld" if re.match(r"^ld[-._]", name_low) else ("libc" if re.match(r"^libc[-._]", name_low) else "lib")
            notes = run_cmd(["readelf", "-n", path], timeout=4)
            bid_m = re.search(r"Build ID:\s*([0-9a-fA-F]+)", notes)
            glibc_ver = None
            glibc_semver = None
            if f["sizeBytes"] <= 12_000_000:
                try:
                    raw = Path(path).read_bytes()
                    gm = re.search(rb"GNU C Library[^\x00\n]{0,120}", raw)
                    if gm:
                        glibc_ver = gm.group(0).decode("ascii", errors="ignore").strip()
                        sm = re.search(r"(?:GLIBC|version)\s+([0-9]+\.[0-9]+)", glibc_ver, re.IGNORECASE)
                        if sm:
                            glibc_semver = sm.group(1)
                except OSError:
                    pass
            if not glibc_semver:
                fn_m = re.search(r"-(2\.\d+)(?:\.so|$)", name_low)
                if fn_m:
                    glibc_semver = fn_m.group(1)
            entry: dict = {"path": path, "role": role}
            if glibc_ver:
                entry["glibcVersion"] = glibc_ver
            if glibc_semver:
                entry["glibcSemver"] = glibc_semver
            if bid_m:
                entry["buildId"] = bid_m.group(1)
            if "stripped" in ft.lower() and "not stripped" not in ft.lower():
                entry["stripped"] = True
            if role == "libc" and f["sizeBytes"] <= 12_000_000:
                offs = extract_libc_offsets(path)
                if offs:
                    entry["libcOffsets"] = offs
                ogs = extract_one_gadgets(path)
                if ogs:
                    entry["oneGadgets"] = ogs
            bundled_libs.append(entry)
            continue

        if len(binaries) >= 10:
            continue

        arch = (
            "amd64"
            if ("x86-64" in ft or "PE32+" in ft)
            else ("i386" if ("80386" in ft or "PE32" in ft) else ("arm64" if "aarch64" in ft else None))
        )

        # PE32 / .NET binaries: skip ELF tools (checksec/readelf/ldd) and inspect via pefile/dnfile!
        if "PE32" in ft and "ELF" not in ft:
            pe_info = inspect_pe_or_dotnet(path, ft)
            b_entry: dict = {
                "path": path,
                "arch": pe_info.get("arch") or arch,
                "checksec": pe_info.get("checksec", ft[:200]),
                "linkedLibs": [],
            }
            if pe_info.get("langHint"):
                b_entry["langHint"] = pe_info["langHint"]
            binaries.append(b_entry)
            continue

        checksec_raw = run_cmd(["checksec", f"--file={path}"], timeout=5).strip()
        checksec_out = compact_checksec_summary(ANSI_RE.sub("", checksec_raw))
        if not checksec_out and "ELF" in ft:
            checksec_out = run_cmd(["readelf", "-h", path], timeout=4)[:400]

        libs: list[str] = []
        interp = None
        rpath = None
        lang_hint = None
        elf_type = None
        sectionless = False
        custom_exec_sections: list[str] = []
        init_array: list[str] = []
        has_debug_info = False
        modinfo = None
        seccomp_syms: list[str] = []
        vuln_syms: list[str] = []
        rop_gadgets: dict[str, str] = {}
        is_static = "statically linked" in ft.lower()
        is_stripped = "stripped" in ft.lower() and "not stripped" not in ft.lower()

        if "ELF" in ft:
            re_out = run_cmd(["readelf", "-h", "-l", "-d", "-S", "-W", path], timeout=5)
            etm = re.search(r"Type:\s+(REL|DYN|EXEC)\b", re_out)
            if etm:
                elf_type = f"ET_{etm.group(1)}"
            if re.search(r"Number of section headers:\s*0\b", re_out):
                sectionless = True
            if ".debug_info" in re_out:
                has_debug_info = True
            # Reliable DT_NEEDED extraction (doesn't fail on relative/custom INTERP like host ldd does)
            libs = re.findall(r"\(NEEDED\)\s+Shared library:\s*\[([^\]]+)\]", re_out)[:12]
            std_exec = {".init", ".plt", ".plt.got", ".plt.sec", ".text", ".fini"}
            for sm in re.finditer(
                r"^\s*\[\s*\d+\]\s+(\S+)\s+\S+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+([A-Za-z]+)\b",
                re_out,
                re.MULTILINE,
            ):
                sec_name, sec_size_hex, sec_flags = sm.group(1), sm.group(2), sm.group(3)
                if "X" in sec_flags and sec_name not in std_exec and len(custom_exec_sections) < 6:
                    try:
                        sz = int(sec_size_hex, 16)
                        custom_exec_sections.append(f"{sec_name}({sz}B)")
                    except ValueError:
                        custom_exec_sections.append(sec_name)
            im = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", re_out)
            if im:
                interp = im.group(1).strip()
            # Ground-truth ELF GNU_STACK flags from readelf -lW: anchor to the 5 hex columns so `R E` / `RWE` parse
            # identically on ELF32/ELF64, and prepend if checksec was empty so [:400] truncation never chops it off!
            m_gs = re.search(
                r"^\s*GNU_STACK(?:\s+0x[0-9a-fA-F]+){5}\s+([RWE ]{1,3})\s+0x[0-9a-fA-F]+",
                re_out,
                re.MULTILINE,
            )
            if m_gs:
                gs_flags = re.sub(r"\s+", "", m_gs.group(1))
                if "E" in gs_flags:
                    checksec_out = re.sub(
                        r"NX=NX enabled on new kernels",
                        f"NX=DISABLED (GNU_STACK={gs_flags}, stack executable)",
                        checksec_out,
                    )
                    if f"GNU_STACK={gs_flags}" not in checksec_out:
                        tag_gs = f"GNU_STACK={gs_flags} (stack executable)"
                        checksec_out = f"{tag_gs}; {checksec_out}" if len(checksec_out) > 260 else (f"{checksec_out}, {tag_gs}" if checksec_out else tag_gs)
            rm = re.search(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s*\[([^\]]+)\]", re_out)
            if rm:
                rpath = rm.group(1).strip()
            if ".gopclntab" in re_out:
                lang_hint = "go"
            elif ".rustc" in re_out or "rust_eh_personality" in re_out:
                lang_hint = "rust"
            elif "UPX0" in re_out or "UPX1" in re_out:
                lang_hint = "upx"
            if ".init_array" in re_out:
                is_64 = "ELF64" in re_out or "64-bit" in ft
                ptr_sz = 8 if is_64 else 4
                sym_map: dict[int, str] = {}
                syms_out = run_cmd(["readelf", "-s", "-W", path], timeout=4)
                for sy in re.finditer(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)", syms_out, re.MULTILINE):
                    try:
                        addr_v = int(sy.group(1), 16)
                        if addr_v > 0 and addr_v not in sym_map:
                            sym_map[addr_v] = sy.group(2)
                    except ValueError:
                        pass
                ia_hex = run_cmd(["readelf", "-x", ".init_array", path], timeout=4)
                raw_bytes = bytearray()
                for hl in ia_hex.splitlines():
                    hm = re.match(r"^\s*0x[0-9a-fA-F]+\s+([0-9a-fA-F ]{8,35})", hl)
                    if hm:
                        hex_chunks = "".join(hm.group(1).split())
                        try:
                            raw_bytes.extend(bytes.fromhex(hex_chunks))
                        except ValueError:
                            pass
                endian = "big" if "MSB" in ft else "little"
                for off in range(0, min(len(raw_bytes), ptr_sz * 16), ptr_sz):
                    if off + ptr_sz > len(raw_bytes):
                        break
                    val = int.from_bytes(raw_bytes[off : off + ptr_sz], endian)
                    if val == 0:
                        continue
                    sname = sym_map.get(val)
                    if sname in ("frame_dummy", "register_tm_clones", "__do_global_dtors_aux"):
                        continue
                    init_array.append(f"{sname}@0x{val:x}" if sname else f"0x{val:x}")
                    if len(init_array) >= 6:
                        break
            if elf_type == "ET_REL" and ".modinfo" in re_out:
                mi_raw = run_cmd(["readelf", "-p", ".modinfo", path], timeout=4)
                mi_vals = [
                    m.group(1).strip()
                    for m in re.finditer(r"\]\s+((?:vermagic|description|license|name)=[^\n]+)", mi_raw)
                ][:3]
                if mi_vals:
                    modinfo = "; ".join(mi_vals)[:120]
            dyns = run_cmd(["readelf", "--dyn-syms", path], timeout=4)
            if is_static and not is_stripped and "Symbol table '.dynsym'" not in dyns:
                dyns = run_cmd(["readelf", "--syms", path], timeout=4)
            for sym in ("seccomp_init", "seccomp_load", "prctl", "ptrace", "mprotect", "system", "execve"):
                if re.search(rf"\b{sym}(?:@|\b)", dyns):
                    seccomp_syms.append(sym)
            for vsym in (
                "gets", "strcpy", "sprintf", "scanf", "__isoc99_scanf", "fgets",
                "read", "printf", "puts", "malloc", "free", "calloc", "realloc", "mmap", "openat", "sendfile",
            ):
                if re.search(rf"\b{vsym}(?:@|\b)", dyns):
                    vuln_syms.append(vsym)
            if not lang_hint:
                # Check Rust markers BEFORE generic `_ZN` -> cpp (Rust static binaries emit `_ZN` symbols too!)
                if "rust_eh_personality" in dyns or "_ZN4core" in dyns or "rust_begin_unwind" in dyns:
                    lang_hint = "rust"
                else:
                    comment_sec = run_cmd(["readelf", "-p", ".comment", path], timeout=3)
                    if "rustc" in comment_sec.lower():
                        lang_hint = "rust"
                    elif any("libstdc++" in lb for lb in libs) or "_ZN" in dyns:
                        lang_hint = "cpp"
            if elf_type in ("ET_EXEC", "ET_DYN"):
                rop_gadgets = scan_elf_rop_gadgets(path, arch)

        if not lang_hint and f["sizeBytes"] <= 20_000_000:
            try:
                head_tail = b""
                with Path(path).open("rb") as fp:
                    head_tail = fp.read(65536)
                    if f["sizeBytes"] > 131072:
                        fp.seek(f["sizeBytes"] // 2)
                        head_tail += fp.read(65536)
                    if f["sizeBytes"] > 262144:
                        fp.seek((f["sizeBytes"] * 3) // 4)
                        head_tail += fp.read(65536)
                    if f["sizeBytes"] > 65536:
                        fp.seek(max(0, f["sizeBytes"] - 65536))
                        head_tail += fp.read(65536)
                if b"MEI\x0c\x0b\x0a\x0b\x0e" in head_tail:
                    lang_hint = "pyinstaller"
                elif b"UPX!" in head_tail:
                    lang_hint = "upx"
                elif b"rustc/" in head_tail or b"panicked at" in head_tail or b"rust_begin_unwind" in head_tail or b"core::panicking" in head_tail:
                    lang_hint = "rust"
            except OSError:
                pass

        b_entry = {
            "path": path,
            "arch": arch,
            "checksec": checksec_out[:400],
            "linkedLibs": libs,
        }
        if interp:
            b_entry["interp"] = interp
        if rpath:
            b_entry["rpath"] = rpath
        if is_static:
            b_entry["static"] = True
        if is_stripped:
            b_entry["stripped"] = True
        if lang_hint:
            b_entry["langHint"] = lang_hint
        if elf_type:
            b_entry["elfType"] = elf_type
        if sectionless:
            b_entry["sectionless"] = True
        if custom_exec_sections:
            b_entry["customExecSections"] = custom_exec_sections
        if init_array:
            b_entry["initArray"] = init_array
        if has_debug_info:
            b_entry["hasDebugInfo"] = True
        if modinfo:
            b_entry["modinfo"] = modinfo
        if seccomp_syms:
            b_entry["seccompSyms"] = seccomp_syms
        if vuln_syms:
            b_entry["vulnSyms"] = vuln_syms[:12]
        if rop_gadgets:
            b_entry["ropGadgets"] = rop_gadgets
        binaries.append(b_entry)

    return binaries, bundled_libs


def build_workspace_map(files: list[dict]) -> dict | None:
    if len(files) <= 15:
        return None
    dir_counts: dict[str, int] = {}
    priority: list[tuple[int, str]] = []
    priority_re = re.compile(
        r"(?:^|/)(?:docker-compose[^/]*|compose\.ya?ml|dockerfile[^/]*|nginx[^/]*\.conf|haproxy[^/]*\.cfg|caddyfile|"
        r"package\.json|requirements[^/]*\.txt|pyproject\.toml|pom\.xml|build\.gradle(?:\.kts)?|go\.mod|cargo\.toml|composer\.json|"
        r"application\.(?:properties|ya?ml)|"
        r"[^/]*(?:controller|filter|waf|security|servlet|router|handler|validator|constraint|interceptor|advice|aspect|parser|serializer|resolver|sandbox|jail|middleware|proxy|token|jwt|acl|rbac|session|cookie|template|deserial|unpickl)[^/]*\.(?:py|js|ts|go|java|kt|php|rb|rs)|"
        r"(?:app|server|main|index|run|routes|views|auth|config|settings|flag|chall|challenge|vuln|eval|bot)[^/]*\.(?:py|js|ts|go|java|php|rb|rs|c|cpp|sage|sh))$",
        re.IGNORECASE,
    )
    for f in files:
        rel = f["path"].removeprefix("/work/")
        parts = rel.split("/")
        key = "/".join(parts[:3]) if len(parts) > 3 else ("/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) > 1 else "."))
        dir_counts[key] = dir_counts.get(key, 0) + 1
        if priority_re.search(rel):
            score = 0 if len(parts) <= 3 else 1
            priority.append((score, f["path"]))
    priority.sort()
    top_dirs = dict(sorted(dir_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
    return {
        "dirCounts": top_dirs,
        "priorityFiles": [p for _, p in priority[:35]],
    }


def iter_archive_text_members(files: list[dict], name_predicate, max_member_bytes: int = 128_000):
    """Read-only in-memory iterator over small unencrypted manifest/config files inside .zip/.tar* handouts."""
    seen_archives = 0
    for f in files:
        if seen_archives >= 3:
            break
        p = Path(f["path"])
        lower = p.name.lower()
        if lower.endswith((".zip", ".jar", ".war")) and f["sizeBytes"] <= 30_000_000:
            seen_archives += 1
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    for info in zf.infolist()[:300]:
                        if info.is_dir() or (info.flag_bits & 0x1) or info.file_size == 0 or info.file_size > max_member_bytes:
                            continue
                        bname = Path(info.filename).name.lower()
                        rel_low = info.filename.lower()
                        if not (name_predicate(bname) or name_predicate(rel_low)):
                            continue
                        try:
                            raw_b = zf.read(info)
                            if b"\x00" in raw_b[:512]:
                                continue
                            text = raw_b.decode("utf-8", errors="ignore")
                            yield f"{f['path']}!{info.filename}", bname, text
                        except Exception:
                            continue
            except Exception:
                continue
        elif re.search(r"\.(?:tar|tar\.gz|tgz|tar\.xz|tar\.bz2)$", lower) and f["sizeBytes"] <= 30_000_000:
            seen_archives += 1
            try:
                with tarfile.open(p, "r:*") as tf:
                    for m in tf.getmembers()[:300]:
                        if not m.isfile() or m.size == 0 or m.size > max_member_bytes:
                            continue
                        bname = Path(m.name).name.lower()
                        rel_low = m.name.lower()
                        if not (name_predicate(bname) or name_predicate(rel_low)):
                            continue
                        try:
                            ef = tf.extractfile(m)
                            if ef:
                                raw_b = ef.read(max_member_bytes)
                                if b"\x00" in raw_b[:512]:
                                    continue
                                text = raw_b.decode("utf-8", errors="ignore")
                                yield f"{f['path']}!{m.name}", bname, text
                        except Exception:
                            continue
            except Exception:
                continue


def extract_web_topology(files: list[dict]) -> dict | None:
    compose_services: list[str] = []
    proxy_routes: list[str] = []
    detected_proxies: list[str] = []
    detected_app_servers: list[str] = []
    detected_frameworks: list[str] = []
    stack_notes: list[str] = []

    def _add_uniq(lst: list[str], val: str) -> None:
        if val and val not in lst:
            lst.append(val)

    non_cfg_exts = (
        ".py", ".js", ".ts", ".jsx", ".tsx", ".css", ".html", ".htm", ".md", ".txt",
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp", ".woff", ".woff2", ".ttf", ".eot",
        ".map", ".pyc", ".so", ".o", ".a", ".gz", ".zip", ".tar", ".xz", ".bz2", ".pdf", ".bin", ".exe", ".class", ".jar",
    )

    def is_topo_name(name: str) -> bool:
        low = name.lower()
        bn = Path(low).name
        if bn.endswith(non_cfg_exts):
            return False
        return bool(
            re.match(r"^(?:docker-compose(?:\.[^/]+)?|compose)\.ya?ml$", bn)
            or "nginx" in bn
            or "haproxy" in bn
            or "sites-available/" in low
            or "sites-enabled/" in low
            or "conf.d/" in low
            or bn.endswith((".conf", ".cfg", ".ini", ".service", ".vcl"))
            or "supervisor" in bn
            or bn in ("caddyfile", "dockerfile")
            or bn.startswith("dockerfile")
            or (
                bn.endswith(".sh")
                and re.search(r"(?:setup|entrypoint|start|run|init|boot|launch|deploy|serve|config|nginx|proxy|web)", bn)
            )
        )

    embedded_proxy_re = re.compile(
        r"(?:\blocation\s+(?:(?:=|~\*|~|\^~)\s+)?[^\s{]+\s*\{|\bproxy_pass\s+https?://|\bProxyPass(?:Match)?\s+|\bhttp-request\s+|\breverse_proxy\s+|\bserver\s*\{|<VirtualHost\b|<Location(?:Match)?\b)",
        re.IGNORECASE,
    )

    def parse_topo_doc(src_path: str, name: str, text: str) -> None:
        if re.match(r"^(?:docker-compose(?:\.[^/]+)?|compose)\.ya?ml$", name):
            parsed_yaml = False
            try:
                import yaml  # type: ignore

                doc = yaml.safe_load(text)
                if isinstance(doc, dict) and isinstance(doc.get("services"), dict):
                    parsed_yaml = True
                    for sname, cfg in list(doc["services"].items())[:12]:
                        meta = []
                        if isinstance(cfg, dict):
                            if cfg.get("image"):
                                meta.append(f"img={cfg['image']}")
                            if cfg.get("ports"):
                                meta.append(f"ports={cfg['ports'][:3]}")
                            if cfg.get("depends_on"):
                                deps = cfg["depends_on"]
                                dep_names = list(deps.keys()) if isinstance(deps, dict) else (deps if isinstance(deps, list) else [])
                                if dep_names:
                                    meta.append(f"deps={','.join(str(d) for d in dep_names[:4])}")
                        suffix = f" [{'; '.join(meta)}]" if meta else ""
                        compose_services.append(f"{sname}{suffix} ({src_path})")
            except Exception:
                parsed_yaml = False
            if not parsed_yaml:
                in_svc = False
                for line in text.splitlines():
                    if re.match(r"^services:\s*$", line):
                        in_svc = True
                        continue
                    if in_svc and re.match(r"^[a-zA-Z0-9_-]+:", line):
                        in_svc = False
                    if in_svc:
                        sm = re.match(r"^\s{2,4}([a-zA-Z0-9_.-]+):\s*$", line)
                        if sm and len(compose_services) < 12:
                            compose_services.append(f"{sm.group(1)} ({src_path})")
        else:
            uncommented = "\n".join(
                line for line in text.splitlines() if not line.lstrip().startswith("#")
            )
            low_u = uncommented.lower()
            for px in ("nginx", "haproxy", "caddy", "envoy", "varnish", "traefik", "apache2", "httpd"):
                if re.search(rf"\b{px}\b", low_u):
                    _add_uniq(detected_proxies, px)
            for app_srv in ("gunicorn", "uwsgi", "uvicorn", "waitress-serve", "waitress", "hypercorn", "daphne", "php-fpm", "tomcat", "jetty"):
                if re.search(rf"\b{re.escape(app_srv)}\b", low_u):
                    norm_srv = "waitress" if app_srv == "waitress-serve" else app_srv
                    _add_uniq(detected_app_servers, norm_srv)
            for fw in ("flask", "django", "fastapi", "express", "spring", "tornado", "aiohttp"):
                if re.search(rf"\b{fw}\b", low_u):
                    _add_uniq(detected_frameworks, fw)
            # Objective nginx proxy_pass URI forwarding semantics when observed in config.
            # nginx unix-socket syntax is `http(s)://unix:/path/to.sock[:[uri]]` — slashes in the
            # socket filesystem path are NOT a proxy_pass URI; a URI exists ONLY after a trailing `:` (non-empty).
            for ppm in re.finditer(r"proxy_pass[ \t]+(https?://[^\s;]+)", uncommented, re.IGNORECASE):
                pp_url = ppm.group(1)
                um = re.match(r"^https?://unix:([^:]+)(?::(.*))?$", pp_url, re.IGNORECASE)
                if um:
                    has_uri = bool(um.group(2))
                else:
                    has_uri = bool(re.match(r"^https?://[^/]+/.*", pp_url, re.IGNORECASE))
                if not has_uri:
                    _add_uniq(stack_notes, "proxy_pass has NO URI path (forwards raw client URI without nginx path re-encoding)")
                else:
                    _add_uniq(stack_notes, "proxy_pass includes URI path (nginx normalizes/replaces matched prefix)")
            if re.search(r"\b(?:deny\s+all|return\s+40[13]|http-request\s+deny|Require\s+all\s+denied)\b", uncommented, re.IGNORECASE):
                _add_uniq(stack_notes, "proxy-layer access deny/403 rule present")

            high_pri: list[str] = []
            low_pri: list[str] = []
            sec_re = re.compile(
                r"^(?:deny\b|allow\b|return\s+\d{3}|acl\b|http-request\b|rewrite\b|rewriterule\b|rewritecond\b|auth_basic\b|location\b|<location|proxy_pass\b|proxypass|alias\b|use_backend\b|handle|merge_slashes\b|underscores_in_headers\b|ignore_invalid_headers\b|proxy_set_header\b|proxy_http_version\b|limit_except\b|internal;|error_page\b|allowencodedslashes\b|require\b|\[program:|command\s*=|gunicorn\b|uwsgi\b|uvicorn\b|waitress-serve\b|hypercorn\b|daphne\b|php-fpm\b|supervisord\b|haproxy\b|caddy\b|envoy\b|varnishd\b|traefik\b|nginx\b|CMD\s*\[)",
                re.IGNORECASE,
            )
            launcher_pat = (
                r"(?:\b(?:gunicorn|uwsgi|uvicorn|waitress-serve|hypercorn|daphne|php-fpm|supervisord|haproxy|caddy|envoy|varnishd|traefik)[ \t]+[^\n;&|]{1,80}|"
                r"\bnginx[ \t]+[^\n;&|]{0,50}(?:-c|sites-)[^\n;&|]{0,40}|"
                r"^[ \t]*CMD[ \t]+\[[^\n]{1,90})"
            )
            proxy_pat = (
                r"(?:\blocation[ \t]+(?:(?:=|~\*|~|\^~)[ \t]+)?[^\s{]+|"
                r"\bproxy_pass[ \t]+[^;\s]+|\bupstream[ \t]+[^\s{]+|\brewrite[ \t]+[^;\n]{1,75}|\balias[ \t]+[^;\n]{1,60}|"
                r"\bdeny[ \t]+[^;\n]{1,40}|\ballow[ \t]+[^;\n]{1,40}|\breturn[ \t]+\d{3}[^;\n]{0,60}|\bauth_basic[^;\n]{0,40}|"
                r"\bmerge_slashes[ \t]+[^;\n]{1,20}|\bunderscores_in_headers[ \t]+[^;\n]{1,20}|\bignore_invalid_headers[ \t]+[^;\n]{1,20}|"
                r"\bproxy_set_header[ \t]+[^;\n]{1,60}|\bproxy_http_version[ \t]+[^;\n]{1,20}|\blimit_except[ \t]+[^\n{]{1,40}|"
                r"\binternal;|\berror_page[ \t]+[^;\n]{1,60}|\bAllowEncodedSlashes[ \t]+[^\n]{1,30}|<Location(?:Match)?[ \t]+[^>\n]{1,60}>|\bRequire[ \t]+[^\n]{1,50}|"
                r"\bProxyPass(?:Match)?[ \t]+[^\n]{1,75}|\bRewriteRule[ \t]+[^\n]{1,75}|\bRewriteCond[ \t]+[^\n]{1,75}|"
                r"\bfrontend[ \t]+[^\s{]+|\bbackend[ \t]+[^\s{]+|\buse_backend[ \t]+[^\n]{1,75}|\bdefault_backend[ \t]+[^\s{]+|\bserver[ \t]+[A-Za-z0-9_.-]+[ \t]+[^\s{;]+|"
                r"\boption[ \t]+http-[^\n]{1,50}|\bacl[ \t]+[^\n]{1,75}|\bhttp-request[ \t]+[^\n]{1,75}|\breverse_proxy[ \t]+[^\n]{1,75}|\bhandle(?:_path)?[ \t]+[^\n{]{1,65}|"
                r"\[program:[^\]\n]{1,40}\]|\bcommand[ \t]*=[ \t]*[^\n]{1,90}|"
                r"\b(?:gunicorn|uwsgi|uvicorn|waitress-serve|hypercorn|daphne|php-fpm|nginx)[ \t]+[^\n;&|]{1,80})"
            )
            is_build_or_shell = name.startswith("dockerfile") or name.endswith(".sh")
            has_embedded_proxy = bool(is_build_or_shell and embedded_proxy_re.search(uncommented))
            pats_to_run = [launcher_pat, proxy_pat] if has_embedded_proxy else ([launcher_pat] if is_build_or_shell else [proxy_pat])
            for pat in pats_to_run:
                for lm in re.finditer(pat, uncommented, re.IGNORECASE | re.MULTILINE):
                    frag = re.sub(r"\s+", " ", lm.group(0)).strip()
                    if not frag:
                        continue
                    if is_build_or_shell and re.match(r"^(?:nginx|server)\b", frag, re.I) and not re.search(r"(?:-c|sites-|:\d+|\d+\.\d+\.\d+\.\d+)", frag):
                        continue
                    entry = f"{Path(src_path).name}: {frag[:100]}"
                    if sec_re.match(frag):
                        high_pri.append(entry)
                    else:
                        low_pri.append(entry)
            for entry in high_pri + low_pri:
                if len(proxy_routes) >= 28:
                    break
                if entry not in proxy_routes:
                    proxy_routes.append(entry)

    for f in files:
        if f["sizeBytes"] > 256_000:
            continue
        ft_low = f["fileType"].lower()
        if any(b in ft_low for b in ("elf ", "pe32", "png ", "jpeg", "gif ", "gzip", "zip archive", "tar archive")):
            continue
        p = Path(f["path"])
        name = p.name.lower()
        if not is_topo_name(f["path"]):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        parse_topo_doc(f["path"], name, text)
    if not compose_services or not proxy_routes:
        for src_path, name, text in iter_archive_text_members(files, is_topo_name):
            parse_topo_doc(src_path, name, text)
    stack_hints: list[str] = []
    if detected_proxies:
        stack_hints.append(f"proxies={','.join(detected_proxies[:4])}")
    if detected_app_servers:
        stack_hints.append(f"appServers={','.join(detected_app_servers[:4])}")
    if detected_frameworks:
        stack_hints.append(f"frameworks={','.join(detected_frameworks[:4])}")
    stack_hints.extend(stack_notes[:3])
    if not compose_services and not proxy_routes and not stack_hints:
        return None
    out: dict = {}
    if compose_services:
        out["composeServices"] = compose_services
    if proxy_routes:
        out["proxyRoutes"] = proxy_routes
    if stack_hints:
        out["stackHints"] = stack_hints
    return out


def extract_web_routes(files: list[dict]) -> list[dict]:
    """Fast (<25ms) multi-language route & security validator/filter extractor."""
    route_exts = (".java", ".kt", ".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".php", ".rb")
    results: list[dict] = []

    spring_map_re = re.compile(
        r"@(Request|Get|Post|Put|Delete|Patch)Mapping\s*(?:\(\s*([^)]{0,100})\))?",
    )
    py_route_re = re.compile(
        r"@\w+\.(route|get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]{1,90})['\"](?:[^)\n]{0,80}?methods\s*=\s*\[([^\]]{1,40})\])?",
        re.IGNORECASE,
    )
    django_path_re = re.compile(r"\b(?:re_)?path\s*\(\s*r?['\"]([^'\"]{1,90})['\"]")
    js_route_re = re.compile(
        r"\b(?:app|router|server|fastify)\.(get|post|put|delete|patch|all|use)\s*\(\s*['\"]([^'\"]{1,90})['\"]",
        re.IGNORECASE,
    )
    go_route_re = re.compile(
        r"\.(?:HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|Any|Use)\s*\(\s*\"([^\"]{1,90})\""
    )
    php_rb_re = re.compile(
        r"(?:Route::(get|post|put|delete|any)\s*\(\s*['\"]([^'\"]{1,90})['\"]|^\s*(get|post|put|delete)\s+['\"]([^'\"]{1,90})['\"]\s+do)",
        re.MULTILINE,
    )
    guard_re = re.compile(
        r"\b(ConstraintValidator|OncePerRequestFilter|WebSecurityConfigurerAdapter|SecurityFilterChain|"
        r"HandlerInterceptor|ControllerAdvice|ExceptionHandler|before_request|after_request|"
        r"csrf|sanitiz\w*|blacklist|blocklist|allowlist|waf|ExpressionParser|SpelExpressionParser|"
        r"VelocityEngine|TemplateEngine|render_template_string|eval\(|pickle\.loads|"
        r"request\.headers|request\.environ|request\.remote_addr|X-Forwarded|X-Real-IP|X-Original-URL|"
        r"X-Rewrite-URL|X-Accel-Redirect|SCRIPT_NAME|PATH_INFO|send_file|send_from_directory|urlparse|urlsplit|abort\()\b",
        re.IGNORECASE,
    )

    def scan_doc(src_path: str, ext: str, text: str) -> None:
        if len(results) >= 12:
            return
        routes: list[str] = []
        if ext in (".java", ".kt"):
            for m in spring_map_re.finditer(text):
                verb = m.group(1).upper()
                inner = (m.group(2) or "").strip()
                pm = re.search(r"['\"]([^'\"]{1,90})['\"]", inner)
                path_s = pm.group(1) if pm else (inner[:50] or "/")
                tag = f"{verb} {path_s}" if verb != "REQUEST" else path_s
                if tag not in routes and len(routes) < 12:
                    routes.append(tag)
        elif ext == ".py":
            for m in py_route_re.finditer(text):
                methods_raw = m.group(3)
                if methods_raw:
                    meths = ",".join(re.findall(r"[A-Za-z]+", methods_raw.upper())[:4])
                    tag = f"{m.group(1).upper()} {m.group(2)} [{meths}]" if meths else f"{m.group(1).upper()} {m.group(2)}"
                else:
                    tag = f"{m.group(1).upper()} {m.group(2)}"
                if tag not in routes and len(routes) < 12:
                    routes.append(tag)
            for m in django_path_re.finditer(text):
                tag = m.group(1)
                if tag not in routes and len(routes) < 12:
                    routes.append(tag)
        elif ext in (".js", ".ts", ".mjs", ".cjs"):
            for m in js_route_re.finditer(text):
                tag = f"{m.group(1).upper()} {m.group(2)}"
                if tag not in routes and len(routes) < 12:
                    routes.append(tag)
        elif ext == ".go":
            for m in go_route_re.finditer(text):
                tag = m.group(1)
                if tag not in routes and len(routes) < 12:
                    routes.append(tag)
        elif ext in (".php", ".rb"):
            for m in php_rb_re.finditer(text):
                verb = (m.group(1) or m.group(3) or "").upper()
                rp = m.group(2) or m.group(4) or ""
                tag = f"{verb} {rp}".strip()
                if tag and tag not in routes and len(routes) < 12:
                    routes.append(tag)

        guards = sorted(set(guard_re.findall(text)))[:8]
        if routes or (guards and re.search(r"(?:controller|filter|waf|security|validator|constraint|interceptor|middleware|auth|handler|servlet|route|app|server|index|main)", Path(src_path).name, re.IGNORECASE)):
            item: dict = {"path": src_path, "routes": routes}
            if guards:
                item["guards"] = guards
            results.append(item)

    scanned = 0
    for f in files:
        if scanned >= 45 or len(results) >= 12:
            break
        if f["sizeBytes"] == 0 or f["sizeBytes"] > 256_000:
            continue
        p = Path(f["path"])
        ext = p.suffix.lower()
        if ext not in route_exts or p.name.lower().endswith((".min.js", ".d.ts")):
            continue
        scanned += 1
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")[:65_536]
        except OSError:
            continue
        scan_doc(f["path"], ext, text)

    if not results:
        for src_path, bname, text in iter_archive_text_members(
            files,
            lambda n: any(n.endswith(e) for e in route_exts) and not n.endswith((".min.js", ".d.ts")),
        ):
            ext = Path(bname).suffix.lower()
            scan_doc(src_path, ext, text[:65_536])
            if len(results) >= 12:
                break
    return results


def inspect_archives(files: list[dict]) -> list[dict]:
    archives: list[dict] = []
    for f in files:
        if len(archives) >= 5:
            break
        p = Path(f["path"])
        lower = p.name.lower()
        if lower.endswith((".zip", ".jar", ".war", ".apk")) and f["sizeBytes"] <= 100_000_000:
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    infos = zf.infolist()
                    file_infos = [i for i in infos if not i.is_dir()]
                    enc = any(bool(i.flag_bits & 0x1) for i in file_infos)
                    sample = [{"name": i.filename[:120], "size": i.file_size} for i in file_infos[:30]]
                    art_exts = sorted({
                        Path(i.filename).suffix.lower()
                        for i in file_infos
                        if Path(i.filename).suffix.lower() in {
                            ".exe", ".dll", ".elf", ".so", ".ko", ".pyc", ".apk", ".dex", ".wasm",
                            ".pcap", ".pcapng", ".sage", ".java", ".class", ".py",
                            ".rs", ".c", ".cc", ".cpp", ".go", ".sol",
                            ".sh", ".conf", ".cfg", ".yml", ".yaml", ".html", ".js", ".ts", ".php", ".rb", ".sql", ".json",
                        }
                    })[:12]
                    entry: dict = {
                        "path": f["path"],
                        "memberCount": len(file_infos),
                        "encrypted": enc,
                        "sampleMembers": sample,
                    }
                    if art_exts:
                        entry["artifactExts"] = art_exts
                    archives.append(entry)
            except Exception:
                pass
        elif re.search(r"\.(?:tar|tar\.gz|tgz|tar\.xz|tar\.bz2)$", lower) and f["sizeBytes"] <= 50_000_000:
            try:
                with tarfile.open(p, "r:*") as tf:
                    members = tf.getmembers()
                    file_members = [m for m in members if not m.isdir()]
                    sample = [{"name": m.name[:120], "size": m.size} for m in file_members[:30]]
                    art_exts = sorted({
                        Path(m.name).suffix.lower()
                        for m in file_members
                        if Path(m.name).suffix.lower() in {
                            ".exe", ".dll", ".elf", ".so", ".ko", ".pyc", ".apk", ".dex", ".wasm",
                            ".pcap", ".pcapng", ".sage", ".java", ".class", ".py",
                            ".rs", ".c", ".cc", ".cpp", ".go", ".sol",
                            ".sh", ".conf", ".cfg", ".yml", ".yaml", ".html", ".js", ".ts", ".php", ".rb", ".sql", ".json",
                        }
                    })[:12]
                    entry = {
                        "path": f["path"],
                        "memberCount": len(file_members),
                        "sampleMembers": sample,
                    }
                    if art_exts:
                        entry["artifactExts"] = art_exts
                    archives.append(entry)
            except Exception:
                pass
        elif lower.endswith(".7z") and f["sizeBytes"] <= 100_000_000:
            out = run_cmd(["7z", "l", "-slt", str(p)], timeout=5)
            paths_7z = re.findall(r"^Path = (.+)$", out, re.MULTILINE)[1:]
            if paths_7z:
                archives.append({
                    "path": f["path"],
                    "memberCount": len(paths_7z),
                    "encrypted": "Encrypted = +" in out,
                    "sampleMembers": [{"name": nm[:120], "size": 0} for nm in paths_7z[:30]],
                })
    return archives


def inspect_pcaps(files: list[dict]) -> list[dict]:
    pcaps: list[dict] = []
    deadline = time.monotonic() + 15.0
    for f in files:
        if len(pcaps) >= 3 or time.monotonic() >= deadline:
            break
        lower = f["path"].lower()
        ft_low = f["fileType"].lower()
        if not (lower.endswith((".pcap", ".pcapng", ".cap")) or "pcap" in ft_low or "capture file" in ft_low):
            continue
        if f["sizeBytes"] > 60_000_000:
            pcaps.append({"path": f["path"], "note": f"large capture ({f['sizeBytes']}B)"})
            continue
        rem = max(1, int(deadline - time.monotonic()))
        phs = run_cmd(["tshark", "-r", f["path"], "-q", "-z", "io,phs"], timeout=min(4, rem))
        protos = re.findall(r"^\s*([a-z0-9_.-]+)\s+frames:(\d+)\s+bytes:(\d+)", phs, re.MULTILINE)
        proto_summary = [f"{pr}({fr}f)" for pr, fr, _ in protos[:12]]
        http_reqs: list[str] = []
        dns_q: list[str] = []
        if time.monotonic() < deadline - 1.0:
            http_out = run_cmd(
                ["tshark", "-r", f["path"], "-Y", "http.request", "-T", "fields", "-e", "http.request.method", "-e", "http.host", "-e", "http.request.uri"],
                timeout=min(4, max(1, int(deadline - time.monotonic()))),
            )
            http_reqs = [line.strip().replace("\t", " ")[:120] for line in http_out.splitlines() if line.strip()][:8]
        if time.monotonic() < deadline - 1.0:
            dns_out = run_cmd(
                ["tshark", "-r", f["path"], "-Y", "dns.qry.name", "-T", "fields", "-e", "dns.qry.name"],
                timeout=min(4, max(1, int(deadline - time.monotonic()))),
            )
            dns_q = list(dict.fromkeys(line.strip()[:100] for line in dns_out.splitlines() if line.strip()))[:8]
        entry: dict = {"path": f["path"]}
        if proto_summary:
            entry["protocols"] = proto_summary
        if http_reqs:
            entry["httpRequests"] = http_reqs
        if dns_q:
            entry["dnsQueries"] = dns_q
        pcaps.append(entry)
    return pcaps


def describe_json_val(val) -> str | None:
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        if abs(val) <= 1_000_000:
            return str(val)
        return f"~{val.bit_length()}b"
    if isinstance(val, str):
        if len(val) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", val):
            return f"hex({len(val)//2}B)"
        if len(val) <= 24:
            return repr(val)
        return f"str({len(val)}c)"
    if isinstance(val, list):
        if not val:
            return "list(0)"
        first = val[0]
        if isinstance(first, list):
            sample_b = ""
            if first and isinstance(first[0], int):
                sample_b = f", ~{max(1, abs(first[0]).bit_length())}b"
            return f"mat({len(val)}x{len(first)}{sample_b})"
        if isinstance(first, int):
            max_b = max(abs(x).bit_length() for x in val[:16] if isinstance(x, int))
            return f"vec({len(val)}, ~{max_b}b)"
        return f"list({len(val)})"
    if isinstance(val, dict):
        return f"dict({len(val)} keys)"
    return None


def summarize_crypto(files: list[dict]) -> list[dict]:
    summaries: list[dict] = []
    crypto_mod_re = re.compile(
        r"\b(Crypto|Cryptodome|cryptography|sage|fpylll|flint|galois|fastecdsa|ecdsa|z3|gmpy2|sympy|hashlib|hmac|random|secrets|numpy|scipy)\b"
    )
    jail_re = re.compile(
        r"\b(RestrictedUnpickler|unpickle|pickle\.loads|addaudithook|__builtins__|ast\.parse|eval\(|exec\(|compile\()\b"
    )
    prim_pats = [
        ("RSA", r"\b(?:pow\([^,]+,\s*e\s*,\s*n\)|getPrime|bytes_to_long|long_to_bytes|RSA\.import|PKCS1)\b"),
        ("ECC", r"\b(?:EllipticCurve|ECDSA|secp256|ed25519|Point\()\b"),
        ("Lattice", r"\b(?:LLL|BKZ|fpylll|small_roots|IntegerMatrix|closest_vector)\b"),
        ("Poly/GF", r"\b(?:PolynomialRing|GF\(|Zmod\(|GF2|crc32)\b"),
        ("Symmetric", r"\b(?:AES\.new|ChaCha20|DES\.new|MODE_CBC|MODE_ECB|MODE_CTR|MODE_GCM)\b"),
        ("PRNG", r"\b(?:random\.getrandbits|Mersenne|MT19937|LCG)\b"),
    ]
    non_py_crypto_mod_re = re.compile(
        r"(?:\bextern\s+crate\s+(rand|hex|aes|rsa|sha2?|hmac|ring|openssl|num_bigint|chacha20)\b|"
        r"\buse\s+(rand|hex|aes|rsa|sha2?|hmac|ring|openssl|num_bigint|chacha20)\b|"
        r"#include\s*[<\"](openssl/[a-z0-9_.-]+|gmp\.h|flint/[a-z0-9_.-]+|sodium\.h)[>\"]|"
        r"\"crypto/([a-z0-9_]+)\")",
        re.IGNORECASE,
    )
    non_py_prim_pats = [
        ("Stream/XOR", r"\b(?:rc4|ksa|prga|keystream|sbox|xor_?swap)\b|\^=\s*[a-zA-Z0-9_\[\]]+", re.IGNORECASE),
        ("Symmetric", r"\b(?:AES|DES|CBC|CTR|GCM|ECB)\b", 0),
        ("Symmetric", r"\b(?:ChaCha20|Salsa20|Blowfish)\b", re.IGNORECASE),
        ("PRNG", r"\b(?:rand::random|thread_rng|mt19937|xorshift|lcg)\b", re.IGNORECASE),
    ]

    def _scan_crypto_text(src_path: str, lower: str, text: str) -> None:
        if len(summaries) >= 10:
            return
        is_py_sage = lower.endswith((".py", ".sage"))
        if is_py_sage:
            imports = sorted(set(crypto_mod_re.findall(text)))[:10]
            jails = sorted(set(jail_re.findall(text)))[:6]
            prims = [tag for tag, pat in prim_pats if re.search(pat, text)]
        else:
            raw_imps = [next(g for g in m if g) for m in non_py_crypto_mod_re.findall(text) if any(m)]
            imports = sorted(set(raw_imps))[:10]
            jails = []
            prims = [
                tag
                for tag, pat in prim_pats
                if re.search(pat, text) and (tag != "Poly/GF" or re.search(r"\b(?:PolynomialRing|GF\(|Zmod\(|GF2)\b", text))
            ]
            for tag, pat, flg in non_py_prim_pats:
                if tag not in prims and re.search(pat, text, flg):
                    prims.append(tag)
        if not imports and not jails and not prims and not lower.endswith(".sage"):
            return
        defs = re.findall(r"^(?:pub\s+)?(?:async\s+)?(?:def|class|fn|func)\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE)[:12]
        params_found: list[str] = []
        for pm in re.finditer(
            r"^(?:const\s+|static\s+|#define\s+)?([A-Z][A-Z0-9_]{0,18})(?:\s*:\s*[A-Za-z0-9_]+)?\s*(?:=|\s)\s*(0x[0-9a-fA-F]+|\d{1,12})\b",
            text,
            re.MULTILINE,
        ):
            k_name, k_val = pm.group(1), pm.group(2)
            if k_name in ("BITS", "KEY_SIZE", "KEY_BITS", "ROUNDS", "MAX_QUERIES", "N_QUERIES", "QUERIES", "LIMIT", "DEGREE", "DIM", "MODULUS", "E", "P", "Q", "N", "B", "K", "T", "M", "L", "BLOCK_SIZE") or any(tok in k_name for tok in ("BIT", "ROUND", "QUERY", "QUERIES", "LIMIT", "MAX", "SIZE", "MOD", "DIM")):
                tag = f"{k_name}={k_val}"
                if tag not in params_found and len(params_found) < 8:
                    params_found.append(tag)
        al_m = re.search(r"signal\.alarm\(\s*(\d+)\s*\)", text)
        if al_m and len(params_found) < 8:
            params_found.append(f"alarm={al_m.group(1)}s")
        framing_cues: list[str] = []
        for ftag, fpat in (
            ("json", r"\bjson\.(?:loads|dumps)\b"),
            ("hex", r"(?:\.hex\(\)|bytes\.fromhex|unhexlify|hexlify|\bhex::encode\b)"),
            ("base64", r"\b(?:b64decode|b64encode|base64\.)"),
            ("pickle", r"\b(?:pickle|marshal)\.(?:loads|dumps)\b"),
            ("struct", r"\bstruct\.(?:pack|unpack)\b"),
        ):
            if re.search(fpat, text):
                framing_cues.append(ftag)
        item: dict = {"path": src_path, "imports": imports, "defs": defs}
        if prims:
            item["primitives"] = prims
        if jails:
            item["sandboxPrimitives"] = jails
        if params_found:
            item["params"] = params_found
        if framing_cues:
            item["framing"] = framing_cues
        summaries.append(item)

    # Scan Python/Sage/PEM/JSON first so multi-file C/Rust/Go repos never saturate the 10-item cap before crypto specs
    def _crypto_scan_priority(entry: dict) -> int:
        nm = Path(entry["path"]).name.lower()
        if nm.endswith((".py", ".sage")):
            return 0
        if nm.endswith((".pem", ".pub", ".key", ".json")):
            return 1
        return 2

    for f in sorted(files, key=_crypto_scan_priority):
        if len(summaries) >= 10:
            break
        p = Path(f["path"])
        lower = p.name.lower()
        is_py_sage = lower.endswith((".py", ".sage"))
        if (is_py_sage or lower.endswith((".rs", ".c", ".cc", ".cpp", ".go"))) and 0 < f["sizeBytes"] <= 262_144:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")[:65_536]
            except OSError:
                continue
            _scan_crypto_text(f["path"], lower, text)
        elif lower.endswith((".pem", ".pub", ".key")) and 0 < f["sizeBytes"] <= 65_536:
            pem_info = run_cmd(["openssl", "pkey", "-pubin", "-in", str(p), "-text", "-noout"], timeout=3)
            if "Public-Key" not in pem_info:
                pem_info = run_cmd(["openssl", "pkey", "-in", str(p), "-text", "-noout"], timeout=3)
            key_line = next((l.strip() for l in pem_info.splitlines() if "Key:" in l or "Exponent:" in l or "ASN1 OID:" in l), "")
            if key_line:
                summaries.append({"path": f["path"], "vars": [key_line[:100]]})
        elif lower.endswith(".json") and 0 < f["sizeBytes"] <= 2_000_000 and p.name.lower() not in ("package.json", "package-lock.json", "composer.json", "tsconfig.json"):
            try:
                obj = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(obj, dict):
                    var_notes: list[str] = []
                    for k, v in list(obj.items())[:12]:
                        desc = describe_json_val(v)
                        if desc:
                            var_notes.append(f"{k}={desc}")
                    if var_notes:
                        summaries.append({"path": f["path"], "vars": var_notes})
            except Exception:
                pass
        elif (
            lower.endswith((".txt", ".out", ".log", ".dat"))
            or (
                "ASCII text" in f["fileType"]
                and "." not in p.name
                and lower not in ("gradlew", "mvnw", "makefile", "dockerfile", "caddyfile", "license", "readme", "procfile")
            )
        ) and 0 < f["sizeBytes"] <= 2_000_000:
            try:
                with p.open("rb") as fp:
                    raw = fp.read(65_536)
                text = raw.decode("utf-8", errors="ignore")
            except OSError:
                continue
            var_notes = []
            for m in re.finditer(
                r'^\s*["\']?([A-Za-z_][A-Za-z0-9_]{0,20})["\']?\s*[:=]\s*(0x[0-9a-fA-F]+|-?\d+|["\']?[0-9a-fA-F]{32,}["\']?|\[|\{|\()',
                text,
                re.MULTILINE,
            ):
                name_v, val = m.group(1), m.group(2).strip("'\"")
                if val.startswith("0x"):
                    var_notes.append(f"{name_v}({(len(val)-2)*4}b hex)")
                elif re.fullmatch(r"-?\d+", val):
                    ival = int(val)
                    if abs(ival) <= 1_000_000:
                        var_notes.append(f"{name_v}={ival}")
                    else:
                        var_notes.append(f"{name_v}(~{ival.bit_length()}b)")
                elif len(val) >= 32 and re.fullmatch(r"[0-9a-fA-F]+", val):
                    var_notes.append(f"{name_v}(hex {len(val)//2}B)")
                else:
                    var_notes.append(f"{name_v}({val}...)")
                if len(var_notes) >= 12:
                    break
            if var_notes:
                summaries.append({"path": f["path"], "vars": var_notes})
    if not summaries:
        for src_path, bname, text in iter_archive_text_members(
            files, lambda nm: nm.endswith((".py", ".sage", ".rs", ".c", ".cc", ".cpp", ".go"))
        ):
            _scan_crypto_text(src_path, bname, text[:65_536])
            if len(summaries) >= 6:
                break
    return summaries


def extract_components(files: list[dict]) -> list[dict]:
    comps: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(product: str, version: str, source_file: str) -> None:
        p = product.strip().lower()
        v = version.strip().lstrip("^~>=<! ")
        if not p or not v or not re.match(r"^[0-9]", v) or len(comps) >= 40:
            return
        if (p, v) in seen:
            return
        seen.add((p, v))
        comps.append({"product": p, "version": v, "sourceFile": source_file})

    SHELL_MANIFEST_NAMES = ("setup.sh", "entrypoint.sh", "start.sh", "run.sh", "install.sh", "build.sh")

    def is_manifest_name(name: str) -> bool:
        return bool(
            name in ("package.json", "go.mod", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml", "cargo.toml", *SHELL_MANIFEST_NAMES)
            or re.match(r"^requirements.*\.txt$", name)
            or name == "dockerfile"
            or name.startswith("dockerfile.")
            or re.match(r"^(?:docker-compose(?:\.[^/]+)?|compose)\.ya?ml$", name)
        )

    def is_app_manifest_name(name: str) -> bool:
        return is_manifest_name(name) and not bool(re.match(r"^(?:docker-compose(?:\.[^/]+)?|compose)\.ya?ml$", name))

    def parse_manifest(src_path: str, name: str, text: str) -> None:
        if name == "package.json":
            try:
                pkg = json.loads(text)
                for sec in ("dependencies", "devDependencies"):
                    deps = pkg.get(sec)
                    if isinstance(deps, dict):
                        for k, v in deps.items():
                            if isinstance(v, str):
                                add(k, v, src_path)
            except Exception:
                pass
        elif re.match(r"^requirements.*\.txt$", name):
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=)\s*([0-9][A-Za-z0-9._-]*)", line)
                if m:
                    add(m.group(1), m.group(2), src_path)
        elif name == "dockerfile" or name.startswith("dockerfile.") or name in SHELL_MANIFEST_NAMES:
            joined_text = re.sub(r"\\[ \t]*\r?\n", " ", text)
            # Resolve simple ARG/ENV/shell version variable assignments (e.g. `ARG VER=20.0.4`, `ENV A=1 B=2`, `ENV VER 20.0.4`)
            env_vars: dict[str, str] = {}
            for ln_v in joined_text.splitlines():
                stripped_v = ln_v.strip()
                if not stripped_v or stripped_v.startswith("#"):
                    continue
                if re.match(r"^(?:ARG|ENV|export)\s+", stripped_v):
                    rest_v = re.sub(r"^(?:ARG|ENV|export)\s+", "", stripped_v)
                    kv_matches = list(re.finditer(r"([A-Za-z_][A-Za-z0-9_]{1,40})\s*=\s*['\"]?([0-9][A-Za-z0-9._:~+-]*)['\"]?", rest_v))
                    if kv_matches:
                        for vm in kv_matches:
                            env_vars[vm.group(1)] = vm.group(2)
                    elif stripped_v.startswith("ENV"):
                        sp_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]{1,40})\s+['\"]?([0-9][A-Za-z0-9._:~+-]*)['\"]?(?:\s|$|#)", rest_v)
                        if sp_m:
                            env_vars[sp_m.group(1)] = sp_m.group(2)
                else:
                    sh_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]{1,40})\s*=\s*['\"]?([0-9][A-Za-z0-9._:~+-]*)['\"]?(?:\s|$|#)", stripped_v)
                    if sh_m:
                        env_vars[sh_m.group(1)] = sh_m.group(2)
            if env_vars:
                def _sub_var(m_var: re.Match) -> str:
                    key = m_var.group(1) or m_var.group(2)
                    return env_vars.get(key, m_var.group(0))
                joined_text = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _sub_var, joined_text)
            if name == "dockerfile" or name.startswith("dockerfile."):
                for m in re.finditer(r"^FROM\s+(?:--[a-z0-9_-]+=\S+\s+)*([^\s:@]+):([^\s@]+)", joined_text, re.MULTILINE | re.IGNORECASE):
                    add(m.group(1), m.group(2), src_path)
            # Normalize Docker JSON exec-form `RUN [--mount=...] ["pip", ...]` lines into space-separated form for package extraction
            pkg_scan_lines: list[str] = []
            for ln_p in joined_text.splitlines():
                m_exec = re.match(r"^\s*RUN\s+(?:--[a-z0-9_-]+=\S+\s+)*(\[.*\])\s*$", ln_p, re.IGNORECASE)
                if m_exec:
                    try:
                        arr = json.loads(m_exec.group(1))
                        if isinstance(arr, list) and all(isinstance(x, str) for x in arr):
                            pkg_scan_lines.append("RUN " + " ".join(arr))
                            continue
                    except Exception:
                        pass
                pkg_scan_lines.append(ln_p)
            pkg_scan_text = "\n".join(pkg_scan_lines)
            for m in re.finditer(r"(?:(?:python3?(?:\.\d+)?[ \t]+-m[ \t]+)?(?:\b|/)pip(?:3(?:\.\d+)?)?(?:[ \t]+(?!install\b)[^\s;&|]+){0,6}[ \t]+install\b([^\n;&|]*))", pkg_scan_text):
                for pm in re.finditer(r"([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=)\s*([0-9][A-Za-z0-9._-]*)", m.group(1)):
                    add(pm.group(1), pm.group(2), src_path)
            for m in re.finditer(r"\bnpm(?:[ \t]+(?!install\b|i\b)[^\s;&|]+){0,4}[ \t]+(?:install|i)\b([^\n;&|]*)", pkg_scan_text):
                for pm in re.finditer(r"(@?[A-Za-z0-9_./-]+)@([0-9][0-9A-Za-z._-]*)", m.group(1)):
                    add(pm.group(1), pm.group(2), src_path)
            for m in re.finditer(r"\bapt(?:-get)?(?:[ \t]+(?!install\b)[^\s;&|]+){0,4}[ \t]+install\b([^\n;&|]*)", pkg_scan_text):
                for pm in re.finditer(r"\b([a-z0-9][a-z0-9+.-]{1,40})=([0-9][0-9A-Za-z._:~+-]*)", m.group(1)):
                    add(pm.group(1), pm.group(2), src_path)
        elif re.match(r"^(?:docker-compose(?:\.[^/]+)?|compose)\.ya?ml$", name):
            for m in re.finditer(r"^\s*image\s*:\s*['\"]?([^\s:@'\"]+):([^\s@'\"]+)['\"]?", text, re.MULTILINE):
                add(m.group(1), m.group(2), src_path)
        elif name == "go.mod":
            for m in re.finditer(r"^\s*([a-zA-Z0-9._/-]+)\s+v([0-9][^\s]+)", text, re.MULTILINE):
                add(m.group(1), m.group(2), src_path)
        elif name == "composer.json":
            try:
                pkg = json.loads(text)
                req = pkg.get("require")
                if isinstance(req, dict):
                    for k, v in req.items():
                        if isinstance(v, str):
                            add(k, v, src_path)
            except Exception:
                pass
        elif name == "pom.xml":
            clean_xml = re.sub(r"<!--[\s\S]*?-->", "", text)
            props: dict[str, str] = {}
            pm_blk = re.search(r"<properties>([\s\S]*?)</properties>", clean_xml, re.IGNORECASE)
            if pm_blk:
                for pm in re.finditer(r"<([A-Za-z0-9._-]+)>([^<]+)</\1>", pm_blk.group(1)):
                    props[pm.group(1)] = pm.group(2).strip()
            for blk in re.finditer(r"<(?:dependency|parent)>([\s\S]*?)</(?:dependency|parent)>", clean_xml, re.IGNORECASE):
                art = re.search(r"<artifactId>([^<]+)</artifactId>", blk.group(1), re.IGNORECASE)
                ver = re.search(r"<version>([^<]+)</version>", blk.group(1), re.IGNORECASE)
                if art and ver:
                    vr = ver.group(1).strip()
                    vm = re.match(r"^\$\{([^}]+)\}$", vr)
                    add(art.group(1), props.get(vm.group(1), vr) if vm else vr, src_path)
        elif name in ("build.gradle", "build.gradle.kts"):
            for m in re.finditer(r"\bid\s*\(?\s*['\"]([A-Za-z0-9._-]+)['\"]\s*\)?\s+version\s+['\"]([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(1), m.group(2), src_path)
            for m in re.finditer(r"['\"]([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(2), m.group(3), src_path)
            sb_m = re.search(r"springBootVersion\s*=\s*['\"]([0-9][A-Za-z0-9._-]*)['\"]", text)
            if sb_m:
                add("spring-boot", sb_m.group(1), src_path)
        elif name == "pyproject.toml":
            for m in re.finditer(r"['\"]([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=)\s*([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(1), m.group(2), src_path)
        elif name == "cargo.toml":
            for m in re.finditer(r"^([A-Za-z0-9_-]+)\s*=\s*(?:\{\s*version\s*=\s*)?\"([0-9][^\"]*)\"", text, re.MULTILINE):
                add(m.group(1), m.group(2), src_path)

    found_app_manifest = False
    for f in files:
        path = Path(f["path"])
        name = path.name.lower()
        if f["sizeBytes"] > 512_000 or not is_manifest_name(name):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        before_cnt = len(comps)
        parse_manifest(f["path"], name, text)
        if is_app_manifest_name(name):
            if name not in SHELL_MANIFEST_NAMES or len(comps) > before_cnt:
                found_app_manifest = True
    if not found_app_manifest or not comps:
        for src_path, name, text in iter_archive_text_members(files, is_manifest_name):
            parse_manifest(src_path, name, text)
    return comps


def parse_html_hints(body: str) -> dict:
    out: dict = {}
    tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if tm:
        title = re.sub(r"\s+", " ", tm.group(1)).strip()[:120]
        if title:
            out["htmlTitle"] = title
    forms = []
    for fm in re.finditer(r"<form\b([^>]*)>([\s\S]*?)</form>", body, re.IGNORECASE):
        attrs, inner = fm.group(1), fm.group(2)
        act = re.search(r"action\s*=\s*['\"]?([^'\"\s>]+)", attrs, re.IGNORECASE)
        meth = re.search(r"method\s*=\s*['\"]?([^'\"\s>]+)", attrs, re.IGNORECASE)
        fields = []
        for inp in re.finditer(r"<(?:input|textarea|select)\b([^>]*)>", inner, re.IGNORECASE):
            ia = inp.group(1)
            nm = re.search(r"name\s*=\s*['\"]?([^'\"\s>]+)", ia, re.IGNORECASE)
            tp = re.search(r"type\s*=\s*['\"]?([^'\"\s>]+)", ia, re.IGNORECASE)
            if nm and len(fields) < 10:
                fields.append(f"{nm.group(1)}:{tp.group(1).lower() if tp else 'text'}")
        fobj: dict = {"action": act.group(1) if act else "", "method": (meth.group(1) if meth else "GET").upper()}
        if fields:
            fobj["fields"] = fields
        forms.append(fobj)
        if len(forms) >= 6:
            break
    if forms:
        out["forms"] = forms
    scripts = re.findall(r"<script\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"]", body, re.IGNORECASE)[:10]
    if scripts:
        out["scripts"] = scripts
    return out


def probe_target(url: str | None, host: str | None, port: int | None) -> dict | None:
    if url:
        redirects: list[dict] = []
        redirect_cookies: list[str] = []
        jar = http.cookiejar.CookieJar()

        class RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if len(redirects) < 5:
                    redirects.append({"status": code, "location": str(headers.get("Location", newurl))[:200]})
                if headers is not None:
                    for sc in headers.get_all("Set-Cookie") or []:
                        if len(redirect_cookies) < 12:
                            redirect_cookies.append(str(sc))
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        handlers: list = [urllib.request.HTTPCookieProcessor(jar), RecordingRedirectHandler()]
        if url.lower().startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0 Safari/537.36"},
        )
        last_err = ""
        for attempt in range(3):
            redirects.clear()
            redirect_cookies.clear()
            try:
                with opener.open(req, timeout=5) as resp:
                    raw_body = resp.read(8192).decode("utf-8", errors="replace")
                    set_cookies = list(resp.headers.get_all("Set-Cookie") or [])
                    seen_ck = {c.split("=", 1)[0].strip() for c in set_cookies if "=" in c}
                    for sc in redirect_cookies:
                        k = sc.split("=", 1)[0].strip()
                        if k and k not in seen_ck:
                            seen_ck.add(k)
                            set_cookies.append(sc)
                    for ck in jar:
                        if ck.name not in seen_ck:
                            seen_ck.add(ck.name)
                            set_cookies.append(f"{ck.name}={ck.value}")
                    res: dict = {
                        "reachable": True,
                        "httpStatus": resp.status,
                        "finalUrl": resp.geturl()[:300],
                        "headers": {k.lower(): v for k, v in resp.headers.items()},
                        "bodySnippet": raw_body[:1024],
                    }
                    if set_cookies:
                        res["setCookies"] = [c[:160] for c in set_cookies[:6]]
                    if redirects:
                        res["redirectChain"] = redirects
                    res.update(parse_html_hints(raw_body))
                    return res
            except urllib.error.HTTPError as e:
                raw_body = ""
                try:
                    raw_body = e.read(4096).decode("utf-8", errors="replace")
                except Exception:
                    pass
                set_cookies = list((e.headers.get_all("Set-Cookie") or []) if e.headers else [])
                seen_ck = {c.split("=", 1)[0].strip() for c in set_cookies if "=" in c}
                for sc in redirect_cookies:
                    k = sc.split("=", 1)[0].strip()
                    if k and k not in seen_ck:
                        seen_ck.add(k)
                        set_cookies.append(sc)
                for ck in jar:
                    if ck.name not in seen_ck:
                        seen_ck.add(ck.name)
                        set_cookies.append(f"{ck.name}={ck.value}")
                res = {
                    "reachable": True,
                    "httpStatus": e.code,
                    "finalUrl": e.geturl()[:300] if hasattr(e, "geturl") else url,
                    "headers": {k.lower(): v for k, v in e.headers.items()} if e.headers else {},
                    "bodySnippet": raw_body[:1024],
                }
                if set_cookies:
                    res["setCookies"] = [c[:160] for c in set_cookies[:6]]
                if redirects:
                    res["redirectChain"] = redirects
                res.update(parse_html_hints(raw_body))
                return res
            except Exception as e:
                last_err = str(e)
                if attempt < 2:
                    time.sleep(1.5)
        return {"reachable": False, "banner": last_err}

    if host and port:
        last_err = ""
        for attempt in range(3):
            try:
                with socket.create_connection((host, port), timeout=5) as sock:
                    sock.settimeout(1.8)
                    chunks: list[bytes] = []
                    total = 0
                    closed_by_peer = False
                    while total < 8192:
                        try:
                            chunk = sock.recv(4096)
                            if not chunk:
                                closed_by_peer = True
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                            sock.settimeout(0.35)
                        except socket.timeout:
                            break
                    initial_closed = closed_by_peer
                    sent_newline_poke = False
                    # If banner is silent and socket is still open, send a single newline to detect prompt-after-input services
                    if not chunks and not initial_closed:
                        sent_newline_poke = True
                        try:
                            sock.sendall(b"\n")
                            sock.settimeout(0.8)
                            chunk = sock.recv(4096)
                            if chunk:
                                chunks.append(chunk)
                            else:
                                closed_by_peer = True
                        except Exception:
                            pass
                    raw_b = b"".join(chunks)
                    data = raw_b.decode("utf-8", errors="replace")
                    out_tcp: dict = {
                        "reachable": True,
                        "banner": data,
                        "bannerBytes": len(raw_b),
                        "closedByPeer": closed_by_peer,
                    }
                    if sent_newline_poke and raw_b:
                        out_tcp["bannerRequiresNewline"] = True
                    if not raw_b and initial_closed:
                        # Retry once sending a newline immediately on connect to distinguish immediate EOF vs silent-input
                        try:
                            with socket.create_connection((host, port), timeout=2.5) as sock2:
                                sock2.sendall(b"\n")
                                sock2.settimeout(0.8)
                                c2 = sock2.recv(4096)
                                if c2:
                                    raw_b = c2
                                    out_tcp["banner"] = c2.decode("utf-8", errors="replace")
                                    out_tcp["bannerBytes"] = len(c2)
                                    out_tcp["bannerRequiresNewline"] = True
                                    out_tcp["closedByPeer"] = False
                                else:
                                    out_tcp["immediateEofOnConnect"] = True
                        except Exception:
                            out_tcp["immediateEofOnConnect"] = True
                    elif 0 < len(raw_b) <= 4096:
                        # Quick 2nd connection with matching timeouts to detect static vs ephemeral per-connection state/keys
                        try:
                            with socket.create_connection((host, port), timeout=2.5) as sock2:
                                if sent_newline_poke:
                                    sock2.sendall(b"\n")
                                sock2.settimeout(1.8)
                                c2_chunks: list[bytes] = []
                                c2_tot = 0
                                while c2_tot < 4096:
                                    try:
                                        ch2 = sock2.recv(4096)
                                        if not ch2:
                                            break
                                        c2_chunks.append(ch2)
                                        c2_tot += len(ch2)
                                        sock2.settimeout(0.35)
                                    except socket.timeout:
                                        break
                                raw_b2 = b"".join(c2_chunks)
                                if raw_b2:
                                    out_tcp["sessionState"] = "static" if raw_b2 == raw_b else "ephemeral_per_connection"
                        except Exception:
                            pass
                    if raw_b:
                        out_tcp["endsWithNewline"] = raw_b.endswith(b"\n")
                        tail_slice = raw_b[-48:] if len(raw_b) > 48 else raw_b
                        out_tcp["promptTailRepr"] = repr(tail_slice.decode("utf-8", errors="replace"))
                    return out_tcp
            except Exception as e:
                last_err = str(e)
                if attempt < 2:
                    time.sleep(1.5)
        return {"reachable": False, "banner": last_err}
    return None


def inspect_git_repos(root: Path) -> list[dict]:
    repos: list[dict] = []
    candidates = [root]
    try:
        for child in sorted(root.iterdir()):
            if child.is_dir() and child.name not in ALWAYS_SKIP_DIRS:
                candidates.append(child)
    except OSError:
        pass
    for cand in candidates[:12]:
        git_dir = cand / ".git"
        if not git_dir.exists():
            continue
        rel = str(cand.relative_to(root))
        disp = "/work" if rel == "." else f"/work/{rel}"
        cnt_raw = run_cmd(["git", "-C", str(cand), "rev-list", "--all", "--count"], timeout=2).strip()
        log_raw = run_cmd(["git", "-C", str(cand), "log", "--all", "--oneline", "-n", "5"], timeout=2).strip()
        entry: dict = {"path": disp}
        if cnt_raw.isdigit():
            entry["commits"] = int(cnt_raw)
        if log_raw:
            entry["recent"] = [ln.strip()[:80] for ln in log_raw.splitlines() if ln.strip()][:5]
        repos.append(entry)
        if len(repos) >= 3:
            break
    return repos


def inspect_sqlite_dbs(files: list[dict]) -> list[dict]:
    dbs: list[dict] = []
    for f in files:
        if len(dbs) >= 3:
            break
        lower = f["path"].lower()
        ft_low = f["fileType"].lower()
        if not (lower.endswith((".db", ".sqlite", ".sqlite3")) or "sqlite" in ft_low):
            continue
        if f["sizeBytes"] > 50_000_000:
            continue
        try:
            conn = sqlite3.connect(f"file:{f['path']}?mode=ro", uri=True, timeout=1.5)
            try:
                rows = conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 10"
                ).fetchall()
                tables = []
                for name, sql in rows:
                    cols = ""
                    if sql and "(" in sql:
                        cols = re.sub(r"\s+", " ", sql[sql.find("(") :]).strip()[:90]
                    tables.append(f"{name}{cols}")
                if tables:
                    dbs.append({"path": f["path"], "tables": tables})
            finally:
                conn.close()
        except Exception:
            continue
    return dbs


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work-dir", default="/work")
    parser.add_argument("--target-url", default=os.environ.get("TARGET_URL"))
    parser.add_argument("--target-host", default=os.environ.get("TARGET_HOST"))
    parser.add_argument(
        "--target-port",
        type=int,
        default=int(os.environ["TARGET_PORT"]) if os.environ.get("TARGET_PORT") else None,
    )
    args = parser.parse_args()

    root = Path(args.work_dir)
    files = collect_files(root) if root.exists() else []
    binaries, bundled_libs = inspect_binaries_and_libs(files)
    pwn_env = prepare_pwn_env(binaries, bundled_libs)
    workspace_map = build_workspace_map(files)
    web_topology = extract_web_topology(files)
    web_routes = extract_web_routes(files)
    archives = inspect_archives(files)
    pcaps = inspect_pcaps(files)
    crypto_summary = summarize_crypto(files)
    git_repos = inspect_git_repos(root) if root.exists() else []
    sqlite_schemas = inspect_sqlite_dbs(files)
    components = extract_components(files)
    target_probe = probe_target(args.target_url, args.target_host, args.target_port)

    summary_parts = [f"files={len(files)}", f"binaries={len(binaries)}", f"components={len(components)}"]
    if bundled_libs:
        summary_parts.append(f"bundled_libs={len(bundled_libs)}")
    if archives:
        summary_parts.append(f"archives={len(archives)}")
    if pcaps:
        summary_parts.append(f"pcaps={len(pcaps)}")
    if git_repos:
        summary_parts.append(f"git_repos={len(git_repos)}")
    if sqlite_schemas:
        summary_parts.append(f"sqlite={len(sqlite_schemas)}")
    if target_probe is not None:
        summary_parts.append(f"target_reachable={target_probe['reachable']}")

    result: dict = {
        "files": files,
        "binaries": binaries,
        "components": components,
        "targetProbe": target_probe,
        "rawSummary": ", ".join(summary_parts),
    }
    if bundled_libs:
        result["bundledLibs"] = bundled_libs
    if pwn_env:
        result["pwnEnv"] = pwn_env
    if workspace_map:
        result["workspaceMap"] = workspace_map
    if web_topology:
        result["webTopology"] = web_topology
    if web_routes:
        result["webRoutes"] = web_routes
    if archives:
        result["archives"] = archives
    if pcaps:
        result["pcaps"] = pcaps
    if crypto_summary:
        result["cryptoSummary"] = crypto_summary
    if git_repos:
        result["gitRepos"] = git_repos
    if sqlite_schemas:
        result["sqliteSchemas"] = sqlite_schemas

    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
