#!/usr/bin/env python3
"""
Deterministic Phase 0 Recon Probe for ClapTheFlag (0 LLM tokens).
Inspects /work attachments, ELF/PE protections & bundled libc versions, multi-file web topology,
read-only archive TOCs, crypto parameter summaries, manifest component versions, and target probes.
Outputs a single JSON document to stdout.
"""
import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

SKIP_DIRS = {".orig", ".logs", ".sub", "node_modules", ".git", "__pycache__", ".venv", "venv"}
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
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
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
    if re.search(r"(?:^libc[-._]|^ld-linux|^ld-musl|\.so(?:\.\d+)*$)", name):
        return "ELF" in ft
    return False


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
            notes = run_cmd(["readelf", "-n", path], timeout=4)
            bid_m = re.search(r"Build ID:\s*([0-9a-fA-F]+)", notes)
            glibc_ver = None
            if f["sizeBytes"] <= 12_000_000:
                try:
                    raw = Path(path).read_bytes()
                    gm = re.search(rb"GNU C Library[^\x00\n]{0,120}", raw)
                    if gm:
                        glibc_ver = gm.group(0).decode("ascii", errors="ignore").strip()
                except OSError:
                    pass
            entry: dict = {"path": path}
            if glibc_ver:
                entry["glibcVersion"] = glibc_ver
            if bid_m:
                entry["buildId"] = bid_m.group(1)
            bundled_libs.append(entry)
            continue

        if len(binaries) >= 10:
            continue

        checksec_raw = run_cmd(["checksec", f"--file={path}"], timeout=5).strip()
        checksec_out = ANSI_RE.sub("", checksec_raw)
        if not checksec_out:
            checksec_out = run_cmd(["readelf", "-h", "-l", path], timeout=5)[:1000]
        ldd_out = run_cmd(["ldd", path], timeout=4).strip()
        libs = [line.strip() for line in ldd_out.splitlines() if "=>" in line or "ld-" in line][:12]
        arch = (
            "amd64"
            if "x86-64" in ft
            else ("i386" if "80386" in ft else ("arm64" if "aarch64" in ft else None))
        )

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
            for sym in ("seccomp_init", "seccomp_load", "prctl", "ptrace", "mprotect", "system", "execve"):
                if re.search(rf"\b{sym}(?:@|\b)", dyns):
                    seccomp_syms.append(sym)
        elif "Mono/.Net" in ft or ".Net assembly" in ft:
            lang_hint = "dotnet"

        if not lang_hint and f["sizeBytes"] <= 20_000_000:
            try:
                head_tail = b""
                with Path(path).open("rb") as fp:
                    head_tail = fp.read(65536)
                    if f["sizeBytes"] > 65536:
                        fp.seek(max(0, f["sizeBytes"] - 65536))
                        head_tail += fp.read(65536)
                if b"MEI\x0c\x0b\x0a\x0b\x0e" in head_tail:
                    lang_hint = "pyinstaller"
                elif b"UPX!" in head_tail:
                    lang_hint = "upx"
                elif b"rustc/" in head_tail:
                    lang_hint = "rust"
            except OSError:
                pass

        b_entry: dict = {
            "path": path,
            "arch": arch,
            "checksec": checksec_out[:900],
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
        r"(?:app|server|main|index|run|routes|views|auth|middleware|config|settings|flag|chall|challenge|vuln)[^/]*\.(?:py|js|ts|go|java|php|rb|rs|c|cpp|sage|sh))$",
        re.IGNORECASE,
    )
    for f in files:
        rel = f["path"].removeprefix("/work/")
        parts = rel.split("/")
        key = "/".join(parts[:2]) if len(parts) > 2 else (parts[0] if len(parts) > 1 else ".")
        dir_counts[key] = dir_counts.get(key, 0) + 1
        if priority_re.search(rel):
            score = 0 if len(parts) <= 2 else 1
            priority.append((score, f["path"]))
    priority.sort()
    top_dirs = dict(sorted(dir_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15])
    return {
        "dirCounts": top_dirs,
        "priorityFiles": [p for _, p in priority[:35]],
    }


def extract_web_topology(files: list[dict]) -> dict | None:
    compose_services: list[str] = []
    proxy_routes: list[str] = []
    for f in files:
        if f["sizeBytes"] > 256_000:
            continue
        p = Path(f["path"])
        name = p.name.lower()
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            in_svc = False
            for line in text.splitlines():
                if re.match(r"^services:\s*$", line):
                    in_svc = True
                    continue
                if in_svc and re.match(r"^[a-zA-Z0-9_-]+:", line):
                    in_svc = False
                if in_svc:
                    sm = re.match(r"^  ([a-zA-Z0-9_.-]+):\s*$", line)
                    if sm and len(compose_services) < 12:
                        compose_services.append(f"{sm.group(1)} ({f['path']})")
        elif "nginx" in name or name.endswith(".conf") or "haproxy" in name:
            for lm in re.finditer(r"(?:location\s+([^\s{]+)|proxy_pass\s+([^;\s]+)|acl\s+[^\n]{1,60}|http-request\s+[^\n]{1,60})", text):
                frag = lm.group(0).strip()
                if frag and len(proxy_routes) < 16:
                    proxy_routes.append(f"{p.name}: {frag[:90]}")
    if not compose_services and not proxy_routes:
        return None
    out: dict = {}
    if compose_services:
        out["composeServices"] = compose_services
    if proxy_routes:
        out["proxyRoutes"] = proxy_routes
    return out


def inspect_archives(files: list[dict]) -> list[dict]:
    archives: list[dict] = []
    for f in files:
        if len(archives) >= 5:
            break
        p = Path(f["path"])
        lower = p.name.lower()
        if lower.endswith(".zip") and f["sizeBytes"] <= 100_000_000:
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    infos = zf.infolist()
                    enc = any(bool(i.flag_bits & 0x1) for i in infos)
                    sample = [{"name": i.filename[:120], "size": i.file_size} for i in infos[:30]]
                    archives.append({
                        "path": f["path"],
                        "memberCount": len(infos),
                        "encrypted": enc,
                        "sampleMembers": sample,
                    })
            except Exception:
                pass
        elif re.search(r"\.(?:tar|tar\.gz|tgz|tar\.xz|tar\.bz2)$", lower) and f["sizeBytes"] <= 50_000_000:
            try:
                with tarfile.open(p, "r:*") as tf:
                    members = tf.getmembers()
                    sample = [{"name": m.name[:120], "size": m.size} for m in members[:30]]
                    archives.append({
                        "path": f["path"],
                        "memberCount": len(members),
                        "sampleMembers": sample,
                    })
            except Exception:
                pass
    return archives


def summarize_crypto(files: list[dict]) -> list[dict]:
    summaries: list[dict] = []
    crypto_mod_re = re.compile(
        r"\b(Crypto|Cryptodome|sage|fpylll|ecdsa|z3|gmpy2|sympy|hashlib|hmac|random|secrets|numpy|scipy)\b"
    )
    for f in files:
        if len(summaries) >= 8:
            break
        p = Path(f["path"])
        lower = p.name.lower()
        if lower.endswith((".py", ".sage")) and 0 < f["sizeBytes"] <= 65_536:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            imports = sorted(set(crypto_mod_re.findall(text)))[:10]
            if not imports and not lower.endswith(".sage"):
                continue
            defs = re.findall(r"^(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)", text, re.MULTILINE)[:12]
            summaries.append({"path": f["path"], "imports": imports, "defs": defs})
        elif lower.endswith((".txt", ".json", ".out")) and 0 < f["sizeBytes"] <= 262_144:
            try:
                text = p.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            var_notes: list[str] = []
            for m in re.finditer(r"^\s*([A-Za-z_][A-Za-z0-9_]{0,20})\s*[:=]\s*(0x[0-9a-fA-F]+|\d{10,}|\[|\{)", text, re.MULTILINE):
                name_v, val = m.group(1), m.group(2)
                if val.startswith("0x"):
                    var_notes.append(f"{name_v}({(len(val)-2)*4}b hex)")
                elif val.isdigit():
                    bits = int(len(val) * 3.3219)
                    var_notes.append(f"{name_v}(~{bits}b)")
                else:
                    var_notes.append(f"{name_v}({val}...)")
                if len(var_notes) >= 10:
                    break
            if var_notes:
                summaries.append({"path": f["path"], "vars": var_notes})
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

    for f in files:
        path = Path(f["path"])
        name = path.name.lower()
        if f["sizeBytes"] > 512_000:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if name == "package.json":
            try:
                pkg = json.loads(text)
                for sec in ("dependencies", "devDependencies"):
                    deps = pkg.get(sec)
                    if isinstance(deps, dict):
                        for k, v in deps.items():
                            if isinstance(v, str):
                                add(k, v, f["path"])
            except Exception:
                pass
        elif re.match(r"^requirements.*\.txt$", name):
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=)\s*([0-9][A-Za-z0-9._-]*)", line)
                if m:
                    add(m.group(1), m.group(2), f["path"])
        elif name == "dockerfile" or name.startswith("dockerfile."):
            for m in re.finditer(r"^FROM\s+(?:--[a-z0-9_-]+=\S+\s+)*([^\s:@]+):([^\s@]+)", text, re.MULTILINE | re.IGNORECASE):
                add(m.group(1), m.group(2), f["path"])
            for m in re.finditer(r"pip3?\s+install\b[^\n]*", text):
                for pm in re.finditer(r"([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:===|==|>=|<=|~=)([0-9][A-Za-z0-9._-]*)", m.group(0)):
                    add(pm.group(1), pm.group(2), f["path"])
        elif name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            for m in re.finditer(r"^\s*image\s*:\s*['\"]?([^\s:@'\"]+):([^\s@'\"]+)['\"]?", text, re.MULTILINE):
                add(m.group(1), m.group(2), f["path"])
        elif name == "go.mod":
            for m in re.finditer(r"^\s*([a-zA-Z0-9._/-]+)\s+v([0-9][^\s]+)", text, re.MULTILINE):
                add(m.group(1), m.group(2), f["path"])
        elif name == "composer.json":
            try:
                pkg = json.loads(text)
                req = pkg.get("require")
                if isinstance(req, dict):
                    for k, v in req.items():
                        if isinstance(v, str):
                            add(k, v, f["path"])
            except Exception:
                pass
        elif name == "pom.xml":
            props: dict[str, str] = {}
            pm_blk = re.search(r"<properties>([\s\S]*?)</properties>", text, re.IGNORECASE)
            if pm_blk:
                for pm in re.finditer(r"<([A-Za-z0-9._-]+)>([^<]+)</\1>", pm_blk.group(1)):
                    props[pm.group(1)] = pm.group(2).strip()
            for blk in re.finditer(r"<(?:dependency|parent)>([\s\S]*?)</(?:dependency|parent)>", text, re.IGNORECASE):
                art = re.search(r"<artifactId>([^<]+)</artifactId>", blk.group(1), re.IGNORECASE)
                ver = re.search(r"<version>([^<]+)</version>", blk.group(1), re.IGNORECASE)
                if art and ver:
                    vr = ver.group(1).strip()
                    vm = re.match(r"^\$\{([^}]+)\}$", vr)
                    add(art.group(1), props.get(vm.group(1), vr) if vm else vr, f["path"])
        elif name in ("build.gradle", "build.gradle.kts"):
            for m in re.finditer(r"\bid\s*\(?\s*['\"]([A-Za-z0-9._-]+)['\"]\s*\)?\s+version\s+['\"]([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(1), m.group(2), f["path"])
            for m in re.finditer(r"['\"]([A-Za-z0-9._-]+):([A-Za-z0-9._-]+):([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(2), m.group(3), f["path"])
        elif name == "pyproject.toml":
            for m in re.finditer(r"['\"]([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|<=|~=)\s*([0-9][A-Za-z0-9._-]*)['\"]", text):
                add(m.group(1), m.group(2), f["path"])
        elif name == "cargo.toml":
            for m in re.finditer(r"^([A-Za-z0-9_-]+)\s*=\s*(?:\{\s*version\s*=\s*)?\"([0-9][^\"]*)\"", text, re.MULTILINE):
                add(m.group(1), m.group(2), f["path"])
    return comps


def parse_html_hints(body: str) -> dict:
    out: dict = {}
    tm = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    if tm:
        title = re.sub(r"\s+", " ", tm.group(1)).strip()[:120]
        if title:
            out["htmlTitle"] = title
    forms = []
    for fm in re.finditer(r"<form\b([^>]*)>", body, re.IGNORECASE):
        attrs = fm.group(1)
        act = re.search(r"action\s*=\s*['\"]?([^'\"\s>]+)", attrs, re.IGNORECASE)
        meth = re.search(r"method\s*=\s*['\"]?([^'\"\s>]+)", attrs, re.IGNORECASE)
        forms.append({"action": act.group(1) if act else "", "method": (meth.group(1) if meth else "GET").upper()})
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

        class RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if len(redirects) < 5:
                    redirects.append({"status": code, "location": str(headers.get("Location", newurl))[:200]})
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        handlers: list = [RecordingRedirectHandler()]
        if url.lower().startswith("https://"):
            handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0 Safari/537.36"},
        )
        try:
            with opener.open(req, timeout=5) as resp:
                raw_body = resp.read(8192).decode("utf-8", errors="replace")
                res: dict = {
                    "reachable": True,
                    "httpStatus": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "bodySnippet": raw_body[:1024],
                }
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
            res = {
                "reachable": True,
                "httpStatus": e.code,
                "headers": {k.lower(): v for k, v in e.headers.items()} if e.headers else {},
                "bodySnippet": raw_body[:1024],
            }
            if redirects:
                res["redirectChain"] = redirects
            res.update(parse_html_hints(raw_body))
            return res
        except Exception as e:
            return {"reachable": False, "banner": str(e)}

    if host and port:
        try:
            with socket.create_connection((host, port), timeout=5) as sock:
                sock.settimeout(2)
                try:
                    data = sock.recv(1024).decode("utf-8", errors="replace")
                except socket.timeout:
                    data = ""
                return {"reachable": True, "banner": data}
        except Exception as e:
            return {"reachable": False, "banner": str(e)}
    return None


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
    workspace_map = build_workspace_map(files)
    web_topology = extract_web_topology(files)
    archives = inspect_archives(files)
    crypto_summary = summarize_crypto(files)
    components = extract_components(files)
    target_probe = probe_target(args.target_url, args.target_host, args.target_port)

    summary_parts = [f"files={len(files)}", f"binaries={len(binaries)}", f"components={len(components)}"]
    if bundled_libs:
        summary_parts.append(f"bundled_libs={len(bundled_libs)}")
    if archives:
        summary_parts.append(f"archives={len(archives)}")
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
    if workspace_map:
        result["workspaceMap"] = workspace_map
    if web_topology:
        result["webTopology"] = web_topology
    if archives:
        result["archives"] = archives
    if crypto_summary:
        result["cryptoSummary"] = crypto_summary

    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
