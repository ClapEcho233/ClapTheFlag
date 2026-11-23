#!/usr/bin/env python3
"""
Deterministic Phase 0 Recon Probe for ClapTheFlag (0 LLM tokens).
Inspects /work attachments, ELF protections, manifest component versions, and optional target reachability.
Outputs a single JSON document to stdout.
"""
import argparse
import json
import os
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

SKIP_DIRS = {".orig", ".logs", ".sub", "node_modules", ".git", "__pycache__"}
MAX_FILES = 200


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


def inspect_binaries(files: list[dict]) -> list[dict]:
    binaries = []
    for f in files:
        ft = f["fileType"]
        if "ELF" not in ft and "PE32" not in ft and "Mach-O" not in ft:
            continue
        path = f["path"]
        checksec_out = run_cmd(["checksec", f"--file={path}"], timeout=5).strip()
        if not checksec_out:
            checksec_out = run_cmd(["readelf", "-h", "-l", path], timeout=5)[:1200]
        ldd_out = run_cmd(["ldd", path], timeout=4).strip()
        libs = [line.strip() for line in ldd_out.splitlines() if "=>" in line or "ld-" in line][:15]
        arch = "amd64" if "x86-64" in ft else ("i386" if "80386" in ft else ("arm64" if "aarch64" in ft else None))
        binaries.append(
            {
                "path": path,
                "arch": arch,
                "checksec": checksec_out[:1200],
                "linkedLibs": libs,
            }
        )
        if len(binaries) >= 10:
            break
    return binaries


def extract_components(files: list[dict]) -> list[dict]:
    comps: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(product: str, version: str, source_file: str) -> None:
        p = product.strip().lower()
        v = version.strip().lstrip("^~>=<! ")
        if not p or not v or len(comps) >= 40:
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
        elif name == "requirements.txt":
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([0-9][A-Za-z0-9._-]*)", line)
                if m:
                    add(m.group(1), m.group(2), f["path"])
        elif name == "dockerfile" or name.startswith("dockerfile."):
            for m in re.finditer(r"^FROM\s+([^\s:@/]+(?:/[^\s:@]+)?):([^\s@]+)", text, re.MULTILINE | re.IGNORECASE):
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
    return comps


def probe_target(url: str | None, host: str | None, port: int | None) -> dict | None:
    if url:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/134.0 Safari/537.36"},
        )
        try:
            ctx = ssl._create_unverified_context() if url.lower().startswith("https://") else None
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                body = resp.read(1024).decode("utf-8", errors="replace")
                return {
                    "reachable": True,
                    "httpStatus": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "bodySnippet": body,
                }
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read(1024).decode("utf-8", errors="replace")
            except Exception:
                pass
            return {
                "reachable": True,
                "httpStatus": e.code,
                "headers": {k.lower(): v for k, v in e.headers.items()} if e.headers else {},
                "bodySnippet": body,
            }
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
    parser.add_argument("--target-port", type=int, default=int(os.environ["TARGET_PORT"]) if os.environ.get("TARGET_PORT") else None)
    args = parser.parse_args()

    root = Path(args.work_dir)
    files = collect_files(root) if root.exists() else []
    binaries = inspect_binaries(files)
    components = extract_components(files)
    target_probe = probe_target(args.target_url, args.target_host, args.target_port)

    summary_parts = [f"files={len(files)}", f"binaries={len(binaries)}", f"components={len(components)}"]
    if target_probe is not None:
        summary_parts.append(f"target_reachable={target_probe['reachable']}")

    result = {
        "files": files,
        "binaries": binaries,
        "components": components,
        "targetProbe": target_probe,
        "rawSummary": ", ".join(summary_parts),
    }
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
