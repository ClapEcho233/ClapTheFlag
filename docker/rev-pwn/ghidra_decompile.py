#!/usr/bin/env python3
"""
Cached Ghidra Headless wrapper for ClapTheFlag `ctf-rev-pwn` containers.
Caches analyzed Ghidra projects by binary SHA-256 under /tmp/ghidra_cache so
repeated function decompilation and xref queries return quickly without re-analyzing.
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

GHIDRA_HEADLESS = Path(os.environ.get("GHIDRA_HOME", "/opt/ghidra")) / "support" / "analyzeHeadless"
SCRIPT_DIR = "/opt/claptheflag/ghidra_scripts"
CACHE_ROOT = Path(os.environ.get("GHIDRA_CACHE_DIR", "/tmp/ghidra_cache"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--action", required=True, choices=["list_functions", "decompile", "xrefs"])
    parser.add_argument("--target", default="-")
    parser.add_argument("--limit", type=int, default=80)
    args = parser.parse_args()

    bin_path = Path(args.binary)
    if not bin_path.is_file():
        print(f"ERROR: Binary not found at {bin_path}", file=sys.stderr)
        sys.exit(1)

    if not GHIDRA_HEADLESS.exists():
        print(f"ERROR: Ghidra analyzeHeadless not found at {GHIDRA_HEADLESS}", file=sys.stderr)
        sys.exit(1)

    digest = sha256_file(bin_path)
    proj_dir = CACHE_ROOT / digest
    proj_dir.mkdir(parents=True, exist_ok=True)
    proj_name = f"proj_{digest}"
    prog_name = bin_path.name
    gpr_file = proj_dir / f"{proj_name}.gpr"

    with tempfile.NamedTemporaryFile(prefix="ghidra_out_", suffix=".txt", delete=False) as tf:
        out_path = tf.name

    try:
        cmd = [str(GHIDRA_HEADLESS), str(proj_dir), proj_name]
        if gpr_file.exists():
            cmd.extend(["-process", prog_name, "-noanalysis"])
        else:
            cmd.extend(["-import", str(bin_path), "-overwrite"])

        cmd.extend([
            "-scriptPath", SCRIPT_DIR,
            "-postScript", "DecompileQuery.java",
            args.action,
            args.target or "-",
            str(args.limit),
            out_path,
        ])

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=110, check=False)
        out_file = Path(out_path)
        if out_file.exists() and out_file.stat().st_size > 0:
            print(out_file.read_text(encoding="utf-8", errors="replace"))
            return

        diag = "\n".join(part for part in [res.stderr[-1500:].strip(), res.stdout[-1500:].strip()] if part)
        print(f"ERROR: Ghidra headless exited {res.returncode}\n{diag}", file=sys.stderr)
        sys.exit(res.returncode or 1)
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


if __name__ == "__main__":
    main()
