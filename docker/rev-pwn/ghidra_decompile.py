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
CACHE_SCHEMA_VERSION = "v6"
CANONICAL_PROG_NAME = "program_bin"
VALID_ACTIONS = {"overview", "list_functions", "decompile", "xrefs", "disasm", "search_strings"}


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
    key = f"{CACHE_SCHEMA_VERSION}|{action}|{target}|{limit}"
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
) -> tuple[dict[str, dict[str, Any]], str | None]:
    base_dir = CACHE_ROOT / digest
    results_dir = base_dir / "results"
    proj_dir = base_dir / "project"
    base_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    resolved: dict[str, dict[str, Any]] = {}
    misses: list[dict[str, Any]] = []

    # 1. Lockless fast path: serve already-cached queries directly from SHA-256 disk cache
    for q in queries:
        cp = query_cache_path(results_dir, q["action"], q["target"], q["limit"])
        hit = read_cached_result(cp)
        if hit is not None:
            resolved[q["id"]] = {"ok": True, "cached": True, "text": hit["text"]}
        else:
            misses.append(q)

    if not misses:
        return resolved, None

    if not GHIDRA_HEADLESS.exists():
        return resolved, f"ERROR: Ghidra analyzeHeadless not found at {GHIDRA_HEADLESS}"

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
                resolved[q["id"]] = {"ok": True, "cached": True, "text": hit["text"]}
            else:
                still_missing.append(q)

        if not still_missing:
            return resolved, None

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

            cmd = [str(GHIDRA_HEADLESS), str(proj_dir), proj_name]
            if is_cached_project:
                cmd.extend(["-process", CANONICAL_PROG_NAME, "-noanalysis"])
            else:
                imp_tmp_dir, imp_bin = stage_canonical_binary(bin_path)
                cmd.extend([
                    "-import", str(imp_bin),
                    "-overwrite",
                    "-analysisTimeoutPerFile", str(max(10, analysis_timeout_sec)),
                ])
                # Large binaries (>1.5MB, e.g. Rust/C++) often time out in O(N^2) Ghidra analyzers;
                # apply FastAnalysisPreset.java to keep disassembly/functions/strings/xrefs fast (~15-30s).
                try:
                    if bin_path.stat().st_size > 1_500_000 and (Path(script_dir) / "FastAnalysisPreset.java").is_file():
                        cmd.extend(["-scriptPath", script_dir, "-preScript", "FastAnalysisPreset.java"])
                except OSError:
                    pass

            cmd.extend([
                "-scriptPath", script_dir,
                "-postScript", "DecompileQuery.java",
                "--batch",
                manifest_path,
                out_dir,
                bin_path.name,
            ])

            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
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
                stdout, stderr = proc.communicate(timeout=max(15, run_timeout_sec))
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
            for q in still_missing:
                of = Path(out_dir) / f"{q['id']}.out"
                if of.is_file():
                    any_output = True
                    raw = of.read_text(encoding="utf-8", errors="replace")
                    status, _, body = raw.partition("\n")
                    ok = status.strip() == "OK" and bool(body.strip())
                    resolved[q["id"]] = {"ok": ok, "cached": False, "text": body.strip() or "(empty output)"}
                    if ok:
                        salvaged += 1
                        cp = query_cache_path(results_dir, q["action"], q["target"], q["limit"])
                        atomic_write_text(cp, json.dumps({
                            "ok": True,
                            "action": q["action"],
                            "target": q["target"],
                            "limit": q["limit"],
                            "text": body.strip(),
                        }))

            if not is_cached_project:
                if not timed_out and proc.returncode == 0 and gpr_file.is_file() and rep_dir.is_dir() and any_output:
                    atomic_write_text(ready_marker, json.dumps({
                        "prog": CANONICAL_PROG_NAME,
                        "digest": digest,
                        "ts": int(time.time()),
                    }))
            elif not timed_out and not any_output and proc.returncode != 0:
                ready_marker.unlink(missing_ok=True)

            if timed_out:
                if salvaged > 0:
                    return resolved, (
                        f"ERROR: Ghidra headless timed out after {run_timeout_sec}s "
                        f"(salvaged {salvaged}/{len(still_missing)} queries)"
                    )
                return resolved, f"ERROR: Ghidra headless timed out after {run_timeout_sec}s"

            if not any_output:
                diag = "\n".join(p for p in [stderr[-1500:].strip(), stdout[-1500:].strip()] if p)
                return resolved, f"ERROR: Ghidra headless exited {proc.returncode}\n{diag}"

            return resolved, None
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
        results, err = run_ghidra_batch(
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
    results, err = run_ghidra_batch(bin_path, digest, queries, args.analysis_timeout, args.timeout)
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
