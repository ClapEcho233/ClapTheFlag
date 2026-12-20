#!/usr/bin/python3 -IBS
"""Prepare read-only Python kits on Linux x86-64 or macOS arm64, or verify them offline."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve()
LINUX = sys.platform == "linux" and platform.machine() == "x86_64"
MANIFEST = "python-kits.linux-x86_64.lock.json" if LINUX else "python-kits.lock.json"
LOCK = json.loads(HERE.with_name(MANIFEST).read_text("utf-8"))
ROOT = HERE.parent.parent
BINARY = "bin/python3.13"
LIB = "lib/libpython3.13.dylib"
STDLIB = "lib/python3.13"
GROUPS = ("runtime", "misc", "scientific")
# Linux already exposes a read-only, trusted Debian Python inside bubblewrap.
PACKAGES = GROUPS[1:] if LINUX else GROUPS


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def validate_lock():
    versions = LOCK["versions"]
    target = "linux-x86_64" if LINUX else "macos-arm64"
    version = "3.13.5" if LINUX else "3.13.12"
    require(set(versions) == set(LOCK["hashes"]) == set(GROUPS) and
            versions["runtime"] == version and
            all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in versions.values()) and
            LOCK["id"] == f"{target}-cp{version.replace('.', '')}-pillow{versions['misc']}-numpy{versions['scientific']}",
            "Invalid kit identity")
    if LINUX:
        python = Path("/usr/bin/python3").resolve(strict=True)
        info = python.stat()
        require(python == Path("/usr/bin/python3.13") == Path(sys.executable).resolve(strict=True)
                and platform.python_version() == version and info.st_uid == 0 and not info.st_mode & 0o022
                and hashlib.sha256(python.read_bytes()).hexdigest() == LOCK["hashes"]["runtime"],
                "Unverified system Python")
    for key, name, minimum in (("misc", "pillow", 11), ("scientific", "numpy", 14)):
        spec = LOCK["wheels"][key]
        tag = "manylinux_2_27_x86_64.manylinux_2_28_x86_64" if LINUX else f"macosx_{minimum}_0_arm64"
        filename = f"{name}-{versions[key]}-cp313-cp313-{tag}.whl"
        require(spec["name"] == name and re.fullmatch(
            r"https://files\.pythonhosted\.org/packages/[\da-f]{2}/[\da-f]{2}/[\da-f]{60}/"
            + re.escape(filename), spec["url"]), "Unsupported wheel")


def fingerprint(root):
    # sha256 of sha256sum-style lines sorted by the UTF-8 relative path bytes.
    files = {}
    def visit(path):
        info = path.lstat()
        relative = path.relative_to(root).as_posix()
        directory = stat.S_ISDIR(info.st_mode)
        mode = 0o555 if directory or relative == BINARY else 0o444
        require(stat.S_IMODE(info.st_mode) == mode, f"Unexpected mode: {relative}")
        if directory:
            entries = list(path.iterdir())
            require(entries, f"Empty directory: {relative}")
            for entry in entries:
                visit(entry)
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and relative.isprintable(),
                    f"Unsafe file: {relative}")
            files[relative.encode()] = hashlib.sha256(path.read_bytes()).hexdigest().encode()
    visit(root)
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(files[name] + b"  " + name + b"\n")
    return h.hexdigest()


def write(root, name, data):
    require(name.isprintable() and "\\" not in name and not name.endswith((".pth", ".pyc"))
            and not set(name.split("/")).intersection(("", ".", "..", "__pycache__", "site-packages")),
            "Unsafe package path")
    dest = root / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as f:
        f.write(data)


def runtime(root):
    # Use the exact local standalone distribution. Never run its interpreter
    # during preparation or copy its user packages, caches or build assets.
    version = LOCK["versions"]["runtime"]
    src = Path.home() / ".local/share/uv/python" / f"cpython-{version}-macos-aarch64-none"
    for name in (BINARY, LIB):
        path = src / name
        require(path.resolve(strict=True) == path and path.is_file(), "Invalid standalone Python source")
        write(root, name, path.read_bytes())
    # uv rewrites this Mach-O ID to the installing user's absolute path.
    # The executable already has an @executable_path/../lib search path.
    lib = str(root / LIB)
    subprocess.run(["/usr/bin/install_name_tool", "-id", "@rpath/libpython3.13.dylib", lib], check=True)
    subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", lib], check=True)
    skip = {"__pycache__", "site-packages", "ensurepip", "idlelib", "tkinter", "turtledemo",
            "venv", "__phello__", "config-3.13-darwin"}
    stdlib = src / STDLIB
    require(stdlib.resolve(strict=True) == stdlib and stdlib.is_dir(), "Invalid stdlib source")
    for folder, dirs, names in os.walk(stdlib):
        dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
        for name in names:
            path = Path(folder) / name
            if not (name.endswith(".py") or name == "_dbm.cpython-313-darwin.so"):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            data = path.read_bytes()
            if name == "_sysconfigdata__darwin_darwin.py":
                # Normalize uv's install prefix and the upstream build directory.
                build = re.search(rb'"abs_builddir": "(/private/var/[^"]+)"', data)
                require(build, "Unsupported standalone build configuration")
                data = data.replace(build[1], b"@RUNTIME@")
                data = data.replace(os.fsencode(src), b"@RUNTIME@")
                data += (b"\nimport sys\nbuild_time_vars = {k: v.replace('@RUNTIME@', sys.base_prefix) "
                         b"if isinstance(v, str) else v for k, v in build_time_vars.items()}\n")
            write(root, path.relative_to(src).as_posix(), data)


def wheel(root, wheel_dir):
    spec = LOCK["wheels"][root.name]
    if wheel_dir is None:
        raw = subprocess.check_output(["/usr/bin/curl", "-q", "--fail", "--silent", "--show-error",
                                       "--proto", "=https", "--max-time", "90", "--max-filesize",
                                       str(spec["size"]), spec["url"]])
    else:
        path = wheel_dir / spec["url"].rsplit("/", 1)[1]
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size == spec["size"], "Invalid wheel file")
        raw = path.read_bytes()
    require(len(raw) == spec["size"] and hashlib.sha256(raw).hexdigest() == spec["sha256"],
            "Wheel digest mismatch")
    # Both pinned wheels are flat. No pip, hooks, .pth processing or target imports.
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for entry in z.infolist():
            if entry.is_dir():
                continue
            require(stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG),
                    "Special wheel entry")
            write(root, entry.filename, z.read(entry))


def check(group):
    digest = fingerprint(group)
    require(digest == LOCK["hashes"][group.name], f"Unrecognized {group.name} digest: {digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true", help="offline verification only")
    mode.add_argument("--wheel-dir", type=Path, help="prepare offline from the two pinned wheel files")
    args = parser.parse_args()
    require(LINUX or (sys.platform == "darwin" and platform.machine() == "arm64"
            and int(platform.mac_ver()[0].split(".")[0]) >= 14), "Requires Linux x86-64 or macOS 14+ arm64")
    validate_lock()
    base = ROOT
    for part in ("data", "python-kits"):
        base = base / part
        if not args.verify and not os.path.lexists(base):
            base.mkdir(mode=0o700, exist_ok=True)
        require(stat.S_ISDIR(base.lstat().st_mode), "Unsafe kit directory")
    dest = base / LOCK["id"]
    if not args.verify and not os.path.lexists(dest):
        # Publish only a complete, sealed, independently validated kit.
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=base) as tmp:
            # Keep the rename in this parent. macOS cannot move a sealed
            # directory across parents because that would change its "..".
            stage = Path(tmp)
            for key in PACKAGES:
                group = stage / key
                if key == "runtime":
                    runtime(group)
                else:
                    wheel(group, args.wheel_dir)
                for path in group.rglob("*"):
                    path.chmod(0o555 if path.is_dir() or path == group / BINARY else 0o444)
                group.chmod(0o555)
                check(group)
            stage.chmod(0o555)
            stage.rename(dest)
    require(dest.lstat().st_mode == (stat.S_IFDIR | 0o555) and
            {p.name for p in dest.iterdir()} == set(PACKAGES), "Missing or unexpected kit entries")
    for key in PACKAGES:
        check(dest / key)
    print(json.dumps({k: LOCK[k] for k in ("id", "hashes", "versions")}, sort_keys=True))


if __name__ == "__main__":
    main()
