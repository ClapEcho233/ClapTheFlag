#!/usr/bin/python3 -IBS
"""Prepare or offline-verify immutable Debian 13 research environments.

The normal path only reads the accepted lock. --candidate SCRATCH checks the
resolver's archives and writes SCRATCH/lock.json for review, never a live pack.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve()
ROOT = HERE.parent.parent
LOCK = HERE.with_name("research-packs.linux-x86_64.lock.json")
ID = "debian13-x86_64-research-1"
GROUPS = ("linux", "development", "web", "re", "pwn", "crypto", "misc", "forensics", "scientific")
VERSIONS = dict.fromkeys(GROUPS, "1")
TRIPLET = "x86_64-linux-gnu"
# Copy only these programs. Neither maintainer scripts nor package installers run.
COMMANDS = {
    "coreutils": """base64 basename cat cksum comm cp cut date dirname du echo env expand
        expr false fmt fold head join ls mkdir mktemp mv nl od paste printf pwd readlink realpath
        rm rmdir seq sha256sum sleep sort split stat tail tee test touch tr true truncate uniq wc""".split(),
    "dash": ["dash"], "grep": ["grep"], "sed": ["sed"], "mawk": ["mawk"],
    "diffutils": ["diff", "cmp"], "findutils": ["find", "xargs"], "tar": ["tar"], "gzip": ["gzip"],
    "duktape": ["duk"], "make": ["make"], "tcc": ["tcc"],
    "links": ["links"], "mtools": ["mtools"], "sqlite3": ["sqlite3"],
}
ALIASES = {
    "dash": ["sh"], "mawk": ["awk"], "tcc": ["cc"],
    "mtools": ["mformat", "mdir", "mcopy", "mtype", "mmd", "mdel"],
}

# Inspect only the file format and section names. Never execute the file.
ELFINFO = b"""#!/usr/bin/python3 -IBS
import sys
sys.path.insert(0, '/research/re/python')
from elftools.elf.elffile import ELFFile
with open(sys.argv[1], 'rb') as source:
    elf = ELFFile(source)
    arch = elf.header['e_machine'].removeprefix('EM_').lower()
    print('ELF' + str(elf.elfclass), 'little' if elf.little_endian else 'big', arch,
          'type=' + elf.header['e_type'], 'segments=' + str(elf.num_segments()),
          'sections=' + str(elf.num_sections()))
    for section in elf.iter_sections():
        if section.name:
            print('section', ascii(section.name))
"""

SOURCEINFO = b"""#!/usr/bin/python3 -IBS
import ast
import sys
with open(sys.argv[1], 'rb') as source:
    module = ast.parse(source.read())
for node in ast.walk(module):
    if isinstance(node, ast.ClassDef):
        print(f'class {node.name} line={node.lineno}')
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        args = node.args
        print(f'function {node.name} line={node.lineno} positional={len(args.posonlyargs) + len(args.args)}')
"""


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def mode(relative, directory=False):
    return 0o555 if directory or relative.startswith("bin/") else 0o444


def fingerprint(root):
    # Same byte ordering and digest format as prepare-python-kits.py.
    result = hashlib.sha256()
    pending = [root]
    lines = {}
    while pending:
        path = pending.pop()
        name = path.relative_to(root).as_posix()
        info = path.lstat()
        directory = stat.S_ISDIR(info.st_mode)
        require(name.isprintable() and stat.S_IMODE(info.st_mode) == mode(name, directory)
                and info.st_uid in (0, os.getuid()), f"Unsealed pack entry {name}")
        if directory:
            entries = list(path.iterdir())
            require(entries, f"Empty directory {name}")
            pending.extend(entries)
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"Unsafe pack entry {name}")
            lines[name.encode()] = sha256(path).encode()
    for name in sorted(lines):
        result.update(lines[name] + b"  " + name + b"\n")
    return result.hexdigest()


def write(root, name, data):
    require(name.isprintable() and "\\" not in name and not set(name.split("/")).intersection(("", ".", "..")),
            f"Invalid pack path {name!r}")
    dest = root / name
    dest.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
    with dest.open("xb") as stream:
        stream.write(data)
    dest.chmod(mode(name))


def archive(spec, scratch, offline):
    url = spec["url"]
    require(re.fullmatch(r"https://(?:deb\.debian\.org/debian/pool/main/[\w.+~-]+/[\w.+~-]+/"
                         r"[\w.+~%:-]+\.deb|files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/"
                         r"[a-f0-9]{60}/[\w.+~-]+\.whl)", url)
            and ".." not in url.split("/") and re.fullmatch("[a-f0-9]{64}", spec["sha256"])
            and type(spec["size"]) is int and spec["size"] > 0, "Invalid package source")
    path = scratch / url.rsplit("/", 1)[1]
    if not offline:
        subprocess.run(["/usr/bin/curl", "-q", "--fail", "--silent", "--show-error", "--proto", "=https",
                        "--max-filesize", str(spec["size"]), "--max-time", "120", "--retry", "2",
                        "--output", str(path), url], check=True)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_size == spec["size"] and sha256(path) == spec["sha256"],
            f"Digest mismatch: {path.name}")
    return path


def deb(root, package, path):
    programs = set(COMMANDS.get(package, ()))
    with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", str(path)], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
            for entry in tar:
                if not entry.isreg():
                    continue
                name = entry.name.removeprefix("./")
                cmd = name.rsplit("/", 1)[-1]
                if name in ("usr/bin/" + cmd, "bin/" + cmd) and cmd in programs:
                    require(not entry.mode & 0o6000, f"Privileged program {cmd}")
                    data = tar.extractfile(entry).read()
                    for output in ALIASES.get(cmd, ()) if cmd == "mtools" else [cmd, *ALIASES.get(cmd, ())]:
                        write(root, "bin/" + output, data)
                    programs.remove(cmd)
                elif name == f"usr/share/doc/{package}/copyright":
                    write(root, "licenses/" + package, tar.extractfile(entry).read())
                elif package == "liblz1" and name.startswith(f"usr/lib/{TRIPLET}/liblz.so.1."):
                    write(root, "lib/liblz.so.1", tar.extractfile(entry).read())
                elif package in ("libc6-dev", "linux-libc-dev", "tcc"):
                    prefix = f"usr/lib/{TRIPLET}/"
                    if name.startswith("usr/include/"):
                        write(root, name[4:], tar.extractfile(entry).read())
                    elif name.startswith(prefix) and (name.endswith((".o", ".a", ".so"))
                                                     or name.startswith(prefix + "tcc/")):
                        write(root, "lib/" + name[len(prefix):], tar.extractfile(entry).read())
        proc.stdout.read()
        require(proc.wait() == 0, f"Cannot extract {package}")
    require(not programs, f"Missing binary in {package}: {sorted(programs)}")


def wheel(root, path):
    with zipfile.ZipFile(path) as source:
        for entry in source.infolist():
            name = entry.filename
            if entry.is_dir() or set(name.split("/")) & {"tests", "__pycache__"}:
                continue
            if name.startswith("sympy/crypto/") or name.endswith((".pth", ".pyc")):
                continue
            require(stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG), f"Special wheel entry: {name}")
            write(root, "python/" + name, source.read(entry))


def prepare(stage, packages, archives, offline):
    for package, spec in sorted(packages.items()):
        require(spec["group"] in GROUPS, "Invalid package group")
        path = archive(spec, archives, offline)
        root = stage / spec["group"]
        if path.suffix == ".deb":
            deb(root, package, path)
        else:
            wheel(root, path)
    write(stage / "re", "bin/elfinfo", ELFINFO)
    write(stage / "re", "bin/sourceinfo", SOURCEINFO)
    write(stage / "pwn", "bin/pdb", b'#!/bin/sh\nexec /usr/bin/python3 -IBS -m pdb "$@"\n')
    write(stage / "pwn", "bin/cc-run", b'#!/bin/sh\nexec /research/development/bin/tcc -g -run "$@"\n')
    for path in stage.rglob("*"):
        if path.is_dir():
            path.chmod(0o555)
    stage.chmod(0o555)
    return hashes(stage)


def hashes(root):
    require(root.lstat().st_mode == (stat.S_IFDIR | 0o555)
            and {p.name for p in root.iterdir()} == set(GROUPS), "Missing or unexpected research packs")
    return {group: fingerprint(root / group) for group in GROUPS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--verify", action="store_true", help="read existing installation without fetching")
    mode_group.add_argument("--archive-dir", type=Path, help="prepare offline from the pinned debs and wheels")
    mode_group.add_argument("--candidate", type=Path, help="maintainer only, produce an unpublished lock from scratch")
    args = parser.parse_args()
    require(sys.platform == "linux" and platform.machine() == "x86_64"
            and Path("/etc/debian_version").read_text("ascii").split(".")[0] == "13"
            and sys.version_info[:2] == (3, 13) and os.getuid() != 0, "Run as a non-root Debian 13 x86-64 user")
    if args.candidate:
        packages = json.loads((args.candidate / "packages.json").read_text("utf-8"))
        with tempfile.TemporaryDirectory(prefix=".candidate-", dir=args.candidate) as tmp:
            result = prepare(Path(tmp), packages, args.candidate / "archives", True)
        lock = {"id": ID, "versions": VERSIONS, "hashes": result, "packages": packages}
        (args.candidate / "lock.json").write_text(json.dumps(lock, indent=2) + "\n", "utf-8")
    else:
        lock = json.loads(LOCK.read_text("utf-8"))
        require(lock["id"] == ID and lock["versions"] == VERSIONS, "Unknown research pack identity")
        base = ROOT
        for part in ("data", "research-packs"):
            base /= part
            if not args.verify:
                base.mkdir(mode=0o700, exist_ok=True)
            info = base.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()) and
                    not info.st_mode & 0o022, "Untrusted research pack parent")
        dest = base / ID
        if not args.verify and not os.path.lexists(dest):
            with tempfile.TemporaryDirectory(prefix=".prepare-", dir=base) as tmp:
                stage = Path(tmp)
                with tempfile.TemporaryDirectory(prefix=".archives-", dir=base) as scratch:
                    result = prepare(stage, lock["packages"], args.archive_dir or Path(scratch), bool(args.archive_dir))
                require(result == lock["hashes"], "Research pack digest mismatch before publication")
                stage.rename(dest)
        require(hashes(dest) == lock["hashes"], "Research pack digest mismatch")
    print(json.dumps({k: lock[k] for k in ("id", "versions", "hashes")}, sort_keys=True))


if __name__ == "__main__":
    main()
