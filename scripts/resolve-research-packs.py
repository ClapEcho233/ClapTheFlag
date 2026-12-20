#!/usr/bin/python3 -IBS
"""Maintainer step. Fetch official Debian and PyPI archives into a private scratch directory.

Usage: python3 -IBS scripts/resolve-research-packs.py SCRATCH
This generates candidates only. It cannot install or change the accepted lock.
"""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import stat
import subprocess
import sys

DEBIAN = "https://deb.debian.org/debian/"
DIST = DEBIAN + "dists/trixie/"
INDEX = "main/binary-amd64/Packages.xz"
DEBS = {
    "linux": "dash coreutils grep sed mawk findutils diffutils tar gzip",
    "development": "tcc make libc6-dev linux-libc-dev duktape",
    "web": "links liblz1",
    "forensics": "mtools sqlite3",
}
WHEELS = {
    "re": "pyelftools",
    "crypto": "sympy mpmath",
    "misc": "av pypdf openpyxl et-xmlfile",
    # importlib-metadata requires lazy-importer on CPython < 3.15.
    "scientific": "petl pygal importlib-metadata zipp lazy-importer",
}


def require(condition, error):
    if not condition:
        raise SystemExit(error)


def fetch(url, size, output=None):
    args = ["/usr/bin/curl", "-q", "--proto", "=https", "--fail", "--silent", "--show-error",
            "--max-filesize", str(size), "--max-time", "120", "--retry", "2", url]
    if output:
        args += ["--output", str(output)]
    return subprocess.check_output(args)


def matching(path, size, digest):
    if not path.exists():
        return False
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"Unsafe cache entry {path.name}")
    with path.open("rb") as stream:
        return info.st_size == size and hashlib.file_digest(stream, "sha256").hexdigest() == digest


def download(path, url, size, digest):
    if not matching(path, size, digest):
        part = path.with_name(path.name + ".part")
        require(not part.is_symlink(), "Unexpected symbolic link")
        fetch(url, size, part)
        require(matching(part, size, digest), f"Digest mismatch for {path.name}")
        part.replace(path)


def debian(scratch):
    # Check signed distribution metadata without modifying system APT state.
    release = scratch / "InRelease"
    release.write_bytes(fetch(DIST + "InRelease", 2 << 20))
    subprocess.run(["/usr/bin/gpgv", "--keyring", "/usr/share/keyrings/debian-archive-keyring.gpg",
                    str(release)], check=True)
    text = release.read_text("utf-8")
    require("\nCodename: trixie\n" in text, "Unexpected Debian release")
    index = re.search(r"^ ([0-9a-f]{64}) +([0-9]+) +" + re.escape(INDEX) + "$", text, re.M)
    require(index, "Missing signed Packages.xz hash")
    source = scratch / "Packages.xz"
    download(source, DIST + INDEX, int(index[2]), index[1])
    wanted = {pkg: group for group, names in DEBS.items() for pkg in names.split()}
    with lzma.open(source, "rt", encoding="utf-8") as stream:
        for line in stream:
            if not line.startswith("Package: "):
                continue
            name = line[9:].strip()
            if name not in wanted:
                continue
            fields = {}
            for row in stream:
                if row == "\n":
                    break
                key, _, value = row.partition(": ")
                fields[key] = value.strip()
            filename = fields["Filename"]
            require(fields["Architecture"] in ("amd64", "all") and filename.startswith("pool/main/")
                    and ".." not in filename.split("/") and filename.endswith(".deb"),
                    f"Unexpected Debian archive {filename}")
            yield name, {"group": wanted.pop(name), "version": fields["Version"],
                         "url": DEBIAN + filename, "size": int(fields["Size"]), "sha256": fields["SHA256"]}
            if not wanted:
                break
    require(not wanted, f"Missing Debian packages: {sorted(wanted)}")


def pypi():
    for group, names in WHEELS.items():
        for name in names.split():
            meta = json.loads(fetch(f"https://pypi.org/pypi/{name}/json", 12 << 20))
            for item in meta["urls"]:
                filename = item["filename"]
                if (item["packagetype"] != "bdist_wheel" or item["yanked"]
                        or not re.search(r"-(?:(?:py2\.)?py3(?:\.py\d+)*-none-any|(?:cp313-cp313|cp31[0-3]-abi3)-"
                                         r"manylinux[^/]*_x86_64)\.whl$", filename)):
                    continue
                require(item["url"].startswith("https://files.pythonhosted.org/packages/")
                        and item["url"].endswith("/" + filename), f"Unexpected PyPI mirror for {name}")
                yield name, {"group": group, "version": meta["info"]["version"],
                             "url": item["url"], "size": item["size"], "sha256": item["digests"]["sha256"]}
                break
            else:
                raise SystemExit(f"No compatible CPython 3.13 wheel: {name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    scratch.mkdir(mode=0o700, exist_ok=True)
    archives = scratch / "archives"
    archives.mkdir(mode=0o700, exist_ok=True)
    packages = {}
    for channel in (debian(scratch), pypi()):
        for name, spec in channel:
            print(f"{name} {spec['version']} ({spec['size']:,} bytes)", file=sys.stderr, flush=True)
            download(archives / spec["url"].rsplit("/", 1)[1], spec["url"], spec["size"], spec["sha256"])
            packages[name] = spec
    (scratch / "packages.json").write_text(json.dumps(packages, indent=2, sort_keys=True) + "\n", "utf-8")


if __name__ == "__main__":
    main()
