# ClapTheFlag Layered Sandbox Images (`linux/amd64`)

All sandbox images target `linux/amd64` so containers run consistently on both Apple Silicon macOS (OrbStack / Docker Desktop via Rosetta 2) and remote x86_64 Linux Docker hosts via SSH.

## Image Hierarchy

| Profile | Tag | Base | Included Toolchain & ACI Helpers |
| :--- | :--- | :--- | :--- |
| `base` | `claptheflag/ctf-base:latest` | `ubuntu:24.04` | Python 3.12 venv, `pwntools`, `z3-solver`, `pycryptodome`, `pefile`, `dnfile`, `gdb`+GEF, `radare2`, `ROPgadget`, `patchelf`, `binwalk`, `exiftool`, `tshark`, `ffuf`, `sqlmap`, `tmux`, `/opt/claptheflag/recon_probe.py` |
| `web` | `claptheflag/ctf-web:latest` | `ctf-base` | Node.js, Playwright + Chromium, `mitmproxy`, `httpx`, `jwt_tool`, `/opt/wordlists/common-web.txt`, `/opt/claptheflag/browser_eval.py` (`browser_eval` ACI tool) |
| `rev-pwn` | `claptheflag/ctf-rev-pwn:latest` | `ctf-base` | OpenJDK 21 JDK, Ghidra Headless, `angr`, `capstone`/`keystone`/`unicorn`, `ropper`, `one_gadget`, `seccomp-tools`, `qemu-user`, `upx`, `monodis` (`mono-utils`), `pefile`/`dnfile`, `pyinstxtractor`/`pyinstxtractor-ng`, `pycdc`/`pycdas`, `xdis` (`pydisasm`), `/opt/claptheflag/ghidra_decompile.py` (`ghidra_decompile` ACI tool) |
| `crypto` | `claptheflag/ctf-crypto:latest` | `ctf-base` | SageMath (`sage` + `fpylll`), `gmpy2`, `sympy`, `numpy`, `scipy`, `ecdsa`, `RsaCtfTool` |

## Build Commands

```bash
# Build base image first (local or remote SSH backend configured in config/sandbox.yaml)
pnpm ctf image build base

# Build specialized layered images individually or all together
pnpm ctf image build web
pnpm ctf image build rev-pwn
pnpm ctf image build crypto
pnpm ctf image build all

# Optional mirror build args (supported for both local and remote SSH builds)
pnpm ctf image build base \
  --base-image m.daocloud.io/docker.io/library/ubuntu:24.04 \
  --apt-mirror http://mirrors.tuna.tsinghua.edu.cn/ubuntu \
  --pip-index https://pypi.tuna.tsinghua.edu.cn/simple
```
