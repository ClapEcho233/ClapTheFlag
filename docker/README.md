# Layered CTF Sandbox Docker Images (`linux/amd64`)

All images are built targeting `--platform=linux/amd64` so that x86_64 ELF Pwn/Rev challenges work identically on Apple Silicon Macs (via OrbStack / Docker Desktop Rosetta 2) and remote x86_64 Linux servers.

- `base/` (`claptheflag/ctf-base`): Fast-start Ubuntu 24.04 base with Python3, `pwntools`, `z3`, `pycryptodome`, `gdb`+`pwndbg`, `radare2`, `ROPgadget`, `patchelf`, `binwalk`, `exiftool`, `tshark`, `ffuf`, `sqlmap`, `tmux`, `jq`, `ripgrep`.
- `web/` (`claptheflag/ctf-web`): Extends `ctf-base` with Node.js, Playwright + Chromium, `mitmproxy`, `httpx`, `jwt_tool`.
- `rev-pwn/` (`claptheflag/ctf-rev-pwn`): Extends `ctf-base` with OpenJDK 21 + Ghidra Headless, `angr`, `one_gadget`, `seccomp-tools`, `qemu-user`.
- `crypto/` (`claptheflag/ctf-crypto`): Extends `ctf-base` with SageMath, `fpylll`, `gmpy2`, `sympy`, `RsaCtfTool`.
