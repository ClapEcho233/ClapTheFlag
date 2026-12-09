ARG BASE_IMAGE=ubuntu:24.04
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TERM=xterm-256color \
    VIRTUAL_ENV=/opt/ctf-venv \
    PATH="/opt/ctf-venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    bash \
    binutils \
    binwalk \
    bsdmainutils \
    ca-certificates \
    curl \
    file \
    ffuf \
    g++ \
    gcc \
    gdb \
    git \
    jq \
    libffi-dev \
    libgmp-dev \
    libimage-exiftool-perl \
    libssl-dev \
    ltrace \
    make \
    netcat-openbsd \
    nmap \
    openssl \
    p7zip-full \
    patchelf \
    python3 \
    python3-dev \
    python3-pip \
    python3-venv \
    ripgrep \
    socat \
    sqlmap \
    strace \
    tmux \
    tshark \
    unzip \
    vim-tiny \
    wget \
    xxd \
    && rm -rf /var/lib/apt/lists/*

# Lightweight radare2 if available in repo (non-fatal fallback)
RUN apt-get update && (apt-get install -y --no-install-recommends radare2 || true) && rm -rf /var/lib/apt/lists/*

# Python offensive / CTF core toolchain inside isolated venv
RUN python3 -m venv /opt/ctf-venv \
    && if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS --upgrade pip \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       pwntools \
       z3-solver \
       pycryptodome \
       ROPgadget \
       requests \
       beautifulsoup4 \
       pyyaml \
       pillow

# Lightweight GEF for GDB interactive debugging via tmux
RUN curl -fsSL https://gef.blah.cat/py -o /root/.gdbinit-gef.py \
    && echo "source /root/.gdbinit-gef.py" > /root/.gdbinit || true

# Deterministic Phase 0 recon probe (read-only) + extraction-safe tar wrapper for cap-dropped containers
RUN mkdir -p /opt/claptheflag /work /work/.logs /work/.orig \
    && printf '%s\n' \
      '#!/bin/sh' \
      '# ctf-tar-wrapper-v2' \
      'REAL_TAR=/usr/bin/tar' \
      '[ -x "$REAL_TAR" ] || REAL_TAR=/bin/tar' \
      'is_extract=0; other_mode=0; explicit_owner=0; old_cluster=0; skip_next=0' \
      'case "${1-}" in' \
      '  ""|-*) ;;' \
      '  *)' \
      '    case "$1" in' \
      '      *[!A-Za-z0-9]*) ;;' \
      '      *)' \
      '        s="$1"' \
      '        while [ -n "$s" ]; do' \
      '          c=${s%"${s#?}"}; s=${s#?}' \
      '          case "$c" in' \
      '            x) is_extract=1; old_cluster=1 ;;' \
      '            c|t|r|u|d|A) other_mode=1 ;;' \
      '            o) explicit_owner=1 ;;' \
      '          esac' \
      '        done' \
      '        ;;' \
      '    esac' \
      '    ;;' \
      'esac' \
      'for arg in "$@"; do' \
      '  if [ "$skip_next" -eq 1 ]; then skip_next=0; continue; fi' \
      '  case "$arg" in' \
      '    --) break ;;' \
      '    --same-owner|--no-same-owner) explicit_owner=1 ;;' \
      '    --extract|--get) is_extract=1 ;;' \
      '    --create|--list|--append|--update|--diff|--compare|--concatenate|--catenate|--delete) other_mode=1 ;;' \
      '    --file|--directory|--files-from|--exclude-from|--use-compress-program|--blocking-factor|--tape-length|--label|--newer|--listed-incremental|--starting-file|--checkpoint-action) skip_next=1 ;;' \
      '    --*) ;;' \
      '    -?*)' \
      '      s=${arg#-}' \
      '      while [ -n "$s" ]; do' \
      '        c=${s%"${s#?}"}; s=${s#?}' \
      '        case "$c" in' \
      '          x) is_extract=1 ;;' \
      '          c|t|r|u|d|A) other_mode=1 ;;' \
      '          o) explicit_owner=1 ;;' \
      '          f|C|T|X|I|b|L|V|N|g|K)' \
      '            if [ -z "$s" ]; then skip_next=1; fi' \
      '            break' \
      '            ;;' \
      '        esac' \
      '      done' \
      '      ;;' \
      '  esac' \
      'done' \
      'if [ "$is_extract" -eq 1 ] && [ "$other_mode" -eq 0 ] && [ "$explicit_owner" -eq 0 ]; then' \
      '  if [ "$old_cluster" -eq 1 ]; then first="$1"; shift; exec "$REAL_TAR" "o${first}" "$@"; fi' \
      '  exec "$REAL_TAR" --no-same-owner "$@"' \
      'fi' \
      'exec "$REAL_TAR" "$@"' \
      > /usr/local/bin/tar && chmod 755 /usr/local/bin/tar
COPY recon_probe.py /opt/claptheflag/recon_probe.py
RUN chmod 555 /opt/claptheflag/recon_probe.py

# Lightweight PE / .NET metadata & malware forensics parsers (for PCAP/Misc/Forensics challenges)
RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       pefile \
       dnfile

# Standard CTF Forensics / Stego / OCR / SVG / PDF / Audio / SQLite toolchain
RUN apt-get update && apt-get install -y --no-install-recommends \
    steghide \
    tesseract-ocr \
    tesseract-ocr-eng \
    zbar-tools \
    librsvg2-bin \
    poppler-utils \
    pngcheck \
    sox \
    sqlite3 \
    foremost \
    && rm -rf /var/lib/apt/lists/* \
    && if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS pytesseract

# Common scientific, symbolic math, PDF, and JWT/X.509 Python libraries across all CTF categories
RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       numpy \
       sympy \
       pypdf \
       pyjwt \
       jwcrypto \
       cryptography

WORKDIR /work
CMD ["sleep", "infinity"]
