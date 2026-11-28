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

# Deterministic Phase 0 recon probe (read-only)
RUN mkdir -p /opt/claptheflag /work /work/.logs /work/.orig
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
