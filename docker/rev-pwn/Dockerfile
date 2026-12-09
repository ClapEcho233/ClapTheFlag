ARG BASE_IMAGE=claptheflag/ctf-base:latest
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG RUBYGEMS_MIRROR=""
ARG GHIDRA_VERSION=11.3.1
ARG GHIDRA_DATE=20250219
ARG GHIDRA_URL=""

ENV GHIDRA_HOME=/opt/ghidra \
    GHIDRA_CACHE_DIR=/tmp/ghidra_cache \
    MAXMEM=1536M \
    JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    PATH="/opt/ghidra/support:${PATH}"

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    openjdk-21-jdk-headless \
    ruby \
    ruby-dev \
    qemu-user \
    libc6-dbg \
    gcc-multilib \
    && rm -rf /var/lib/apt/lists/*

# Binary exploitation & reverse engineering tools
RUN if [ -n "$RUBYGEMS_MIRROR" ]; then \
      gem sources --add "$RUBYGEMS_MIRROR" --remove https://rubygems.org/ || true; \
    fi \
    && gem install --no-document one_gadget seccomp-tools || true

RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       angr \
       capstone \
       keystone-engine \
       unicorn \
       ropper

# Install Ghidra Headless (uses optional pre-staged ghidra*.zip in build context, or downloads GHIDRA_URL)
COPY DecompileQuery.java /opt/claptheflag/ghidra_scripts/DecompileQuery.java
COPY ghidra_decompile.py /opt/claptheflag/ghidra_decompile.py
COPY DecompileQuery.java ghidra*.zip /tmp/ghidra_staged/

RUN set -eux; \
    STAGED=$(ls /tmp/ghidra_staged/ghidra*.zip 2>/dev/null | head -n 1 || true); \
    if [ -n "$STAGED" ]; then \
      unzip -q "$STAGED" -d /opt; \
    else \
      URL="${GHIDRA_URL:-https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip}"; \
      curl -fsSL "$URL" -o /tmp/ghidra.zip; \
      unzip -q /tmp/ghidra.zip -d /opt; \
      rm -f /tmp/ghidra.zip; \
    fi; \
    rm -rf /tmp/ghidra_staged; \
    mv /opt/ghidra_* /opt/ghidra; \
    sed -i 's/^MAXMEM=2G$/MAXMEM=${MAXMEM:-1536M}/' /opt/ghidra/support/analyzeHeadless; \
    mkdir -p /opt/glibc-all-in-one /tmp/ghidra_cache; \
    chmod 555 /opt/claptheflag/ghidra_decompile.py; \
    chmod 444 /opt/claptheflag/ghidra_scripts/DecompileQuery.java

# Unpacking & Python binary/bytecode reversing toolchain (UPX, PyInstaller, cross-version .pyc decompilation)
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends \
      upx-ucl \
      cmake \
    && rm -rf /var/lib/apt/lists/*; \
    if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi; \
    /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
      xdis \
      pyinstxtractor-ng; \
    git clone --depth 1 https://github.com/zrax/pycdc.git /tmp/pycdc; \
    cmake -S /tmp/pycdc -B /tmp/pycdc/build -DCMAKE_BUILD_TYPE=Release; \
    cmake --build /tmp/pycdc/build -j"$(nproc)"; \
    install -m 755 /tmp/pycdc/build/pycdc /usr/local/bin/pycdc; \
    install -m 755 /tmp/pycdc/build/pycdas /usr/local/bin/pycdas; \
    rm -rf /tmp/pycdc; \
    mkdir -p /opt/pyinstxtractor; \
    curl -fsSL https://raw.githubusercontent.com/extremecoders-re/pyinstxtractor/master/pyinstxtractor.py -o /opt/pyinstxtractor/pyinstxtractor.py; \
    chmod 755 /opt/pyinstxtractor/pyinstxtractor.py; \
    ln -sf /opt/pyinstxtractor/pyinstxtractor.py /usr/local/bin/pyinstxtractor.py; \
    printf '#!/bin/sh\nexec /opt/ctf-venv/bin/python /opt/pyinstxtractor/pyinstxtractor.py "$@"\n' > /usr/local/bin/pyinstxtractor; \
    chmod 755 /usr/local/bin/pyinstxtractor

# .NET CIL disassembly & PE analysis tools (monodis, pefile, dnfile)
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends \
      mono-utils \
    && rm -rf /var/lib/apt/lists/*; \
    if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi; \
    /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
      pefile \
      dnfile

WORKDIR /work
CMD ["sleep", "infinity"]
