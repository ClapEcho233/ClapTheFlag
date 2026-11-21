ARG BASE_IMAGE=claptheflag/ctf-base:latest
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG GHIDRA_VERSION=11.3.1
ARG GHIDRA_DATE=20250219
ARG GHIDRA_URL=""

ENV GHIDRA_HOME=/opt/ghidra \
    GHIDRA_CACHE_DIR=/tmp/ghidra_cache \
    PATH="/opt/ghidra/support:${PATH}"

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    openjdk-21-jre-headless \
    ruby \
    ruby-dev \
    qemu-user \
    libc6-dbg \
    gcc-multilib \
    && rm -rf /var/lib/apt/lists/*

# Binary exploitation & reverse engineering tools
RUN gem install --no-document one_gadget seccomp-tools || true

RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       angr \
       capstone \
       keystone-engine \
       unicorn \
       ropper

# Install Ghidra Headless (supports optional custom mirror via GHIDRA_URL)
RUN set -eux; \
    URL="${GHIDRA_URL:-https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip}"; \
    curl -fsSL "$URL" -o /tmp/ghidra.zip; \
    unzip -q /tmp/ghidra.zip -d /opt; \
    mv /opt/ghidra_* /opt/ghidra; \
    rm -f /tmp/ghidra.zip

# Pre-create glibc cache directory and headless query helper scripts
RUN mkdir -p /opt/glibc-all-in-one /opt/claptheflag/ghidra_scripts /tmp/ghidra_cache
COPY DecompileQuery.java /opt/claptheflag/ghidra_scripts/DecompileQuery.java
COPY ghidra_decompile.py /opt/claptheflag/ghidra_decompile.py
RUN chmod 555 /opt/claptheflag/ghidra_decompile.py && chmod 444 /opt/claptheflag/ghidra_scripts/DecompileQuery.java

WORKDIR /work
CMD ["sleep", "infinity"]
