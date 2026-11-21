ARG BASE_IMAGE=claptheflag/ctf-base:latest
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG MINIFORGE_URL="https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-x86_64.sh"
ARG CONDA_CHANNEL_URL="conda-forge"

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    bzip2 \
    libmpfr-dev \
    libmpc-dev \
    libflint-dev \
    && rm -rf /var/lib/apt/lists/*

# Advanced Python cryptography & algebra stack inside /opt/ctf-venv
RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       gmpy2 \
       sympy \
       numpy \
       scipy \
       ecdsa \
       cryptography

# Install SageMath (includes fpylll, FLINT, PARI/GP, GAP) via Miniforge + conda-forge
# (Ubuntu 24.04 dropped the legacy apt `sagemath` package)
RUN set -eux; \
    curl -fsSL "$MINIFORGE_URL" -o /tmp/miniforge.sh; \
    bash /tmp/miniforge.sh -b -p /opt/miniforge3; \
    rm -f /tmp/miniforge.sh; \
    printf "channels:\n  - %s\ndefault_channels: []\nrepodata_fns:\n  - repodata.json\n" "$CONDA_CHANNEL_URL" > /opt/miniforge3/.condarc; \
    if [ "$CONDA_CHANNEL_URL" = "conda-forge" ]; then \
      /opt/miniforge3/bin/mamba create -y -p /opt/sage-env -c conda-forge --override-channels sage; \
    else \
      /opt/miniforge3/bin/conda create -y -p /opt/sage-env -c "$CONDA_CHANNEL_URL" --override-channels --repodata-fn=repodata.json sage; \
    fi; \
    /opt/miniforge3/bin/mamba clean -a -y; \
    printf '#!/bin/sh\nexport CONDA_PREFIX=/opt/sage-env\nexport PATH="/opt/sage-env/bin:${PATH}"\nexec /opt/sage-env/bin/sage "$@"\n' > /usr/local/bin/sage; \
    chmod 755 /usr/local/bin/sage

# Optional RsaCtfTool for automated RSA attack checks (non-fatal offline)
RUN git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git /opt/RsaCtfTool || true \
    && if [ -f /opt/RsaCtfTool/RsaCtfTool.py ]; then \
         if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi; \
         /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS -r /opt/RsaCtfTool/requirements.txt || true; \
         chmod +x /opt/RsaCtfTool/RsaCtfTool.py && ln -sf /opt/RsaCtfTool/RsaCtfTool.py /usr/local/bin/RsaCtfTool; \
       fi

WORKDIR /work
CMD ["sleep", "infinity"]
