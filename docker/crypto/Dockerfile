ARG BASE_IMAGE=claptheflag/ctf-base:latest
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    sagemath \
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

# RsaCtfTool for automated RSA attack checks
RUN git clone --depth 1 https://github.com/RsaCtfTool/RsaCtfTool.git /opt/RsaCtfTool || true \
    && if [ -f /opt/RsaCtfTool/RsaCtfTool.py ]; then \
         if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi; \
         /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS -r /opt/RsaCtfTool/requirements.txt || true; \
         chmod +x /opt/RsaCtfTool/RsaCtfTool.py && ln -sf /opt/RsaCtfTool/RsaCtfTool.py /usr/local/bin/RsaCtfTool; \
       fi

WORKDIR /work
CMD ["sleep", "infinity"]
