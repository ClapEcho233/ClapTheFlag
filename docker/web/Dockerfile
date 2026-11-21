ARG BASE_IMAGE=claptheflag/ctf-base:latest
FROM --platform=linux/amd64 ${BASE_IMAGE}

ARG APT_MIRROR=""
ARG PIP_INDEX_URL=""
ARG PLAYWRIGHT_DOWNLOAD_HOST=""

ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers

RUN if [ -n "$APT_MIRROR" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi \
    && apt-get update && apt-get install -y --no-install-recommends \
    nodejs \
    npm \
    libnss3 \
    libnspr4 \
    libatk1.0-0t64 \
    libatk-bridge2.0-0t64 \
    libcups2t64 \
    libdrm2 \
    libdbus-1-3 \
    libxkbcommon0 \
    libatspi2.0-0t64 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libasound2t64 \
    libpango-1.0-0 \
    libcairo2 \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

# Python web testing & browser automation stack inside /opt/ctf-venv
RUN if [ -n "$PIP_INDEX_URL" ]; then PIP_OPTS="-i $PIP_INDEX_URL"; else PIP_OPTS=""; fi \
    && /opt/ctf-venv/bin/pip install --no-cache-dir $PIP_OPTS \
       playwright \
       httpx \
       mitmproxy \
       pyjwt \
       cryptography \
       termcolor

RUN export PLAYWRIGHT_DOWNLOAD_CONNECTION_TIMEOUT=120000 \
    && if [ -n "$PLAYWRIGHT_DOWNLOAD_HOST" ]; then export PLAYWRIGHT_DOWNLOAD_HOST="$PLAYWRIGHT_DOWNLOAD_HOST"; fi \
    && /opt/ctf-venv/bin/playwright install chromium

# Lightweight jwt_tool helper & compact web discovery wordlist
RUN git clone --depth 1 https://github.com/ticarpi/jwt_tool.git /opt/jwt_tool || true \
    && if [ -f /opt/jwt_tool/jwt_tool.py ]; then \
         chmod +x /opt/jwt_tool/jwt_tool.py && ln -sf /opt/jwt_tool/jwt_tool.py /usr/local/bin/jwt_tool; \
       fi \
    && mkdir -p /opt/wordlists

COPY common-web.txt /opt/wordlists/common-web.txt
COPY browser_eval.py /opt/claptheflag/browser_eval.py
RUN chmod 555 /opt/claptheflag/browser_eval.py && chmod 444 /opt/wordlists/common-web.txt

WORKDIR /work
CMD ["sleep", "infinity"]
