# syntax=docker/dockerfile:1
#
# Elucetic all-in-one image: the scanner tools, the API and the Celery worker.
# Built once; the same image runs as both the `api` and `worker` services in
# docker-compose.yml. This is what removes the per-machine tool install and the
# Windows firewall/Npcap friction — a host only needs Docker.

# ---- stage 1: fetch the scanner tool binaries (Linux x64) ------------------
FROM debian:bookworm-slim AS tools
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl ca-certificates unzip tar \
    && rm -rf /var/lib/apt/lists/*
COPY tools/fetch_tools.sh /tmp/fetch_tools.sh
RUN chmod +x /tmp/fetch_tools.sh && /tmp/fetch_tools.sh /out

# ---- stage 2: runtime ------------------------------------------------------
FROM debian:bookworm-slim AS runtime
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/venv/bin:$PATH" \
    ELUCETIC_TOOLS_DIR=/usr/local/bin

# nmap for port scanning; chromium so gowitness can take screenshots;
# python for the app itself.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap chromium ca-certificates \
        python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/chromium /usr/bin/google-chrome

# Scanner binaries from stage 1, onto PATH (the engines find them via `which`).
COPY --from=tools /out/ /usr/local/bin/

# Pre-fetch Nuclei templates. Nuclei ships no templates; without this the
# Nuclei stage of every scan fails with no output. This must sit ABOVE the
# INSTALL_EXPLOIT_TOOLS ARG: a changed build-arg invalidates every RUN after
# its declaration, so placed below it, toggling the exploit tools would
# re-download all ~14k templates.
RUN nuclei -update-templates

# ---- OWASP ZAP (always installed) ------------------------------------------
# Active web scanning — testing the site's own forms and parameters for flaws
# like SQL injection and XSS — is core pentesting, so ZAP ships in every image.
# The active-scan engine finds it via `which zap.sh`. Its own layer (JRE + ZAP,
# ~600 MB) sits above the app layers so editing code never rebuilds it.
RUN set -eux; \
        apt-get update; \
        apt-get install -y --no-install-recommends curl ca-certificates default-jre-headless; \
        curl -fsSL https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Linux.tar.gz \
            -o /tmp/zap.tar.gz; \
        mkdir -p /opt/zap; \
        tar -xzf /tmp/zap.tar.gz -C /opt/zap --strip-components=1; \
        ln -sf /opt/zap/zap.sh /usr/local/bin/zap.sh; \
        rm -rf /tmp/zap.tar.gz /var/lib/apt/lists/*; \
        zap.sh -version

# ---- optional: Metasploit for operator-driven exploit verification ---------
# Metasploit (~2 GB, bundles its own Ruby) is heavy and only used by the
# operator-launched exploit actions, so it stays opt-in. The JRE and ZAP it
# also needs are already installed above.
#   Enable with:  docker compose build --build-arg INSTALL_EXPLOIT_TOOLS=true
#   or set ELUCETIC_INSTALL_EXPLOIT_TOOLS=true in your .env and `docker compose build`.
ARG INSTALL_EXPLOIT_TOOLS=false
RUN if [ "$INSTALL_EXPLOIT_TOOLS" = "true" ]; then set -eux; \
        apt-get update; \
        apt-get install -y --no-install-recommends curl gnupg apt-transport-https; \
        curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb \
            -o /tmp/msfinstall; \
        chmod 755 /tmp/msfinstall; \
        /tmp/msfinstall; \
        rm -rf /tmp/msfinstall /var/lib/apt/lists/*; \
        msfconsole --version; \
    else echo "INSTALL_EXPLOIT_TOOLS=false — skipping Metasploit (ZAP is always present)"; fi

# Python dependencies in an isolated venv. Deliberately BELOW the exploit-tools
# layer: editing requirements.txt then rebuilds only this cheap layer and the
# app code, never the multi-GB Metasploit/ZAP install above it.
RUN python3 -m venv /opt/venv && /opt/venv/bin/pip install --upgrade pip
COPY requirements.lock /app/requirements.lock
RUN /opt/venv/bin/pip install -r /app/requirements.lock

# Application code.
WORKDIR /app
COPY elucetic/ /app/elucetic/
COPY frontend/ /app/frontend/
COPY wordlists/ /app/wordlists/
COPY VERSION /app/VERSION
RUN mkdir -p /app/data

# gowitness finds the system chromium instead of downloading its own.
ENV GOWITNESS_CHROME_PATH=/usr/bin/chromium

EXPOSE 8765
# Default command runs the API; the worker service overrides it in compose.
CMD ["uvicorn", "elucetic.main:app", "--host", "0.0.0.0", "--port", "8765", "--log-level", "warning"]
