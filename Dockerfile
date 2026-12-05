# syntax=docker/dockerfile:1.7
# =============================================================================
# Ronny WebScanner - based on KP WebScanner (Kevin Pirnie, MIT)
# Original: https://github.com/kpirnie/webscanner
# Version: master (override WEBSCANNER_VERSION at build time)
# Build: DOCKER_BUILDKIT=1 docker build --progress=plain -t ronny-webscanner:master .
# =============================================================================

# -----------------------------------------------------------------------------
# Stage 1: Compile Go scanners
# -----------------------------------------------------------------------------
FROM golang:1.27.4-trixie AS go-builder

ENV GOPATH=/go \
    GOBIN=/go/bin \
    GOTOOLCHAIN=local \
    GOPROXY=https://proxy.golang.org|direct \
    CGO_ENABLED=1 \
    GOOS=linux \
    GOARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git gcc libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

# BuildKit caches persist between builds; separate layers protect successful steps.
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
    && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eu; \
    for attempt in 1 2 3; do \
      if go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1; then exit 0; fi; \
      echo "Nuclei installation failed (attempt ${attempt}/3)" >&2; \
      sleep 10; \
    done; \
    exit 1

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/projectdiscovery/katana/cmd/katana@latest \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/ffuf/ffuf/v2@latest \
    && go install github.com/OJ/gobuster/v3@latest \
    && go install github.com/hahwul/dalfox/v2@latest

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1

# -----------------------------------------------------------------------------
# Stage 2: Runtime image (same Debian generation as builder for CGO/glibc)
# -----------------------------------------------------------------------------
FROM debian:trixie-slim AS scanner
ARG WEBSCANNER_VERSION=master
ARG WEBSCANNER_REVISION=unknown
LABEL org.opencontainers.image.version="${WEBSCANNER_VERSION}" \
      org.opencontainers.image.revision="${WEBSCANNER_REVISION}" \
      org.opencontainers.image.description="Ronny WebScanner - Remote Web Application & Infrastructure Security Assessment Framework"

ENV WEBSCANNER_VERSION=${WEBSCANNER_VERSION} \
    WEBSCANNER_REVISION=${WEBSCANNER_REVISION} \
    DEBIAN_FRONTEND=noninteractive \
    ZAP_DIR=/opt/zap \
    JAVA_OPTS=-Xmx512m \
    WPSCAN_API_TOKEN= \
    SHODAN_API_KEY= \
    CENSYS_APP_ID= \
    CENSYS_TOKEN= \
    PATH=/opt/scanner-venv/bin:/opt/zap:${PATH}

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget git bash jq \
      dnsutils iputils-ping net-tools libpcap-dev procps nmap \
      openssl bsdextrautils \
      ruby ruby-dev libxml2 libxml2-dev libxslt1-dev zlib1g-dev \
      build-essential libcurl4-openssl-dev libgmp-dev \
      perl libnet-ssleay-perl libio-socket-ssl-perl liburi-perl libwww-perl \
      libjson-perl libxml-writer-perl \
      python3 python3-pip python3-venv python3-jinja2 \
      dirb default-jre-headless \
    && rm -rf /var/lib/apt/lists/*

# Dictionaries: fail if download fails rather than silently create an empty list.
RUN mkdir -p /usr/share/wordlists \
    && curl -fSL --retry 3 --retry-all-errors \
       https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/big.txt \
       -o /usr/share/wordlists/big.txt \
    && test -s /usr/share/wordlists/big.txt

# Node.js (NodeSource LTS)
RUN curl -fsSL --retry 3 --retry-all-errors \
      https://deb.nodesource.com/setup_lts.x -o /tmp/nodesource_setup.sh \
    && bash /tmp/nodesource_setup.sh \
    && rm /tmp/nodesource_setup.sh \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*

# Python applications in a dedicated virtual environment.
RUN python3 -m venv /opt/scanner-venv \
    && /opt/scanner-venv/bin/pip install --no-cache-dir arjun shodan censys wafw00f ssh-audit==3.3.0 checkdmarc==6.0.4 Jinja2==3.1.6

# WhatWeb
RUN git clone --depth 1 https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
    && chmod +x /opt/whatweb/whatweb \
    && ln -s /opt/whatweb/whatweb /usr/local/bin/whatweb

# WPScan. Vulnerability database updates need a runtime API token.
RUN gem install wpscan --no-document

# sqlmap: always invoke the script via python3 (not /usr/bin/env python).
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap \
    && printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap \
    && chmod +x /usr/local/bin/sqlmap

# Mozilla HTTP Observatory
RUN npm install -g @mdn/mdn-http-observatory

# Retire.js and the immutable offline vulnerability database.
RUN npm install -g --ignore-scripts --no-audit --no-fund retire@6.1.2 \
    && mkdir -p /opt/retirejs \
    && curl -fsSL --retry 3 \
       https://raw.githubusercontent.com/RetireJS/retire.js/02cd356e6fe5600dc1dbc54b599eba95fad8b601/repository/jsrepository-v5.json \
       -o /opt/retirejs/jsrepository.json \
    && printf '%s  %s\n' 30b6091ae159c9b665e2fb656bd28756e337dee0ac25d5c07e4404100692ca9e /opt/retirejs/jsrepository.json \
       | sha256sum -c -

# Nikto
RUN git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto \
    && chmod +x /opt/nikto/program/nikto.pl \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

# testssl.sh
RUN git init /opt/testssl \
    && git -C /opt/testssl fetch --depth 1 https://github.com/testssl/testssl.sh.git e921d68e5e748cba438dd600b7e9923a1e1bd316 \
    && git -C /opt/testssl checkout --detach FETCH_HEAD \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# OWASP ZAP release validated with the passive automation plan.
RUN set -eu; \
    ZAP_VERSION=2.17.1; \
    wget -q --tries=3 \
      "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
      -O /tmp/zap.tar.gz; \
    printf '%s  %s\n' 422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58 /tmp/zap.tar.gz \
      | sha256sum -c -; \
    mkdir -p "$ZAP_DIR"; \
    tar -xzf /tmp/zap.tar.gz -C "$ZAP_DIR" --strip-components=1; \
    rm /tmp/zap.tar.gz; \
    mkdir -p /root/.ZAP/session /root/.ZAP/dirbuster /root/.ZAP/fuzzers /root/.ZAP/plugin

# Compiled Go scanners
COPY --from=go-builder /go/bin/httpx       /usr/local/bin/httpx
COPY --from=go-builder /go/bin/subfinder   /usr/local/bin/subfinder
COPY --from=go-builder /go/bin/naabu       /usr/local/bin/naabu
COPY --from=go-builder /go/bin/nuclei      /usr/local/bin/nuclei
COPY --from=go-builder /go/bin/katana      /usr/local/bin/katana
COPY --from=go-builder /go/bin/dnsx        /usr/local/bin/dnsx
COPY --from=go-builder /go/bin/ffuf        /usr/local/bin/ffuf
COPY --from=go-builder /go/bin/gobuster    /usr/local/bin/gobuster
COPY --from=go-builder /go/bin/dalfox      /usr/local/bin/dalfox
COPY --from=go-builder /go/bin/osv-scanner /usr/local/bin/osv-scanner

# Fetch templates at build time; missing templates should fail the image build.
RUN nuclei -update-templates -silent \
    && test -d /root/nuclei-templates

# Offline report generator
COPY reporting/ /usr/local/lib/ronny-webscanner/reporting/

# Scanner entrypoint
COPY scripts/scope_filter.py /usr/local/lib/ronny-webscanner/scope_filter.py
COPY scripts/stream_log.py /usr/local/lib/ronny-webscanner/stream_log.py
COPY scan.sh /usr/local/bin/scan.sh
RUN chmod +x /usr/local/bin/scan.sh \
    && /usr/local/bin/sqlmap --version \
    && python3 --version \
    && node --version \
    && test -x /usr/local/bin/nuclei

VOLUME ["/output"]
WORKDIR /output
ENTRYPOINT ["/usr/local/bin/scan.sh"]
CMD ["--help"]


# Optional Chromium variant. The regular image remains the default target.
FROM scanner AS browser
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers
RUN useradd --create-home --shell /usr/sbin/nologin browser-scan \
    && /opt/scanner-venv/bin/pip install --no-cache-dir playwright==1.64.1 \
    && /opt/scanner-venv/bin/python3 -m playwright install --with-deps chromium \
    && chmod -R a+rX /opt/playwright-browsers \
    && rm -rf /var/lib/apt/lists/*

FROM scanner AS default
