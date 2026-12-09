# hullcheck: one image that bundles open-source security scanners and merges
# their output into one report. Every tool version is pinned here; bump them in one place.
# Only tools and rules under licenses that allow commercial use are bundled
# (see THIRD_PARTY_NOTICES.md).
ARG TRIVY_VERSION=0.77.0
ARG GRYPE_VERSION=v0.122.1
ARG OSV_VERSION=v2.7.1
ARG GITLEAKS_VERSION=v8.30.1
ARG NUCLEI_VERSION=v3.11.1
ARG SUBFINDER_VERSION=v2.17.0
ARG HTTPX_VERSION=v1.13.1

FROM aquasec/trivy:${TRIVY_VERSION} AS trivy
FROM anchore/grype:${GRYPE_VERSION} AS grype
FROM ghcr.io/google/osv-scanner:${OSV_VERSION} AS osv
FROM ghcr.io/gitleaks/gitleaks:${GITLEAKS_VERSION} AS gitleaks
# Domain scanning (--domain): ProjectDiscovery tools, MIT.
FROM projectdiscovery/nuclei:${NUCLEI_VERSION} AS nuclei
FROM projectdiscovery/subfinder:${SUBFINDER_VERSION} AS subfinder
FROM projectdiscovery/httpx:${HTTPX_VERSION} AS httpx

# SAST engine (Opengrep, LGPL-2.1) and rules (GitLab sast-rules, MIT + LGPL-3.0).
FROM python:3.13-slim AS sast
ARG TARGETARCH
ARG OPENGREP_VERSION=v2.1.0
ARG OPENGREP_SHA256_AMD64=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_SHA256_ARM64=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092
ARG RULES_COMMIT=c2968c5442acb50587b79c1c510f8fc3d5929a5f
ARG RULES_SHA256=0d0601b7258cda2703cce9f55bba1db1ac4775a2fb665563fb082c49c7b5de46
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) a=x86; sum="$OPENGREP_SHA256_AMD64" ;; \
      arm64) a=aarch64; sum="$OPENGREP_SHA256_ARM64" ;; \
      *) echo "unsupported arch $TARGETARCH"; exit 1 ;; \
    esac; \
    curl -fsSL -o /opengrep "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_${a}"; \
    echo "$sum  /opengrep" | sha256sum -c -; \
    chmod +x /opengrep
RUN set -eux; \
    curl -fsSL -o /tmp/rules.tgz "https://gitlab.com/gitlab-org/security-products/sast-rules/-/archive/${RULES_COMMIT}/sast-rules-${RULES_COMMIT}.tar.gz"; \
    echo "${RULES_SHA256}  /tmp/rules.tgz" | sha256sum -c -; \
    mkdir /tmp/r && tar xzf /tmp/rules.tgz -C /tmp/r --strip-components=1; \
    mkdir -p /rules/mit /rules/lgpl-3.0; \
    for d in c csharp go java javascript python scala; do cp -r "/tmp/r/$d" /rules/mit/; done; \
    cp -r /tmp/r/rules/gitlab /rules/mit/gitlab; \
    cp /tmp/r/LICENSE /rules/mit/LICENSE; \
    cp -r /tmp/r/rules/lgpl/. /rules/lgpl-3.0/; \
    # rules/lgpl-cc carries the Commons Clause (no paid services): never bundled.
    find /rules -type f ! -name '*.yml' ! -name '*.yaml' ! -name LICENSE -delete; \
    if grep -rl "Commons Clause" /rules; then echo "Commons Clause content found"; exit 1; fi

FROM python:3.13-slim
ARG CHECKOV_VERSION=3.4.14
ARG ZIZMOR_VERSION=1.33.1
ARG CHECKDMARC_VERSION=6.0.4
ARG TESTSSL_VERSION=v3.2.5
ARG TESTSSL_SHA256=23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779

# git for the repository scan; the rest is what testssl.sh needs.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl bsdextrautils dnsutils procps openssl \
 && rm -rf /var/lib/apt/lists/*

# testssl.sh (GPL-2.0, run as a separate program): TLS configuration of web hosts.
RUN set -eux; \
    curl -fsSL -o /tmp/testssl.tgz "https://github.com/testssl/testssl.sh/archive/refs/tags/${TESTSSL_VERSION}.tar.gz"; \
    echo "${TESTSSL_SHA256}  /tmp/testssl.tgz" | sha256sum -c -; \
    mkdir /opt/testssl && tar xzf /tmp/testssl.tgz -C /opt/testssl --strip-components=1; \
    rm -rf /tmp/testssl.tgz /opt/testssl/bin/*.Darwin* /opt/testssl/doc /opt/testssl/t; \
    ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh

# PyYAML (MIT) for reading pnpm lockfiles in hullcheck itself.
RUN pip install --no-cache-dir pyyaml==6.0.3

# Python tools in their own virtualenvs so their dependency pins never clash.
RUN set -eux; \
    for spec in "checkov==${CHECKOV_VERSION}" "zizmor==${ZIZMOR_VERSION}" "checkdmarc==${CHECKDMARC_VERSION}"; do \
      name="${spec%%=*}"; \
      python -m venv "/opt/$name"; \
      "/opt/$name/bin/pip" install --no-cache-dir "$spec"; \
      ln -s "/opt/$name/bin/$name" "/usr/local/bin/$name"; \
    done

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=sast /opengrep /usr/local/bin/opengrep
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=subfinder /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=httpx /usr/local/bin/httpx /usr/local/bin/httpx
COPY --from=sast /rules /opt/hullcheck-rules
COPY rules/ /opt/hullcheck-rules/hullcheck/

COPY hullcheck /opt/hullcheck/hullcheck
COPY LICENSE THIRD_PARTY_NOTICES.md /opt/hullcheck/
ENV PYTHONPATH=/opt/hullcheck \
    PYTHONUNBUFFERED=1 \
    HULLCHECK_RULES=/opt/hullcheck-rules \
    CHECKOV_RUN_SCA_PACKAGE_SCAN_V2=false \
    XDG_CACHE_HOME=/cache \
    TRIVY_CACHE_DIR=/cache/trivy

LABEL org.opencontainers.image.title="hullcheck" \
      org.opencontainers.image.description="One command, every open-source security check, one report" \
      org.opencontainers.image.licenses="Apache-2.0"

# Zero config: mount the repository at /src; the report lands in /src/.hullcheck.
WORKDIR /src
ENTRYPOINT ["python", "-m", "hullcheck"]
CMD ["/src"]
