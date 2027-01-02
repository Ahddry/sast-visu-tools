# Images of copper: targets "sast" (Opengrep) and "sca" (Syft and Grype).
# Build from the repository root:
#   docker build -f dockerfiles/Dockerfile --target sast -t copper-sast .
# To update a digest or a version, run dockerfiles/verify-pins.sh first.

FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d AS cosign
FROM ghcr.io/astral-sh/uv:0.14@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv
FROM python:3.13-slim-trixie@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f AS base

# copper and its locked dependencies, in their own virtual environment.
FROM base AS build
COPY --from=uv /uv /usr/local/bin/uv
WORKDIR /build
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN UV_PROJECT_ENVIRONMENT=/opt/copper UV_PYTHON_DOWNLOADS=never \
    uv sync --locked --no-dev --no-editable --extra mongodb

# Download helper shared by the stages that fetch the engines.
FROM base AS verifier
COPY --from=cosign /ko-app/cosign /usr/local/bin/cosign
RUN printf '%s\n' '#!/bin/sh' \
    'exec python3 -c "import sys, urllib.request; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])" "$1" "${1##*/}"' \
    >/usr/local/bin/fetch && chmod +x /usr/local/bin/fetch && mkdir /out
WORKDIR /download

FROM verifier AS opengrep
ARG TARGETARCH
ARG OPENGREP_VERSION=2.2.0
RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) binary=opengrep_linux_x86 ;; \
        arm64) binary=opengrep_linux_aarch64 ;; \
        *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    url="https://github.com/opengrep/opengrep/releases/download/v$OPENGREP_VERSION/$binary"; \
    fetch "$url"; fetch "$url.cert"; fetch "$url.sig"; \
    cosign verify-blob "$binary" --certificate "$binary.cert" --signature "$binary.sig" \
        --certificate-identity "https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com; \
    install -m 0755 "$binary" /out/opengrep

FROM verifier AS anchore
ARG TARGETARCH
ARG SYFT_VERSION=1.58.0
ARG GRYPE_VERSION=0.124.0
# The signed checksums name the version, so an older release cannot pass for this one.
RUN set -eu; \
    for release in "syft $SYFT_VERSION" "grype $GRYPE_VERSION"; do \
        tool="${release% *}"; version="${release#* }"; \
        url="https://github.com/anchore/$tool/releases/download/v$version"; \
        sums="${tool}_${version}_checksums.txt"; \
        archive="${tool}_${version}_linux_${TARGETARCH}.tar.gz"; \
        fetch "$url/$sums"; fetch "$url/$sums.sigstore.json"; fetch "$url/$archive"; \
        cosign verify-blob "$sums" --bundle "$sums.sigstore.json" \
            --certificate-identity "https://github.com/anchore/$tool/.github/workflows/release.yaml@refs/heads/main" \
            --certificate-oidc-issuer https://token.actions.githubusercontent.com; \
        grep " $archive\$" "$sums" | sha256sum -c -; \
        tar -xzf "$archive" -C /out "$tool"; \
    done

# What both images share.
FROM base AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 1001 copper \
    && useradd --uid 1001 --gid 1001 --create-home copper \
    && install -d -m 1777 /var/cache/copper
# The code is mounted by another user. Only these places are trusted by Git: the local mount
# and the workspaces of GitHub Actions and GitLab CI.
RUN for directory in /src '/src/*' '/__w/*' '/builds/*'; do \
        git config --system --add safe.directory "$directory"; \
    done
COPY --from=build /opt/copper /opt/copper
ENV PATH="/opt/copper/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    XDG_CACHE_HOME=/var/cache/copper
WORKDIR /src

FROM runtime AS sast
ARG OPENGREP_VERSION=2.2.0
COPY --from=opengrep /out/opengrep /usr/local/bin/opengrep
USER 1001:1001
# Also checks the version: the signature of a binary does not name it.
RUN copper --help >/dev/null \
    && HOME=/tmp XDG_CACHE_HOME=/tmp/smoke opengrep --version | grep -Fx "$OPENGREP_VERSION" \
    && rm -rf /tmp/smoke
CMD ["copper", "--help"]

FROM runtime AS sca
COPY --from=anchore /out/syft /out/grype /usr/local/bin/
ENV SYFT_CHECK_FOR_APP_UPDATE=false \
    GRYPE_CHECK_FOR_APP_UPDATE=false
USER 1001:1001
RUN copper --help >/dev/null \
    && HOME=/tmp XDG_CACHE_HOME=/tmp/smoke syft version >/dev/null \
    && HOME=/tmp XDG_CACHE_HOME=/tmp/smoke grype version >/dev/null \
    && rm -rf /tmp/smoke
CMD ["copper", "--help"]
