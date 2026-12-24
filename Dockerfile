# syntax=docker/dockerfile:1
# BookVault: ebook + audiobook DRM-removal backup service.
# One image serves both roles: `serve` (web app + built-in worker) and `worker` (remote worker).

ARG DEBIAN=trixie-slim
# SPDX-License-Identifier: AGPL-3.0-or-later

# ---------------------------------------------------------------- calibre plugins
FROM debian:${DEBIAN} AS plugins
ARG DEDRM_COMMIT=7379b453199ed1ba91bf3a4ce4875d5ed3c309a9
ARG KFX_INPUT_URL=https://plugins.calibre-ebook.com/291290.zip
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl python3 unzip \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# DeDRM (noDRM fork) built from a pinned commit; its last tagged release predates current calibre
RUN curl -fsSL "https://github.com/noDRM/DeDRM_tools/archive/${DEDRM_COMMIT}.tar.gz" | tar xz \
    && cd "DeDRM_tools-${DEDRM_COMMIT}" && python3 make_release.py \
    && unzip -o DeDRM_tools.zip DeDRM_plugin.zip -d /build/out
RUN curl -fsSL -o /build/out/KFX_Input.zip "${KFX_INPUT_URL}"

# ---------------------------------------------------------------- runtime
FROM debian:${DEBIAN}
ARG CALIBRE_VERSION=9.20.0
# uid/gid the app runs as; match the owner of your output folders
ARG PUID=1000
ARG PGID=1000
ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    QT_QPA_PLATFORM=offscreen \
    BV_CALIBRE_BIN=/opt/calibre BV_CALIBRE_CONFIG=/opt/calibre-config \
    PATH=/opt/venv/bin:/opt/calibre:$PATH

# ffmpeg for audio; the libs calibre's bundled Qt needs to run headless
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl xz-utils tini python3 python3-venv ffmpeg \
      libegl1 libopengl0 libgl1 libglx0 libxcb-cursor0 libxkbcommon0 libxkbcommon-x11-0 \
      libnss3 libfontconfig1 libfreetype6 libxcomposite1 libxdamage1 libxrandr2 libxtst6 \
      libxkbfile1 libdbus-1-3 libasound2t64 libxi6 libxrender1 libxcb-icccm4 libxcb-image0 \
      libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 libxcb-xinerama0 libxcb-xkb1 \
      fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# calibre (official binary build, pinned; calibre's own server keeps old versions, GitHub only the latest)
RUN arch="$(dpkg --print-architecture)"; case "$arch" in amd64) carch=x86_64;; arm64) carch=arm64;; *) echo "unsupported $arch"; exit 1;; esac; \
    mkdir -p /opt/calibre \
    && curl -fsSL "https://download.calibre-ebook.com/${CALIBRE_VERSION}/calibre-${CALIBRE_VERSION}-${carch}.txz" \
       | tar xJ -C /opt/calibre \
    && /opt/calibre/ebook-convert --version | head -1

# install plugins into a baseline calibre config that each job copies
COPY --from=plugins /build/out/ /tmp/plugins/
RUN mkdir -p /opt/calibre-config \
    && CALIBRE_CONFIG_DIRECTORY=/opt/calibre-config calibre-customize -a /tmp/plugins/DeDRM_plugin.zip \
    && CALIBRE_CONFIG_DIRECTORY=/opt/calibre-config calibre-customize -a /tmp/plugins/KFX_Input.zip \
    && CALIBRE_CONFIG_DIRECTORY=/opt/calibre-config calibre-customize -l | grep -E "DeDRM|KFX" \
    && rm -rf /tmp/plugins && chmod -R a+rX /opt/calibre-config

# python app
COPY requirements.txt /app/requirements.txt
RUN python3 -m venv /opt/venv && pip install --no-cache-dir -r /app/requirements.txt
COPY bookvault /app/bookvault
COPY LICENSE THIRD_PARTY_NOTICES.md /app/
WORKDIR /app

RUN (getent group "${PGID}" >/dev/null || groupadd -g "${PGID}" bookvault) \
    && useradd -u "${PUID}" -g "${PGID}" -m -s /usr/sbin/nologin bookvault \
    && mkdir -p /config /data /output /watch /work \
    && chown "${PUID}:${PGID}" /config /data /output /watch /work
USER bookvault
VOLUME ["/config", "/data", "/output", "/watch", "/work"]
EXPOSE 8080
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s \
  CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["tini", "--", "python", "-m", "bookvault"]
CMD ["serve"]
