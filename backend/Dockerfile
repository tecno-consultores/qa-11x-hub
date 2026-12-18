# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

FROM --platform=$BUILDPLATFORM sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7 AS builder

ARG TARGETARCH
WORKDIR /tmp/build
ENV UV_PYTHON_DOWNLOADS=false \
    UV_CACHE_DIR=/tmp/uv-cache \
    HOME=/tmp

COPY pyproject.toml uv.lock ./
RUN case "${TARGETARCH}" in \
      amd64) UV_PLAT="x86_64-unknown-linux-gnu" ;; \
      arm64) UV_PLAT="aarch64-unknown-linux-gnu" ;; \
      *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 2 ;; \
    esac \
    && uv export --frozen --no-dev --no-editable --no-emit-project --format requirements-txt -o /tmp/reqs.txt \
    && uv pip install --require-hashes --only-binary :all: --python-platform "${UV_PLAT}" --python-version 3.15 --target /tmp/site-packages -r /tmp/reqs.txt

FROM sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7 AS runtime

WORKDIR /app
ENV PYTHONPATH="/opt/qa-hub-deps:/app/src" \
    PATH="/opt/qa-hub-deps/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HUB_FORWARDED_ALLOW_IPS="172.16.0.0/12,10.0.0.0/8,127.0.0.1" \
    HOME=/tmp

COPY --from=builder /tmp/site-packages /opt/qa-hub-deps
COPY alembic.ini ./
COPY migrations ./migrations
COPY src ./src

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]

CMD ["sh", "-c", "exec python3 -m uvicorn qa_hub.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${HUB_FORWARDED_ALLOW_IPS:-172.16.0.0/12,10.0.0.0/8,127.0.0.1}\""]
