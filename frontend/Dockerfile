# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

FROM --platform=$BUILDPLATFORM sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9 AS builder

WORKDIR /tmp/web-build
ENV pnpm_config_manage_package_manager_versions=false \
    HOME=/tmp

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc tsconfig.json vite.config.ts index.html ./
COPY src ./src
RUN pnpm install --frozen-lockfile && pnpm run build

FROM nginxinc/nginx-unprivileged:1.27-alpine@sha256:65e3e85dbaed8ba248841d9d58a899b6197106c23cb0ff1a132b7bfe0547e4c0 AS runtime

COPY --from=builder /tmp/web-build/dist /usr/share/nginx/html
COPY nginx/default.conf /etc/nginx/conf.d/default.conf

USER 101

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["wget", "-qO-", "http://127.0.0.1:8080/"]
