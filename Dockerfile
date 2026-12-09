# syntax=docker/dockerfile:1
#
# ARTEX 主服务镜像（二开版）
#
# 设计：以官方 ruoji6/artex 为基座（已含 debian + curl/ca-certificates + start.sh + 内嵌前端骨架），
# 只在其上编译 Go 二进制（含 SCA 二开代码）并替换 /app/artex。
# 这样构建不需要 apt（国内 debian 源极慢）、不需要拉 golang/node 大镜像。
#
# clone 后一条命令：
#   DOCKER_BUILDKIT=0 docker compose up -d --build
#
# 可覆盖 build-arg：GO_VERSION / NODE_VERSION / 各下载源 / GOPROXY / NPM_REGISTRY
#
ARG BASE_IMAGE=ruoji6/artex:latest
ARG GO_VERSION=1.26.10
ARG NODE_VERSION=22.11.0
ARG GO_TARBALL_URL=https://golang.google.cn/dl
ARG NODE_TARBALL_URL=https://npmmirror.com/mirrors/node

# ---------- 前端静态产物 ----------
FROM ${BASE_IMAGE} AS web
ARG NODE_VERSION
ARG NODE_TARBALL_URL
ARG NPM_REGISTRY=https://registry.npmjs.org
USER root
RUN set -eux; \
    curl -fsSL --retry 3 "${NODE_TARBALL_URL}/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.gz" -o /tmp/node.tgz; \
    tar -xzf /tmp/node.tgz -C /usr/local --strip-components=1; \
    rm -f /tmp/node.tgz; \
    node -v; npm -v
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm config set registry "$NPM_REGISTRY" && npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build:static

# ---------- Go 编译 ----------
FROM ${BASE_IMAGE} AS build
ARG GO_VERSION
ARG GO_TARBALL_URL
ARG GOPROXY=https://proxy.golang.org,direct
USER root
ENV GOPROXY=$GOPROXY GOFLAGS=-mod=mod CGO_ENABLED=0 PATH=/usr/local/go/bin:$PATH
RUN set -eux; \
    curl -fsSL --retry 3 "${GO_TARBALL_URL}/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tgz; \
    tar -C /usr/local -xzf /tmp/go.tgz; \
    rm -f /tmp/go.tgz; \
    go version
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN rm -rf server/webui/dist && mkdir -p server/webui/dist
COPY --from=web /src/web/out/ ./server/webui/dist/
RUN go build -tags embedui -o /out/artex ./cmd/artex

# ---------- 运行镜像：官方镜像 + 新二进制 ----------
FROM ${BASE_IMAGE}
USER root
COPY --from=build /out/artex /app/artex
RUN chmod +x /app/artex
EXPOSE 8787 8788
