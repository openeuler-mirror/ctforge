# ctforge 服务端镜像（多阶段构建：前端 → 服务端 → ctforged（含内嵌 agent） → 运行镜像）
# 目标：docker compose up -d --build 后开箱即用，无需宿主机预编译

# ---------- 前端 ----------
FROM node:22-alpine AS frontend
WORKDIR /build
COPY src/frontend/package*.json ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY src/frontend/ ./
RUN npm run build

# ---------- 服务端 ----------
FROM golang:1.26-alpine AS backend
WORKDIR /build
RUN apk add --no-cache git ca-certificates
COPY src/server/go.mod src/server/go.sum ./
ENV GOPROXY="https://goproxy.cn,https://mirrors.aliyun.com/goproxy/,direct" \
    GOSUMDB=off \
    GOFLAGS=-mod=mod \
    CGO_ENABLED=0
RUN go mod download
COPY src/server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ctforge-server ./cmd/ctforge-server

# ---------- ctforged + ctforgectl + payload（openEuler 容器构建产物） ----------
# ctforge 组件统一在 src/agent/Dockerfile（openeuler24:latest 基座）构建：
#   glibc 动态链接（dlopen 可用 → eBPF payload 后端可加载 light-skeleton 模块；
#   musl 静态二进制不支持 dlopen）+ 37 个 payload 模块镜像内构建并签名
# 本镜像直接消费其产物（先 make agent-image 或 make docker-build 构建）
FROM ctforge/agent-builder:latest AS agent-artifacts

# ---------- 运行镜像 ----------
# 服务端容器内不执行 ctforged/ctforgectl/payload（仅作为下载分发数据），
# 服务端为静态 Go 二进制，alpine 运行镜像即可（openEuler 只承担编译）
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata wget && \
    addgroup -S ctforge && adduser -S -G ctforge -h /var/lib/ctforge ctforge && \
    mkdir -p /var/lib/ctforge /app/static /etc/ctforge /app/bin /app/payload && \
    chown -R ctforge:ctforge /var/lib/ctforge /etc/ctforge
WORKDIR /app

# 拷贝产物（合体形态：agent 无独立产物，ctforge-agent* 即合体 ctforged）
COPY --from=backend       /out/ctforge-server                 /usr/local/bin/ctforge-server
COPY --from=frontend      /build/dist                         /app/static
COPY --from=agent-artifacts /out/bin/ctforged                 /app/bin/ctforged-amd64
COPY --from=agent-artifacts /out/bin/ctforgectl               /app/bin/ctforgectl
COPY --from=agent-artifacts /out/payload/                     /app/payload/
COPY --from=agent-artifacts /out/versions.json                /app/versions.json

# 软链，让 /download/agent 与 /download/ctforged 的默认查找路径命中（同一合体二进制；
# server 端点按 arch 查找 ctforge-agent-amd64 / 裸名，两个名字都要占住）
RUN ln -sf /app/bin/ctforged-amd64 /app/bin/ctforge-agent \
 && ln -sf /app/bin/ctforged-amd64 /app/bin/ctforge-agent-amd64 \
 && ln -sf /app/bin/ctforged-amd64 /app/bin/ctforged \
 && chmod 0755 /app/bin/ctforged-amd64 /app/bin/ctforgectl \
 && chown ctforge:ctforge /app/payload/*.so.xz /app/payload/*.elf.xz \
 && chmod 0400 /app/payload/*.so.xz /app/payload/*.elf.xz

ENV TZ=Asia/Shanghai \
    CTF_HTTP=:8080 \
    CTF_HTTPS=:9443 \
    CTF_SOCK=:9000 \
    CTF_STATIC=/app/static \
    CTF_ACCOUNTS=/var/lib/ctforge/accounts.json \
    CTF_DATA=/var/lib/ctforge \
    CTF_TLS_CERT=/etc/ctforge/server.crt \
    CTF_TLS_KEY=/etc/ctforge/server.key \
    CTF_AGENT_BIN_DIR=/app/bin \
    CTF_CTFD_BIN_DIR=/app/bin \
    CTF_CTL_BIN_DIR=/app/bin \
    CTF_PAYLOAD_DIR=/app/payload

EXPOSE 8080/tcp 9443/tcp 9000/tcp 9001/udp 2222/tcp
VOLUME ["/var/lib/ctforge", "/etc/ctforge"]
USER ctforge

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/usr/local/bin/ctforge-server"]
