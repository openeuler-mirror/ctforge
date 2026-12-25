# CTForge 研发文档

> 面向研发与贡献者的架构与实现文档。**运维用户请看使用手册：[doc/USAGE.md](USAGE.md)**，**payload 模块贡献者请看 [PAYLOAD.md](PAYLOAD.md)**

## 1. 项目概述

CTForge 是一个基于 eBPF 的 Linux 安全框架，集成了主机监控、远程运维、Web 控制台三大能力。项目各组件来源：

| 组件 | 功能 | 技术栈 |
|------|------|--------|
| eBPF 核心 | eBPF 内核防护、payload 动态加载、SM2 签名 | C + eBPF + libbpf |
| 监控运维 | 主机监控、远程终端、文件管理、告警通知 | Go + Vue3 + C |

CTForge 将 eBPF 防护与 Web 化运维能力整合到统一平台。

## 2. 架构设计

### 2.1 整体架构

```
┌─────────────────────────────────────────────────────────────┐
│                    用户浏览器 (Web Console)                   │
│              Vue3 + TDesign + xterm.js + ECharts             │
└──────────────────────┬──────────────────────────────────────┘
                       │ HTTPS / WebSocket
┌──────────────────────▼──────────────────────────────────────┐
│                  CTForge Server (Go)                        │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │
│  │ HTTP API │ │ WebSocket│ │ SSH 跳板 │ │  告警引擎     │  │
│  └──────────┘ └──────────┘ └──────────┘ └──────────────┘  │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────────┐  │
│  │ 用户认证  │ │ 权限管理  │ │ 审计日志  │ │  AI 分析     │  │
│  └──────────┘ └──────────┘ └──────────┘ └──────────────┘  │
└──────────────────────┬──────────────────────────────────────┘
                       │ JSON over TCP (TLS 1.2+)
        ┌──────────────┼──────────────┐
        │              │              │
┌───────▼──────┐ ┌─────▼──────┐ ┌────▼───────┐
│  ctforged    │ │  ctforged  │ │  ctforged  │
│ (Host A)     │ │ (Host B)   │ │ (Host C)   │
│ ┌──────────┐ │ │            │ │ ┌──────────┐│
│ │内嵌agent │ │ │            │ │ │内嵌agent ││
│ │线程(桥接)│ │ │            │ │ │线程(桥接)││
│ │    │unix │ │ │            │ │ │    │unix ││
│ │ ┌──▼────┐ │ │            │ │ │ ┌──▼────┐││
│ │ │eBPF   │ │ │            │ │ │ │eBPF   │││
│ │ └───────┘ │ │            │ │ │ └───────┘││
│ └──────────┘ │ │            │ │ └──────────┘│
└──────────────┘ └────────────┘ └─────────────┘
```

### 2.2 组件说明

| 组件 | 语言 | 职责 |
|------|------|------|
| `ctforge-server` | Go | 中心服务端，REST API + WebSocket + SSH 跳板 |
| `ctforged` | C | 合体进程：eBPF 守护进程 + 内嵌 agent 线程（原 ctforge-agent 已并入，单进程单服务） |
| `ctforgectl` | C | 本地管理 CLI，通过 unix socket 控制 ctforged |
| `frontend` | Vue3 | Web 控制台，TDesign 组件库 |

## 3. 目录结构

```
ctforge/
├── Makefile                 # 顶层构建入口
├── README.md
├── .gitignore
├── doc/                     # 研发文档目录（本文件所在）
│   └── README.md            # 本文档
└── src/
    ├── server/              # Go 服务端
    │   ├── cmd/server/      # main.go 入口
    │   ├── internal/
    │   │   ├── agentconn/   # agent 连接管理
    │   │   ├── ai/          # AI 诊断
    │   │   ├── auth/        # 认证与 RBAC
    │   │   ├── deploy/      # 一键部署脚本生成
    │   │   ├── discover/    # UDP 局域网发现
    │   │   ├── history/     # 操作审计
    │   │   ├── httpapi/     # HTTP API + WebSocket
    │   │   ├── identity/    # server_id 身份绑定
    │   │   ├── monitor/     # 指标聚合
    │   │   ├── notify/      # 邮件/Webhook 通知
    │   │   ├── perms/       # 29 个权限点管理
    │   │   ├── portfwd/     # 端口转发
    │   │   ├── proto/       # 协议定义
    │   │   ├── rules/       # 告警规则引擎
    │   │   ├── sshgateway/  # SSH 跳板机
    │   │   ├── store/       # 内存存储 + JSON 持久化
    │   │   ├── tasks/       # 定时任务引擎
    │   │   └── tlscfg/      # TLS 证书管理
    │   ├── go.mod
    │   ├── go.sum
    │   └── Dockerfile
    │
    ├── agent/               # C 侧统一组件目录（源码自 feature 树 security/ctforge 同步）
    │   ├── ctforged/        # eBPF 守护进程（合体：含内嵌 agent 线程）
    │   │   ├── ctforged.c   # daemon 主程序（启动 agent 线程 + 逆序清理）
    │   │   ├── server.c     # JSON-RPC 服务（workpool 异步）
    │   │   ├── payload*.c   # payload 加载/管理（eBPF + kmod 双后端）
    │   │   ├── agent/       # 原 clients 的 22 个 agent 模块（已合体，无独立产物）
    │   │   │   ├── agent.c  # 主循环 + 消息分发（线程化：ctc_agent_main）
    │   │   │   ├── ctforge.c# CTForge eBPF 桥接（unix socket 自连同进程）
    │   │   │   ├── net.c    # TCP/TLS 连接
    │   │   │   ├── config.c # 配置管理（agent 线程配置，合一进 ctforge.cfg 的 agent 段）
    │   │   │   └── …        # metrics/terminal/files/sysadmin/… 共 22 模块
    │   │   ├── ctforge.cfg  # 合一配置样例（daemon 字段 + machineid + agent 段）
    │   │   └── ctforged.service
    │   ├── ctforgectl/      # 本地管理 CLI
    │   ├── common/          # daemon 公共库（config/log/tools/signature）
    │   ├── include/         # daemon 头文件
    │   ├── libbpf/          # patched libbpf（per-program 签名验证）
    │   ├── ctforge-signer/  # 签名/密钥工具链（构建宿主用）
    │   ├── payload-ebpf/    # 37 个 eBPF payload 模块
    │   ├── payload-kmod/    # 内核模块 payload
    │   └── Makefile         # C 侧子树构建入口
    │
    ├── frontend/            # Vue3 前端
    │   ├── src/
    │   │   ├── pages/
    │   │   │   ├── login/           # 登录
    │   │   │   ├── monitor/         # 主机监控
    │   │   │   │   ├── agents/      #   主机列表
    │   │   │   │   ├── overview/    #   总览
    │   │   │   │   ├── detail/      #   详情
    │   │   │   │   ├── hardware/    #   硬件信息
    │   │   │   │   ├── network/     #   网络监控
    │   │   │   │   ├── logs/        #   日志分析
    │   │   │   │   ├── ctforge/     #   CTForge 管理 ★新增
    │   │   │   │   ├── syslog/      #   系统日志
    │   │   │   │   ├── terminal/    #   远程终端
    │   │   │   │   ├── files/       #   文件管理
    │   │   │   │   ├── services/    #   系统服务
    │   │   │   │   ├── packages/    #   软件包
    │   │   │   │   ├── docker/      #   Docker
    │   │   │   │   ├── portfwd/     #   端口转发
    │   │   │   │   ├── sysusers/    #   系统账户
    │   │   │   │   ├── exec/        #   命令执行
    │   │   │   │   ├── config/      #   客户端配置
    │   │   │   │   └── security/    #   安全审计
    │   │   │   ├── system/          # 系统管理
    │   │   │   │   ├── accounts/    #   账户管理
    │   │   │   │   ├── alerts/      #   告警中心
    │   │   │   │   ├── approvals/   #   批准管理
    │   │   │   │   ├── auditlog/    #   操作审计
    │   │   │   │   ├── groups/      #   分组授权
    │   │   │   │   ├── notify/      #   通知配置
    │   │   │   │   ├── settings/    #   系统设置
    │   │   │   │   ├── stats/       #   统计视图
    │   │   │   │   ├── tasks/       #   定时任务
    │   │   │   │   └── topology/    #   网络拓扑
    │   │   │   └── result/          # 结果页面
    │   │   ├── api/         # API 客户端
    │   │   │   └── ctforge.ts       #   CTForge API ★新增
    │   │   ├── router/      # 路由
    │   │   ├── store/       # Pinia 状态
    │   │   ├── layouts/     # 布局组件
    │   │   ├── locales/     # i18n
    │   │   └── ...
    │   ├── package.json
    │   └── vite.config.ts
    │
    ├── ctforged/            # eBPF 守护进程（原有）
    │   ├── ctforged.c       # 主程序
    │   ├── server.c         # JSON-RPC 服务器
    │   ├── payload.c        # payload 模块管理
    │   ├── signature.c      # SM2 签名验证
    │   ├── netlink.c        # netlink 通信
    │   ├── ctforge.h        # 公共头文件
    │   └── Makefile
    │
    ├── ctforgectl/          # 管理 CLI（原有）
    │   └── ctforgectl.c
    │
    ├── payload/             # eBPF payload 模块（原有）
    ├── key/                 # SM2 密钥（原有）
    ├── configs/             # 配置文件（原有）
    └── scripts/             # systemd service（原有）
```

## 4. CTForge eBPF 集成设计

### 4.1 集成思路

CTForge 原有的 eBPF 能力（payload 加载/卸载/状态查询）通过 `ctforged` 守护进程提供 JSON-RPC 接口。为了让 Web 控制台能够远程管理这些功能，在客户端 agent 中增加 **桥接模块**：

```
前端 ──HTTP──► Server ──MSG_CTF_*──► Agent(ctforge.c) ──JSON-RPC──► ctforged
```

### 4.2 消息协议

Agent 与 Server 之间使用 CTForge 原生协议，新增 5 种消息类型：

| 消息类型 | 方向 | 说明 |
|----------|------|------|
| `ctf_lsmod` | Server → Agent | 查询已加载模块列表 |
| `ctf_insmod` | Server → Agent | 加载 payload 模块 `{module: "name"}` |
| `ctf_rmmod` | Server → Agent | 卸载 payload 模块 `{module: "name"}` |
| `ctf_mod` | Server → Agent | 执行子命令 `{module: "name", subcmd: "cmd"}` |
| `ctf_status` | Server → Agent | 查询守护进程状态 |

Agent 收到消息后，通过 unix socket 或 TCP 连接到本地 `ctforged`，发送 JSON-RPC 请求并透传响应。

### 4.3 ctforge.c 桥接模块

```c
// 核心函数
char *ctc_ctforge_exec(const char *method, const char *params);

// 内部流程：
// 1. 读取 /etc/ctforge/ctforge.cfg 获取 listen 地址
// 2. 连接 ctforged（unix://path 或 host:port）
// 3. 构造 JSON-RPC 请求: {"jsonrpc":"6.0","type":0,"taskid":...,"method":"...","reqmsg":{"params":"..."}}
// 4. 发送并读取响应
// 5. 提取 resmsg 字段返回
```

**安全设计**：方法白名单限制（仅允许 `lsmod/insmod/rmmod/mod/status`），防止通过 agent 执行任意 RPC。

### 4.4 Server API

| 端点 | 方法 | 权限 | 说明 |
|------|------|------|------|
| `/api/agents/{id}/ctforge/lsmod` | POST | operator | 模块列表 |
| `/api/agents/{id}/ctforge/status` | POST | operator | 守护进程状态 |
| `/api/agents/{id}/ctforge/insmod` | POST | operator | 加载模块 `{module}` |
| `/api/agents/{id}/ctforge/rmmod` | POST | operator | 卸载模块 `{module}` |
| `/api/agents/{id}/ctforge/mod` | POST | operator | 子命令 `{module, subcmd}` |

### 4.5 前端页面

**CTForge 管理** 页面 (`/monitor/ctforge`) 提供：

- **守护进程状态**卡片：显示 ctforged 运行状态
- **已加载模块**表格：列出所有模块，支持选择卸载
- **加载模块**表单：输入模块名，一键加载
- **子命令执行**表单：对指定模块执行子命令，显示 JSON 结果

## 5. 构建与部署

### 5.1 构建要求

**方式 A（推荐）：全部在容器内构建** —— 宿主机只需 Docker 20.10+ / Compose v2，无任何语言工具链依赖。

**方式 B：宿主机直接构建** —— 需要下表工具链。

| 组件 | 依赖 |
|------|------|
| ctforged（含内嵌 agent） | clang, libbpf, libelf, libuv, json-c, openssl, liblzma |
| ctforge-server | Go ≥ 1.26（必须 `CGO_ENABLED=0`，产物要跑在 alpine 容器里） |
| frontend | Node.js ≥ 22.12, npm |

### 5.2 容器内构建（推荐，零宿主依赖）

`src/server/Dockerfile` 是一个 4 阶段多阶段构建，全部编译都在容器里完成：

| Stage | 基础镜像 | 产出 |
|-------|----------|------|
| `frontend` | node:22-alpine | `dist/`（`npm ci && npm run build`） |
| `backend` | golang:1.26-alpine | `ctforge-server`（`CGO_ENABLED=0` 静态） |
| `ctforged-builder` | alpine:3.20 | `ctforged-amd64`（含内嵌 agent 线程）+ `ctforgectl`（clang + 静态 libbpf/elf/zstd/ssl/lzma/uv/json-c） |
| runtime | alpine:3.20 | 以上全部产物，落在 `/app/bin/`（ctforge-agent* 为合体二进制软链）与 `/usr/local/bin/` |

```bash
docker compose up -d --build
```

关键设计点：

- **ECDSA 密钥对与 `sm2_signature.h` 在镜像构建期现场生成**（`openssl genpkey` + `user_sm2_test`），仓库无需携带私钥
- **ctforged 静态链接**：下载到任意 glibc 目标主机（Fedora/Ubuntu/OpenWrt）可直接运行
- `CTF_AGENT_BIN_DIR=/app/bin` 与 `CTF_CTFD_BIN_DIR=/app/bin` 让 `/download/agent`、`/download/ctforged` 开箱可用
- `alpine` 包名注意：`elfutils-dev`（非 `libelf-dev`）、`zstd-static`（libelf 静态库依赖 zstd）

### 5.3 宿主机构建（开发/无 Docker 环境）

**新版 ctforged 无编译期 key 依赖**（签名密钥为运行时 PEM，由 daemon 启动时按 `ctforge.cfg` 加载）：

```bash
# 可选：生成运行时 SM2 密钥对（部署到目标机 /etc/ctforge/）
mkdir -p /etc/ctforge
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:SM2 \
  -out /etc/ctforge/private.pem
openssl pkey -in /etc/ctforge/private.pem -pubout \
  -out /etc/ctforge/public.pem
```

构建（ctforged/ctforgectl/common/libbpf 源码统一在 `src/agent/` 下）：

```bash
make ctforged ctforgectl agent
```

**一键构建：**

```bash
make all          # 前端 + 服务端 + ctforged（含内嵌 agent）+ ctforgectl
                  # 产物自动拷到 src/server/bin/ 供 /download/* 使用
                  # ctforge-agent* 与 ctforged 为同一合体二进制

# 单独构建
make ctforged    # eBPF 守护进程 + 内嵌 agent 线程
make ctforgectl  # 管理 CLI
make payload     # eBPF payload 模块（src/agent/payload-ebpf + payload-kmod）
make server      # Go 服务端（已默认 CGO_ENABLED=0）
make frontend    # Vue3 前端

sudo make install   # 安装到系统
make clean          # 清理
make test           # Go 测试 + C 语法检查
```

### 5.4 部署流程

**Docker Compose（推荐）：**

```bash
# 1. 可选：配置注册令牌
cat > .env <<'EOF'
CTF_TOKEN=your-secure-token-here
EOF

# 2. 构建并启动（容器内完成全部编译）
docker compose up -d --build

# 3. 验证
curl http://localhost:8080/api/health
```

**裸机/systemd：**

```bash
# 1. 宿机构建
make all && sudo make install

# 2. 拷贝前端产物
sudo mkdir -p /usr/local/share/ctforge/static
sudo cp -r src/frontend/dist/* /usr/local/share/ctforge/static/

# 3. 启动服务端
./src/server/bin/ctforge-server -http :8080 -sock :9000 -static src/frontend/dist

# 4. 在需要 eBPF 防护的主机安装 ctforged（cfg/service/二进制，源码在 src/agent/）
sudo make install && sudo systemctl enable --now ctforged
```

```

- 协议编解码测试
- 存储层 CRUD 测试
- HTTP API 集成测试
- 权限验证测试

### 6.2 C 侧测试（合体 agent）

```bash
# 语法检查（含 ctforged/agent/ 22 个模块）
make test  # 包含 gcc -fsyntax-only 检查

# 完整编译（daemon + 内嵌 agent）
make ctforged
```

### 6.3 前端测试

```bash
cd src/frontend
npm run lint     # ESLint 检查
npm run build    # TypeScript 编译 + Vite 打包
```

### 6.4 端到端测试

1. 启动 `ctforge-server`
2. 在目标主机安装合体 `ctforged`（含内嵌 agent 线程）
3. 浏览器访问 Web 控制台
4. 在 **CTForge 管理** 页面操作 payload 模块
5. 验证模块加载/卸载结果

## 7. 合并变更记录

| 阶段 | 说明 | Commit 数 |
|------|------|-----------|
| A | 基础设施（.gitignore, 目录结构） | 1 |
| B | Server 模块导入（20 个 internal 包） | 22 |
| C | Client 模块导入（17 个 C 文件） | 18 |
| D | Frontend 导入（pages/router/store/locales 等） | 43 |
| E | 品牌重命名为 ctforge | 14 |
| F | CTForge eBPF 集成（agent 桥接 + server API + 前端页面） | 8 |
| G | 构建系统 + 文档 + 测试 | 3 |
| **合计** | | **130+** |
