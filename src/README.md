# CTForge 源码树

CTForge 由三个部分组成，按**数据面 / 控制面 / 呈现层**分层：

```
src/
├── agent/      数据面（C）：合体守护进程 ctforged + eBPF payload + 管理命令行
├── server/     控制面（Go）：REST API、agent 控制通道、部署分发、SSH 跳板
└── frontend/   呈现层（Vue3 + TDesign）：控制台 SPA，构建产物由控制面托管
```

## 数据面 `agent/`

被管理的目标机上运行的 C 组件，全部在 openEuler 容器内统一构建（`src/agent/Dockerfile`，
`make agent-image`），产物为 glibc 动态链接（dlopen 可加载 eBPF payload 模块）：

| 组件 | 产物 | 说明 |
|---|---|---|
| ctforged | `/usr/sbin/ctforged` | 合体二进制：eBPF daemon + 内嵌 agent 线程（单进程单服务） |
| ctforgectl | `/usr/sbin/ctforgectl` | 本机管理命令行（payload 加载/卸载、策略下发，unix socket） |
| payload-ebpf | `/usr/share/ctforge/payload/*.so.xz` | 37 个已签名 eBPF 模块（审计/防护/隔离三类） |
| libbpf、common、ctforge-signer | 构建期 | 打补丁的 libbpf（per-program 签名验证）、公共库、签名工具 |

## 控制面 `server/`

标准 Go 项目布局（module `ctforge/server`）：

```
server/
├── cmd/ctforge-server/main.go   # 装配：flag/env 配置 → 依赖注入 → 监听
├── internal/                    # 业务包，按领域划分
│   ├── httpapi/                 #   HTTP 边界：路由、鉴权、控制台/部署/eBPF/终端
│   ├── agentconn/               #   agent 控制通道（jsonrpc over TLS/明文嗅探）
│   ├── proto/                   #   agent 控制协议（消息定义与序列化）
│   ├── auth/                    #   账户、会话、角色
│   ├── captcha/                 #   登录图形校验码（四位码、五分钟有效、用后即焚）
│   ├── perms/                   #   细粒度权限：机器范围、功能点、分组、有效期
│   ├── store/                   #   内存状态 + JSON 持久化（approvals 等）
│   ├── deploy/                  #   一键安装脚本生成（全家桶下发）
│   ├── discover/                #   局域网发现应答（UDP 广播）
│   ├── monitor/                 #   告警引擎
│   ├── rules/                   #   告警规则与通知渠道配置
│   ├── notify/                  #   通知分发（邮件 / 企业微信 / Webhook）
│   ├── tasks/                   #   定时任务（cron 表达式，批量 "*")
│   ├── history/                 #   上下线事件与延迟统计
│   ├── smart/                   #   磁盘 SMART 解析（agent 报原始日志，服务端解析判定）
│   ├── portfwd/                 #   端口转发管理
│   ├── sshgateway/              #   SSH 跳板机（JumpServer，复用 web 账户）
│   ├── terminal(在 httpapi)     #   交互终端（WebSocket）
│   ├── ai/                      #   OpenAI 兼容 API 分析
│   ├── crash/                   #   宕机知识库：崩溃日志模式匹配（内置＋自定义模式）
│   ├── identity/                #   服务端唯一身份
│   ├── tsdb/                    #   时序库写入（VictoriaMetrics 纯旁路，队列满即丢）
│   └── tlscfg/                  #   控制通道 TLS（自签证书自动生成）
├── Dockerfile                   # 多阶段：前端 → Go → agent 产物 → alpine 运行镜像
└── go.mod / go.sum
```

监听端口（均可经 env `CTF_*` 覆盖）：

| 端口 | 用途 |
|---|---|
| 8080 / 9443 | 控制台 + REST API + WebSocket（HTTP/HTTPS），含 `/download/*` 产物分发 |
| 9000 | agent 控制通道（同端口 TLS+明文嗅探，证书指纹 pinning） |
| 9001/udp | 局域网发现广播 |
| 2222 | SSH 跳板机（`CTF_SSH=""` 关闭） |

## 呈现层 `frontend/`

Vue3 + TDesign 标准工程（vite 构建）。`npm run build` 产物 `dist/` 由控制面
`-static` 托管（SPA history 路由回落）。部署管理（批准管理页）的一键部署命令由
控制面渲染，前端仅展示，无需随脚本变更改动。

## 构建入口（仓库根 Makefile）

```
make agent-image    # 数据面全量构建（openEuler 容器：ctforged + ctforgectl + 37 payload）
make docker-up      # 控制面 + 呈现层镜像构建并启动（依赖 agent-image，compose 编排）
make server         # 仅构建控制面二进制
make frontend       # 仅构建前端
make help           # 全部目标
```

## VM agent 验证环境（VM 集群）

容器化 agent 环境已退役（2026-11）：容器内 eBPF payload 挂宿主内核，CO-RE 适配
差异导致 attach 失败，批量接入/联动验证必须走独立内核的虚拟机。集群共 5 台，
脚本位于仓库外 `../vm-agents/vm-cluster.sh`：

- 第 1 台 `vm-ctforge` 本体（`../vm-ctforge/vm.sh` 管理，SSH 端口 65531）
- 第 2-5 台 `vm-agent-2..5`：冻结模板 `../vm-agents/template/rootfs.qcow2` 的
  链接克隆（写时复制，各实例仅存增量盘）

```
make vm-agents-up       # 链接克隆 + 启动 + 等 SSH 就绪（幂等）
make vm-agents-init     # 身份初始化：独立 machine-id / 改名 / 清洗 ctforge.cfg / 重启 ctforged
make vm-agents-verify   # 经服务端 API 验证 4 台克隆全部在线已批准
make vm-agents-status   # 运行状态（qemu pid / uptime / SSH 端口）
make vm-agents-logs     # 全部实例串口日志尾部（单个跟随：AGENT=2 make vm-agent-log）
make vm-agents-stop     # 优雅关机；make vm-agents-rm 关机并删除实例目录
make vm-agent-attach    # AGENT=2 SSH 登录（root/linux）
```

要点：链接克隆共享模板盘——`/etc/machine-id` 与 ctforge 身份/绑定全部相同，
每个实例必须 `vm-agents-init` 一次（重生成 machine-id，否则多台在服务端撞成
同一主机）。客户机 CTyunOS 4 26.06（内核 6.6.0-0010.ctl4），eBPF payload 可
正常 insmod/events 闭环；agent 凭绑定经 SLIRP 出站直连服务端 9000。实例删除
后服务端记录不动，离线后可在控制台删（删除即拉黑该身份）；重建实例时 init
重新生成身份，不受旧墓碑影响。

## 历史布局说明

`src/configs`、`src/ctforges`、`src/scripts`、`src/Makefile` 为早期布局残留，
已于 2026-11 清理：配置样例以 `agent/ctforged/ctforge.cfg` 为准，systemd 单元由
部署脚本内嵌生成，构建统一走仓库根 Makefile。

## 目标机配置（合一）

目标机只有一个配置文件 `/etc/ctforge/ctforge.cfg`（JSON），daemon 与内嵌 agent
线程共用（样例见 `agent/ctforged/ctforge.cfg`）：

| 字段 | 位置 | 说明 |
|---|---|---|
| `machineid` | 顶层 | 主机唯一标识；缺失/为空时 ctforged 首启确定并回写持久化：物理机/虚机继承 OS 机器标识（`/etc/machine-id` → `/var/lib/dbus/machine-id`，跨重装稳定），容器内（`/.dockerenv` 等）跳过镜像共享值改生成每实例 UUID。agent_id 未配置时以其为身份；服务端据此实现同机改名重连的状态继承与删除黑名单（机器维度） |
| `listen` / `payload_dir` / `log_dir` / `control_uids` | 顶层 | daemon：控制面监听、payload 目录、日志目录、控制面 uid 白名单 |
| `agent` 对象 | 顶层嵌套 | agent 线程：`server_host`(可逗号分隔多地址)、`server_port`、`token`、`agent_id`/`name`、`use_tls`/`server_fingerprint`/`tls_skip_verify`、`discover_enable`/`discover_port`、采样周期 `fast_interval`/`temp_interval`/`disk_interval`/`host_interval`、`metrics_interval`(旧版兼容)/`heartbeat_interval`/`log_level`。旧版绑定/批准字段 `bound_server_id`/`bound_server_ip`/`bound_server_port`/`approved` 已废弃——agent 读取时忽略，批准状态以服务端为准（部署脚本迁移写入仅为升级归属校验保留） |

旧版 `/etc/ctforge/agent.conf`（key=value）仍可读取（升级过渡）；部署脚本会把
machineid 与绑定信息迁移进合一配置。
