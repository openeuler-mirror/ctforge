# ============================================================
# CTForge 顶层 Makefile
# 三面架构：数据面(agent) / 控制面(server) / 呈现层(frontend)
#
# 帮助信息由各目标的 "## 描述" 注释自动生成（单一信息源）：
#   - 目标行尾 ## 描述 → make help 列表项
#   - "##@ 分组名"     → 列表分组标题
# 修改目标时同步维护 ## 注释即可，勿手写帮助 echo。
# ============================================================

.DEFAULT_GOAL := help
PHONY :=

COMPOSE ?= docker compose
CTF_HTTP_URL ?= http://127.0.0.1:8080
AGENT_BUILDER_IMAGE ?= ctforge/agent-builder:latest
KDIR ?= /lib/modules/$(shell uname -r)/build

# ---- VM agent 验证环境（vm-ctforge 模板链接克隆；容器无法加载 eBPF payload，
#      验证必须走独立内核的虚拟机，集群脚本位于仓库外的 vm-agents/）----
VM_AGENTS_DIR ?= ../vm-agents
VM_CLUSTER ?= $(VM_AGENTS_DIR)/vm-cluster.sh
# 单实例操作选择（AGENT=2/3/4/5 选单个；留空=全部；attach/log 必须指定）
AGENT :=
# 验证登录账户（CTF_USER/CTF_PASS 可覆盖）
CTF_USER ?= admin
CTF_PASS ?= admin123

# ---- help 自动渲染（信息源为各目标的 ## 注释，见文件头说明）----

PHONY += help
help: ## 显示本帮助（默认目标）
	@echo "CTForge Build System（数据面 agent / 控制面 server / 呈现层 frontend）"
	@echo ""
	@awk 'BEGIN { FS = ":.*## " } \
		/^##@/ { printf "\n%s\n", substr($$0, 5) } \
		/^[a-zA-Z0-9_%\/.-]+:.*##/ { printf "  make \033[36m%-16s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo ""
	@echo "快速上手：make docker-up（一键容器构建并启动，含 ctforge 组件 openEuler 构建）"

##@ 组件构建（宿主机；C 组件建议走容器：make agent-image）

PHONY += ctforged
ctforged: ## eBPF daemon + 内嵌 agent 合体二进制（需 clang/gcc 与 elfutils/json-c/openssl 等 devel；libbpf 为仓内 vendored，无需系统安装）
	@$(MAKE) -C src/agent/ctforged

PHONY += ctforgectl
ctforgectl: ## 管理命令行（ctforgectl）
	@$(MAKE) -C src/agent/ctforgectl

PHONY += payload
payload: ## eBPF payload 模块（37 个，构建 + 签名；不含内核模块形态）
	@$(MAKE) -C src/agent/ctforge-signer
	@$(MAKE) -C src/agent/payload-ebpf

PHONY += payload-kmod
payload-kmod: ## 内核模块 payload（需内核树；KDIR= 可覆盖，默认取当前内核的构建目录）
	@$(MAKE) -C src/agent/payload-kmod KDIR=$(KDIR)

PHONY += server
server: ## Go 控制面（需 Go 1.26+）
	@mkdir -p src/server/bin
	@cd src/server && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/ctforge-server ./cmd/ctforge-server/

PHONY += frontend
frontend: ## Vue3 前端（需 Node.js 22.12+）
	@cd src/frontend && npm install && npm run build

##@ 聚合与安装

PHONY += all
all: ctforged ctforgectl server frontend ## 全量构建（二进制 + 前端；payload 需单独 make payload / make agent-image）
	@mkdir -p src/server/bin
	@cp -f src/agent/ctforged/ctforged src/server/bin/ctforged-amd64
	@cp -f src/agent/ctforged/ctforged src/server/bin/ctforged
	@# 合体形态：agent 无独立产物，用 ctforged 同一文件占住下载端点名（/download/agent 零改动）
	@cp -f src/agent/ctforged/ctforged src/server/bin/ctforge-agent-amd64
	@cp -f src/agent/ctforged/ctforged src/server/bin/ctforge-agent
	@echo ""
	@echo "✅ All CTForge components built successfully!"
	@echo "   - ctforged:    src/agent/ctforged/ctforged (eBPF daemon + 内嵌 agent 线程)"
	@echo "   - ctforgectl:  src/agent/ctforgectl/ctforgectl"
	@echo "   - server:      src/server/bin/ctforge-server"
	@echo "   - frontend:    src/frontend/dist/"
	@echo ""
	@echo "📦 Download endpoints ready (server/bin/):"
	@echo "   - /download/agent    ← ctforge-agent-amd64 (即合体 ctforged)"
	@echo "   - /download/ctforged ← ctforged-amd64"

PHONY += install
install: ctforged ctforgectl server ## 安装二进制与配置到系统（DESTDIR= 指定根目录，打包用）
	@install -d $(DESTDIR)/etc/ctforge $(DESTDIR)/usr/sbin $(DESTDIR)/etc/systemd/system
	@install -m 644 src/agent/ctforged/ctforge.cfg $(DESTDIR)/etc/ctforge/ctforge.cfg
	@install -m 755 src/agent/ctforged/ctforged $(DESTDIR)/usr/sbin/ctforged
	@install -m 755 src/agent/ctforgectl/ctforgectl $(DESTDIR)/usr/sbin/ctforgectl
	@install -m 644 src/agent/ctforged/ctforged.service $(DESTDIR)/etc/systemd/system/ctforged.service
	@# 合一配置：daemon 与 agent 线程共用 ctforge.cfg（旧 agent.conf.example 已废除）
	@install -d $(DESTDIR)/usr/local/bin
	@install -m 755 src/server/bin/ctforge-server $(DESTDIR)/usr/local/bin/ctforge-server
	@echo "✅ Install complete!"

PHONY += clean
clean: ## 清理全部构建产物（libbpf/common/ctforged/ctforgectl/signer/payload-ebpf/payload-kmod/前端 dist）
	@$(MAKE) -C src/agent/ctforged clean
	@$(MAKE) -C src/agent/ctforgectl clean
	@$(MAKE) -C src/agent/ctforge-signer clean
	@$(MAKE) -C src/agent/payload-ebpf clean
	@$(MAKE) -C src/agent/payload-kmod clean KDIR=$(KDIR)
	@$(MAKE) -C src/agent/common clean
	@$(MAKE) -C src/agent/libbpf clean
	@rm -rf src/server/bin/ctforge-server src/server/bin/ctforge-agent* src/server/bin/ctforged* src/server/ctforge-server
	@rm -rf src/frontend/dist
	@echo "✅ Clean complete!"

PHONY += test
test: ## 运行测试（Go 全量 + C agent 语法检查）
	@echo "Running Go server tests..."
	@cd src/server && go test -v ./...
	@echo ""
	@echo "Checking C agent syntax..."
	@for f in src/agent/ctforged/agent/*.c; do \
		echo "  $$f"; \
		gcc -fsyntax-only -I src/agent/ctforged/agent -D_GNU_SOURCE $$f || exit 1; \
	done
	@echo ""
	@echo "✅ All tests passed!"

##@ 容器构建（openEuler 24.03 统一构建环境，ctforge 组件出品方）

PHONY += agent-image
agent-image: ## ctforge 组件容器全量构建：ctforged + ctforgectl + 37 个已签名 payload → ctforge/agent-builder:latest（AGENT_BUILDER_IMAGE= 可覆盖）
	@docker build -f src/agent/Dockerfile -t $(AGENT_BUILDER_IMAGE) .
	@echo "✅ ctforge 组件构建完成 → $(AGENT_BUILDER_IMAGE)"
	@echo "   产物：/out/bin/ctforged（合体二进制，glibc 动态）+ /out/bin/ctforgectl + /out/payload/*.so.xz（已签名）"

PHONY += agent-buildenv
agent-buildenv: ## 仅构建环境镜像（交互开发用；agent-shell 自动确保）
	@docker build -f src/agent/Dockerfile --target buildenv -t ctforge/buildenv:latest .
	@echo "✅ 构建环境镜像 ctforge/buildenv:latest（make agent-shell 进入）"

PHONY += agent-shell
agent-shell: agent-buildenv ## 进入 openEuler 构建环境交互 shell（仓库挂 /repo，可直接 make）
	@docker run --rm -it -v $$(pwd):/repo -w /repo/src/agent ctforge/buildenv:latest bash

##@ Docker 部署（docker-compose.yml，Web 控制台 :8080）

PHONY += docker
docker: docker-up ## docker-up 的别名

PHONY += docker-up
docker-up: agent-image ## 构建镜像并后台启动（首次部署或代码变更后使用）
	@$(COMPOSE) up -d --build
	@echo ""
	@echo "✅ CTForge server 已启动"
	@echo "   Web 控制台  : $(CTF_HTTP_URL)（HTTPS :9443）"
	@echo "   Agent 通道  : 9000/TLS，发现广播 9001/udp，SSH 跳板 2222"
	@echo "   查看日志    : make docker-logs"

PHONY += docker-build
docker-build: agent-image ## 仅构建镜像（不启动）
	@$(COMPOSE) build
	@echo "✅ 镜像 ctforge/server:latest 构建完成"

PHONY += docker-down
docker-down: ## 停止并删除容器（数据卷 ctforge-data/ctforge-certs 保留）
	@$(COMPOSE) down --remove-orphans
	@echo "✅ 已停止并删除容器（数据卷保留；彻底清除用 make docker-clean）"

PHONY += docker-rebuild
docker-rebuild: agent-image ## 重建镜像并强制重建容器（NOCACHE=--no-cache 全量重建）
	@$(COMPOSE) build $(NOCACHE)
	@$(COMPOSE) up -d --force-recreate
	@echo "✅ 已重建镜像并强制重建容器"

PHONY += docker-restart
docker-restart: ## 重启容器
	@$(COMPOSE) restart ctforge-server
	@echo "✅ 容器已重启"

PHONY += docker-stop
docker-stop: ## 停止容器（容器保留，make docker-start 再启）
	@$(COMPOSE) stop ctforge-server
	@echo "✅ 容器已停止（make docker-start 可再次启动）"

PHONY += docker-start
docker-start: ## 启动已停止的容器
	@$(COMPOSE) start ctforge-server
	@echo "✅ 容器已启动"

PHONY += docker-logs
docker-logs: ## 跟随容器日志（Ctrl-C 退出）
	@$(COMPOSE) logs -f ctforge-server

PHONY += docker-ps
docker-ps: ## 查看容器状态（含已停止的容器）
	@$(COMPOSE) ps -a

PHONY += docker-health
docker-health: ## 健康检查（容器状态 + /api/health 探活）
	@$(COMPOSE) ps -a
	@if command -v curl >/dev/null 2>&1; then \
		curl -fsS $(CTF_HTTP_URL)/api/health || { echo ""; echo "❌ $(CTF_HTTP_URL)/api/health 不可达"; exit 1; }; \
	elif command -v wget >/dev/null 2>&1; then \
		wget -qO- $(CTF_HTTP_URL)/api/health || { echo ""; echo "❌ $(CTF_HTTP_URL)/api/health 不可达"; exit 1; }; \
	else \
		echo "⚠️  宿主机无 curl/wget，跳过 HTTP 探活"; \
	fi
	@echo ""

PHONY += docker-shell
docker-shell: ## 进入容器排查（alpine sh）
	@$(COMPOSE) exec ctforge-server sh

PHONY += docker-clean
docker-clean: ## 彻底销毁：容器 + 数据卷（账户/审批/任务/历史/TLS 证书全部清除，不可恢复）
	@echo "⚠️  即将删除数据卷 ctforge-data/ctforge-certs（账户、审批、任务、历史、TLS 证书将被清除，不可恢复）"
	@$(COMPOSE) down -v --remove-orphans
	@echo "✅ 已彻底销毁（make docker-up 可重新开始；VM agent 集群不受影响，见 vm-agents-*）"

##@ VM Agent 验证（vm-ctforge 模板链接克隆 × 4，eBPF 可加载的独立内核环境）

# 容器化 agent 环境已退役（2026-11）：容器内 eBPF payload 挂宿主内核，CO-RE 适配
# 差异导致 attach 失败；验证必须走独立内核的虚拟机。集群拓扑与脚本约定：
#   第 1 台  vm-ctforge 本体（../vm-ctforge，vm.sh 管理）
#   第 2-5台 vm-agent-2..5（链接克隆自冻结模板 ../vm-agents/template/rootfs.qcow2）
#   clone 后必须 init：重生成 machine-id（否则共享模板值在服务端撞成同一主机）

PHONY += vm-agents-clone
vm-agents-clone: ## 链接克隆 vm-agent-2..5（幂等；模板缺失时见 vm-cluster.sh 头注释）
	@$(VM_CLUSTER) clone

PHONY += vm-agents-up
vm-agents-up: ## 启动全部 VM agent 并等 SSH 就绪（幂等，自动补 clone；服务端需先 make docker-up）
	@$(VM_CLUSTER) clone && $(VM_CLUSTER) up

PHONY += vm-agents-init
vm-agents-init: ## 身份初始化（machine-id/hostname/ctforge.cfg/重启 ctforged）——每个克隆实例必做一次
	@$(VM_CLUSTER) init

PHONY += vm-agents-verify
vm-agents-verify: ## 经服务端 API 验证 vm-agent-2..5 在线且已批准（CTF_USER/CTF_PASS 可覆盖）
	@CTF_USER="$(CTF_USER)" CTF_PASS="$(CTF_PASS)" $(VM_CLUSTER) verify

PHONY += vm-agents-status
vm-agents-status: ## 查看全部 VM agent 运行状态（qemu pid/uptime/SSH 端口）
	@$(VM_CLUSTER) status

PHONY += vm-agents-logs
vm-agents-logs: ## 查看全部实例串口日志尾部（持续跟随单个用 make vm-agent-log AGENT=2）
	@for i in 2 3 4 5; do echo "===== vm-agent-$$i ====="; tail -n 5 "$(VM_AGENTS_DIR)/vm-agent-$$i/console.log" 2>/dev/null || echo "  （未启动或无 console.log）"; done

PHONY += vm-agents-stop
vm-agents-stop: ## 优雅关机 VM agent（全部；AGENT=n 单个）
	@$(VM_CLUSTER) down $(AGENT)

PHONY += vm-agents-rm
vm-agents-rm: ## 关机并删除实例目录（服务端记录不动；AGENT=n 单个）
	@$(VM_CLUSTER) rm $(AGENT)

PHONY += vm-agent-attach
vm-agent-attach: ## SSH 登录实例（AGENT=2/3/4/5 必填，root/linux；vm-ctforge 本体用其 vm.sh attach）
	@test -n "$(AGENT)" || { echo "用法: make vm-agent-attach AGENT=2"; exit 1; }
	@$(VM_CLUSTER) attach $(AGENT)

PHONY += vm-agent-log
vm-agent-log: ## 跟随实例串口日志（AGENT=2/3/4/5 必填，Ctrl-C 退出）
	@test -n "$(AGENT)" || { echo "用法: make vm-agent-log AGENT=2"; exit 1; }
	@$(VM_CLUSTER) log $(AGENT)

.PHONY: $(PHONY)
