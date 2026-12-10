// Package deploy 生成跨发行版的一键安装脚本。
// 目标：在任何 Linux 上以管理员身份执行一行命令即可完成：
//
//	下载 agent 二进制 → 写入配置 → 注册 systemd → 启动 → 自动纳管
package deploy

import (
	"fmt"
	"strings"
)

// ScriptParams 生成安装脚本所需参数
type ScriptParams struct {
	ServerHost   string   // 服务端主机（IP 或域名），批准管理中可自定义
	ServerIPs    []string // 服务端所有非回环 IP（自动枚举，agent 自动切换）
	ServerPort   int      // 控制通道端口（默认 9000）
	RegKey       string   // 注册令牌
	Fingerprint  string   // TLS 证书指纹
	DownloadURL  string   // agent 二进制下载地址（默认走服务端 /download/agent）
	ServerID     string
	DiscoverPort int
	UseTLS       bool
	Payloads     []string // 可下发的 payload 模块清单（ctforge_<name>.so.xz）
}

// ValidHost 校验部署脚本的主机参数是否只含安全字符（字母数字、点、
// 连字符、冒号与 IPv6 方括号）。host 会被原样内插进 root 安装脚本的
// 双引号 shell 字符串与未引号 heredoc JSON——任何引号、命令替换、变量
// 展开字符都是脚本注入向量；公开的 /api/deploy/script.sh?host= 无鉴权，
// 必须白名单拒绝而不是转义放行。
func ValidHost(h string) bool {
	if h == "" || len(h) > 255 {
		return false
	}
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == ':' || c == '[' || c == ']':
		default:
			return false
		}
	}
	return true
}

// GenScript 生成一键安装 shell 脚本
func GenScript(p *ScriptParams) string {
	port := p.ServerPort
	if port == 0 {
		port = 9000
	}
	discPort := p.DiscoverPort
	if discPort == 0 {
		discPort = 9001
	}
	/* 默认 HTTP（use_tls=0），服务端支持 TLS 时可通过配置开启 */
	useTLS := 0
	if p.UseTLS {
		useTLS = 1
	}
	dl := p.DownloadURL
	if dl == "" {
		/* 默认 HTTP:8080，不通才回退 HTTPS:9443 */
		dl = fmt.Sprintf("http://%s:8080/download/agent", p.ServerHost)
	}

	serverHosts := p.ServerHost
	if len(p.ServerIPs) > 0 {
		serverHosts = strings.Join(p.ServerIPs, ",")
	}
	// 提前计算配套组件下载 URL（替换 /download/agent 前缀派生）
	ctfdURL := strings.Replace(dl, "/download/agent", "/download/ctforged", 1)
	ctlURL := strings.Replace(dl, "/download/agent", "/download/ctforgectl", 1)
	payloadBase := strings.Replace(dl, "/download/agent", "/download/payload/", 1)
	// payload 清单（服务端渲染时枚举镜像内已签名模块）
	var payloadList string
	for _, name := range p.Payloads {
		payloadList += " " + name
	}
	payloadList = strings.TrimSpace(payloadList)
	if payloadList == "" {
		payloadList = " " // 保持循环展开合法（空清单跳过下发）
	}
	// 用 Go 字符串替换把 ctfdURL 嵌入到模板中（避免 Sprintf 占位符错位）
	script := fmt.Sprintf(`#!/bin/sh
# ctforge 一键安装脚本（合体形态：agent 已内嵌于 ctforged，单进程单服务）
# 全家桶：ctforged（eBPF daemon + 内嵌 agent）+ ctforgectl + payload 模块 + 运行库依赖
# 二进制为 glibc 动态链接（openEuler 容器构建，dlopen 可加载 eBPF payload 模块）；
# 适用于 glibc 系目标：CTyunOS/openEuler/Fedora/RHEL/CentOS/Debian/Ubuntu/openSUSE
# （musl 系 Alpine/OpenWrt 原生环境需 glibc 兼容层，不在本脚本支持范围）
# 要求：root 或 sudo
set -e

echo "==> CTForge Installer (ctforged + 内嵌 agent + ctforgectl + payload)"

# ---- 参数解析 ----
# --ctforged-only：单独安装 ctforged（跳过 agent 安装与幂等检测）
# --force-agent：强制重装 agent 二进制（更新旧版，不受幂等限制）
# --skip-payload：跳过 payload 模块下发（仅装二进制）
# --skip-deps：跳过运行库依赖安装（离线环境/依赖已就位）
CTFD_ONLY=0
FORCE_AGENT=0
SKIP_PAYLOAD=0
SKIP_DEPS=0
for arg in "$@"; do
    [ "$arg" = "--ctforged-only" ] && CTFD_ONLY=1
    [ "$arg" = "--force-agent" ] && FORCE_AGENT=1
    [ "$arg" = "--skip-payload" ] && SKIP_PAYLOAD=1
    [ "$arg" = "--skip-deps" ] && SKIP_DEPS=1
done

# --force-agent 等效于 CTF_FORCE=1
[ "$FORCE_AGENT" = "1" ] && export CTF_FORCE=1

# ---- 运行库依赖就位（glibc 动态二进制配套，幂等：已齐则零安装）----
# ctforged/ctforgectl/payload 需：libelf.so.1 libz.so.1 libssl.so.3 libcrypto.so.3
# liblzma.so.5 libuv.so.1 libjson-c.so.5 libzstd.so.1
install_runtime_deps() {
    missing=""
    for lib in libelf.so.1 libz.so.1 libssl.so.3 libcrypto.so.3 liblzma.so.5 libuv.so.1 libjson-c.so.5 libzstd.so.1; do
        ldconfig -p 2>/dev/null | grep -q "$lib" || missing="$missing $lib"
    done
    if [ -z "$missing" ]; then
        echo "==> 运行库依赖已就位，跳过安装"
        return 0
    fi
    echo "==> 补齐运行库依赖:$missing"
    # openEuler/CTyunOS/Fedora/RHEL/CentOS 系
    if command -v dnf >/dev/null 2>&1; then
        dnf install -y elfutils-libelf zlib openssl-libs xz-libs libuv json-c zstd 2>/dev/null \
            || echo "警告：dnf 安装失败，若 ctforged 启动报缺库请手工安装上述包"
    elif command -v yum >/dev/null 2>&1; then
        yum install -y elfutils-libelf zlib openssl-libs xz-libs libuv json-c zstd 2>/dev/null \
            || echo "警告：yum 安装失败，若 ctforged 启动报缺库请手工安装上述包"
    # Debian/Ubuntu 系
    elif command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq 2>/dev/null || true
        apt-get install -y libelf1 zlib1g libssl3 liblzma5 libuv1 libjson-c5 libzstd1 2>/dev/null \
            || echo "警告：apt 安装失败，若 ctforged 启动报缺库请手工安装上述包"
    # openSUSE 系
    elif command -v zypper >/dev/null 2>&1; then
        zypper --non-interactive install libelf1 zlib libopenssl3 liblzma5 libuv1 libjson-c5 libzstd1 2>/dev/null \
            || echo "警告：zypper 安装失败，若 ctforged 启动报缺库请手工安装上述包"
    else
        echo "警告：未识别的包管理器，请手工安装：$missing"
    fi
}

# ---- payload 模块下发：从服务端逐个下载已签名 .so.xz 到 payload 目录 ----
download_payloads() {
    PAYLOAD_BASE="__PAYLOAD_BASE__"
    PAYLOAD_LIST="__PAYLOAD_LIST__"
    mkdir -p /usr/share/ctforge/payload
    ok_cnt=0
    for pname in $PAYLOAD_LIST; do
        target="/usr/share/ctforge/payload/$pname"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL -o "$target.d" "$PAYLOAD_BASE$pname" 2>/dev/null \
                || { echo "警告：payload $pname 下载失败（跳过）"; continue; }
        else
            wget -q -O "$target.d" "$PAYLOAD_BASE$pname" 2>/dev/null \
                || { echo "警告：payload $pname 下载失败（跳过）"; continue; }
        fi
        mv "$target.d" "$target"
        chmod 0400 "$target"
        ok_cnt=$((ok_cnt + 1))
    done
    echo "==> payload 模块下发完成：$ok_cnt 个 → /usr/share/ctforge/payload"
}

# ---- 权限检查 ----
if [ "$(id -u)" != "0" ]; then
    echo "错误：请以 root 或 sudo 运行本脚本"
    echo "用法：curl -fsSL <url> | sudo sh"
    exit 1
fi

# ---- 幂等检测：合体形态已在运行则跳过（--ctforged-only 且无 --force-agent 时跳过此检测）----
# 注：旧版独立 ctforge-agent 不再视为已安装（升级路径：继续安装并清理旧服务）
if [ "$CTFD_ONLY" != "1" ] && [ "$FORCE_AGENT" != "1" ]; then
    if [ "${CTF_FORCE:-0}" != "1" ]; then
        # 新合一配置（ctforge.cfg 顶层扁平 agent 字段）或旧版嵌套 "agent" 段、旧版 agent.conf 均视为已安装
        INSTALLED=0
        if [ -f /etc/ctforge/ctforge.cfg ] && { grep -q '"server_host"' /etc/ctforge/ctforge.cfg 2>/dev/null || grep -q '"agent"' /etc/ctforge/ctforge.cfg 2>/dev/null; }; then
            INSTALLED=1
        elif [ -f /etc/ctforge/agent.conf ] && grep -q '^server_host=' /etc/ctforge/agent.conf 2>/dev/null; then
            INSTALLED=1
        fi
        if [ "$INSTALLED" = "1" ]; then
            if [ -x /usr/sbin/ctforged ]; then
                echo "==> 已检测到 CTForge（合体 ctforged）：/usr/sbin/ctforged"
                echo "    配置：/etc/ctforge/ctforge.cfg"
                if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
                    systemctl is-active ctforged >/dev/null 2>&1 || systemctl restart ctforged >/dev/null 2>&1 || true
                fi
                echo "==> 跳过安装（幂等）。如需强制重装：sudo CTF_FORCE=1 sh <script>"
                exit 0
            fi
        fi
    fi
fi

# ---- 架构检测 ----
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)   BIN_ARCH="amd64" ;;
    aarch64|arm64)  BIN_ARCH="arm64" ;;
    *)              echo "错误：不支持的架构 $ARCH"; exit 1 ;;
esac

# ---- CTFD_ONLY 模式：跳过 agent 安装，直接下载 ctforged ----
# --force-agent --ctforged-only 组合时：先更新 agent（跳过此分支），装完 agent 后再装 ctforged
if [ "$CTFD_ONLY" = "1" ] && [ "$FORCE_AGENT" != "1" ]; then
    echo "==> 仅安装 ctforged 模式"
    CTFD_TMPBIN=$(mktemp /tmp/ctforged.XXXXXX)
    # ctforged 下载地址（由服务端生成时硬编码）；必须带 arch 参数：
    # 服务端 /download/ctforged 按 arch 路由（arm64→ctforged-arm64，
    # 缺省按 amd64 兼容旧行为），不带参数时 aarch64 主机拿到 amd64
    # 二进制，systemd 启动即 Exec format error
    CTFD_URL="__CTFD_URL__?arch=$BIN_ARCH"
    echo "    架构: $BIN_ARCH  地址: $CTFD_URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$CTFD_TMPBIN" "$CTFD_URL" 2>/dev/null || { echo "错误：ctforged 下载失败"; exit 1; }
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$CTFD_TMPBIN" "$CTFD_URL" 2>/dev/null || { echo "错误：ctforged 下载失败"; exit 1; }
    else
        echo "错误：未找到 curl 或 wget"
        exit 1
    fi
    chmod +x "$CTFD_TMPBIN"
    # 就地换代：本脚本可能正由运行中的合体 agent（ctforged 内嵌线程）执行，
    # 不能先停服务自杀。mv(rename) 覆盖目标不影响运行中的旧 inode，避开
    # ETXTBSY；仅当 mv 失败（如跨设备退化为拷贝）才退回先停服务再覆盖
    mkdir -p /usr/sbin /etc/ctforge /usr/share/ctforge/payload /var/log/ctforge
    if mv "$CTFD_TMPBIN" /usr/sbin/ctforged 2>/dev/null; then
        :
    else
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl stop ctforged >/dev/null 2>&1 || true
        fi
        pkill -x ctforged >/dev/null 2>&1 || true
        sleep 1
        cp "$CTFD_TMPBIN" /usr/sbin/ctforged || { echo "错误：无法写入 /usr/sbin/ctforged"; exit 1; }
    fi
    chmod 755 /usr/sbin/ctforged
    rm -f "$CTFD_TMPBIN"
    echo "==> ctforged 已安装到 /usr/sbin/ctforged"
    # ctforgectl 管理命令行
    if [ "$SKIP_DEPS" != "1" ]; then
        install_runtime_deps
    fi
    CTFD_CTL_TMP=$(mktemp /tmp/ctforgectl.XXXXXX)
    CTFD_CTL_URL="__CTL_URL__"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -o "$CTFD_CTL_TMP" "$CTFD_CTL_URL" 2>/dev/null || { echo "错误：ctforgectl 下载失败"; exit 1; }
    else
        wget -q -O "$CTFD_CTL_TMP" "$CTFD_CTL_URL" 2>/dev/null || { echo "错误：ctforgectl 下载失败"; exit 1; }
    fi
    mv "$CTFD_CTL_TMP" /usr/sbin/ctforgectl && chmod 755 /usr/sbin/ctforgectl
    echo "==> ctforgectl 已安装到 /usr/sbin/ctforgectl"
    # payload 模块下发
    if [ "$SKIP_PAYLOAD" != "1" ]; then
        download_payloads
    fi
    # 写默认配置（如不存在；machineid 留空由 ctforged 首启生成并持久化）
    if [ ! -f /etc/ctforge/ctforge.cfg ]; then
        cat > /etc/ctforge/ctforge.cfg <<'CFGEOF'
{
    "machineid": "",
    "listen": "127.0.0.1:7000",
    "payload_dir": "/usr/share/ctforge/payload",
    "log_dir": "/var/log/ctforge",
    "private_key": "***",
    "public_key": "/etc/ctforge/public.pem"
}
CFGEOF
        chmod 644 /etc/ctforge/ctforge.cfg
    fi
    # 注册 systemd 服务并启动
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        cat > /etc/systemd/system/ctforged.service <<'UNIT'
[Unit]
Description=CTForge eBPF Daemon
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/ctforged
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
        systemctl daemon-reload
        systemctl enable ctforged >/dev/null 2>&1 || true
        # 延迟重启：运行中的旧实例可能正执行本脚本（合体 agent），直接 restart
        # 会连带杀掉执行者导致回包丢失。systemd-run 临时单元在独立 cgroup 中
        # 执行，不受旧服务 stop 波及；不可用时退回直接重启
        if systemd-run --unit=ctforge-upgrade --collect /bin/sh -c 'sleep 3; systemctl restart ctforged' >/dev/null 2>&1; then
            echo "==> ctforged 将在数秒后经 systemd 就地重启"
        else
            systemctl restart ctforged
            echo "==> ctforged 已通过 systemd 启动"
        fi
    else
        # 无 systemd：setsid 脱离会话后延迟杀旧起新（pkill 按名匹配，不会误杀 sh）
        (setsid /bin/sh -c 'sleep 3; pkill -x ctforged; sleep 1; exec /usr/sbin/ctforged' </dev/null >>/var/log/ctforge/ctforged.log 2>&1 &)
        echo "==> ctforged 将在数秒后后台重启"
    fi
    echo "==> 完成！ctforged + ctforgectl + payload 全家桶已就绪"
    exit 0
fi

# ---- 下载 agent 二进制 ----
echo "==> 下载 agent 二进制..."
TMPBIN=$(mktemp /tmp/ctforge-agent.XXXXXX)
trap 'rm -f "$TMPBIN"' EXIT

HTTP_URL="%s?arch=$BIN_ARCH"
# 默认 HTTP:8080，不通回退 HTTPS:9443
HTTPS_URL=$(echo "$HTTP_URL" | sed -e 's|^http://|https://|' -e 's|:8080|:9443|')
echo "    架构: $BIN_ARCH  地址: $HTTP_URL"
DL_OK=0
if command -v curl >/dev/null 2>&1; then
    if curl -fsSL -o "$TMPBIN" "$HTTP_URL" 2>/dev/null; then
        DL_OK=1
    elif curl -fsSL -o "$TMPBIN" "$HTTPS_URL" 2>/dev/null; then
        echo "    HTTP 不通，回退 HTTPS: $HTTPS_URL"
        DL_OK=1
    fi
elif command -v wget >/dev/null 2>&1; then
    if wget -q -O "$TMPBIN" "$HTTP_URL" 2>/dev/null; then
        DL_OK=1
    elif wget -q -O "$TMPBIN" "$HTTPS_URL" 2>/dev/null; then
        echo "    HTTP 不通，回退 HTTPS: $HTTPS_URL"
        DL_OK=1
    fi
fi
if [ "$DL_OK" != "1" ]; then
    echo "错误：下载失败（HTTP 与 HTTPS 均不通）"
    exit 1
fi

chmod +x "$TMPBIN"

# 合体形态：下载的即 ctforged（内嵌 agent 线程），无需二次下载 daemon

# ---- 安装二进制到 /usr/sbin/ctforged ----
# 就地换代：mv(rename) 覆盖运行中的二进制不影响旧 inode（避开 ETXTBSY）。
# 本脚本可能正由内嵌 agent（ctforged 线程）执行，不能先停服务自杀；
# 仅当 mv 失败（如跨设备）才退回先停服务再覆盖
mkdir -p /usr/sbin
if mv "$TMPBIN" /usr/sbin/ctforged 2>/dev/null; then
    :
else
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop ctforged >/dev/null 2>&1 || true
    fi
    pkill -x ctforged >/dev/null 2>&1 || true
    sleep 1
    if ! cp "$TMPBIN" /usr/sbin/ctforged 2>/dev/null; then
        echo "错误：无法写入 /usr/sbin/ctforged"
        exit 1
    fi
fi
chmod 755 /usr/sbin/ctforged
echo "==> 已安装到 /usr/sbin/ctforged（合体：eBPF daemon + agent 线程）"

# ---- 运行库依赖（glibc 动态链接配套，--skip-deps 跳过）----
if [ "$SKIP_DEPS" != "1" ]; then
    install_runtime_deps
fi

# ---- ctforgectl 管理命令行（与 ctforged 同源构建，版本配套）----
CTL_TMPBIN=$(mktemp /tmp/ctforgectl.XXXXXX)
CTL_URL="__CTL_URL__"
if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$CTL_TMPBIN" "$CTL_URL" 2>/dev/null || { echo "错误：ctforgectl 下载失败"; exit 1; }
else
    wget -q -O "$CTL_TMPBIN" "$CTL_URL" 2>/dev/null || { echo "错误：ctforgectl 下载失败"; exit 1; }
fi
mv "$CTL_TMPBIN" /usr/sbin/ctforgectl && chmod 755 /usr/sbin/ctforgectl
echo "==> ctforgectl 已安装到 /usr/sbin/ctforgectl"

# ---- payload 模块下发（--skip-payload 跳过）----
if [ "$SKIP_PAYLOAD" != "1" ]; then
    download_payloads
fi

# ---- 清理旧版独立 agent（升级路径）----
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop ctforge-agent >/dev/null 2>&1 || true
    systemctl disable ctforge-agent >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/ctforge-agent.service
    [ -f /etc/systemd/system/ctforge-agent.service ] || systemctl daemon-reload >/dev/null 2>&1 || true
fi
rm -f /etc/init.d/ctforge-agent 2>/dev/null
for d in /usr/local/bin /usr/bin /bin /opt/bin; do
    rm -f "$d/ctforge-agent" 2>/dev/null
done
rm -f "$TMPBIN"
trap - EXIT

# ---- 写入配置（合一：daemon 与 agent 线程共用 /etc/ctforge/ctforge.cfg，agent 字段顶层扁平）----
mkdir -p /etc/ctforge /usr/share/ctforge/payload /var/log/ctforge
NEED_CFG=0
if [ ! -f /etc/ctforge/ctforge.cfg ]; then
    NEED_CFG=1
elif ! grep -q '"server_host"' /etc/ctforge/ctforge.cfg 2>/dev/null && ! grep -q '"agent"' /etc/ctforge/ctforge.cfg 2>/dev/null; then
    NEED_CFG=1
fi
if [ "$NEED_CFG" = "1" ]; then
    # 已有 machineid 则保留（ctforged 首启生成后持久化，重装不变）
    MID=$(sed -n 's/.*"machineid"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /etc/ctforge/ctforge.cfg 2>/dev/null | head -n1)
    # 旧版 agent.conf 若有绑定/标识则迁移（升级免重新批准）
    BSD=""; BIP=""; BPORT=""; APPR=""; AID=""; ANAME=""
    if [ -f /etc/ctforge/agent.conf ]; then
        BSD=$(sed -n 's/^bound_server_id=//p' /etc/ctforge/agent.conf | head -n1)
        BIP=$(sed -n 's/^bound_server_ip=//p' /etc/ctforge/agent.conf | head -n1)
        BPORT=$(sed -n 's/^bound_server_port=//p' /etc/ctforge/agent.conf | head -n1)
        APPR=$(sed -n 's/^approved=//p' /etc/ctforge/agent.conf | head -n1)
        AID=$(sed -n 's/^agent_id=//p' /etc/ctforge/agent.conf | head -n1)
        ANAME=$(sed -n 's/^name=//p' /etc/ctforge/agent.conf | head -n1)
    fi
    # 绑定归属校验：旧绑定指向其他服务端（换过服务端/服务端重置）时清除，
    # 交给重新扫描握手（服务端按 agent_id 已批准的可自动重绑），避免永久拒连
    if [ -n "__SERVER_ID__" ] && [ -n "$BSD" ] && [ "$BSD" != "__SERVER_ID__" ]; then
        echo "    检测到旧一代服务端的绑定（$BSD），清除后重新握手"
        BSD=""; BIP=""; BPORT=""; APPR=""
    fi
    echo "==> 写入合一配置 /etc/ctforge/ctforge.cfg（daemon + agent 字段顶层扁平）..."
    cat > /etc/ctforge/ctforge.cfg <<CFGEOF
{
    "machineid": "${MID}",
    "listen": "unix:///usr/share/ctforge/ctforge.socket",
    "payload_dir": "/usr/share/ctforge/payload",
    "log_dir": "/var/log/ctforge",
    "control_uids": [],
    "server_host": "%s",
    "server_port": %d,
    "agent_id": "${AID}",
    "name": "${ANAME}",
    "use_tls": %d,
    "tls_skip_verify": 0,
    "server_fingerprint": "%s",
    "token": "%s",
    "discover_enable": 1,
    "discover_port": %d,
    "metrics_interval": 30,
    "fast_interval": 1,
    "temp_interval": 5,
    "disk_interval": 30,
    "host_interval": 60,
    "heartbeat_interval": 10,
    "log_level": 1,
    "bound_server_id": "${BSD}",
    "bound_server_ip": "${BIP}",
    "bound_server_port": ${BPORT:-0},
    "approved": ${APPR:-0}
}
CFGEOF
    chmod 644 /etc/ctforge/ctforge.cfg
else
    echo "==> 已有合一配置 /etc/ctforge/ctforge.cfg，保留 machineid/token/绑定不覆盖"
    # 绑定归属校验：合一配置中的绑定指向其他服务端时同样清除（服务端按
    # agent_id 已批准的可自动重绑），避免旧绑定导致永久拒连
    CUR_BSD=$(sed -n 's/.*"bound_server_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' /etc/ctforge/ctforge.cfg 2>/dev/null | head -n1)
    if [ -n "__SERVER_ID__" ] && [ -n "$CUR_BSD" ] && [ "$CUR_BSD" != "__SERVER_ID__" ]; then
        echo "    合一配置中的绑定指向旧一代服务端（$CUR_BSD），清除后重新握手"
        sed -i 's/"bound_server_id"[[:space:]]*:[[:space:]]*"[^"]*"/"bound_server_id":""/' /etc/ctforge/ctforge.cfg
        sed -i 's/"bound_server_ip"[[:space:]]*:[[:space:]]*"[^"]*"/"bound_server_ip":""/' /etc/ctforge/ctforge.cfg
        sed -i 's/"approved"[[:space:]]*:[[:space:]]*[0-9][0-9]*/"approved":0/' /etc/ctforge/ctforge.cfg
    fi
fi

# ---- 按 init 系统注册自启动服务（合体：单一 ctforged 服务）----
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    echo "==> 注册 systemd 服务 ctforged..."
    cat > /etc/systemd/system/ctforged.service <<'UNIT'
[Unit]
Description=CTForge Daemon (eBPF + embedded agent)
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/sbin/ctforged
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
    systemctl daemon-reload
    systemctl enable ctforged 2>/dev/null || true
    # 延迟重启（同 CTFD_ONLY 路径）：运行中的旧实例可能正执行本脚本，
    # systemd-run 独立 cgroup 延迟重启保证脚本先正常回包退出
    if systemd-run --unit=ctforge-upgrade --collect /bin/sh -c 'sleep 3; systemctl restart ctforged' >/dev/null 2>&1; then
        echo "==> ctforged 将在数秒后经 systemd 就地重启"
    else
        systemctl restart ctforged
        echo "==> ctforged 已通过 systemd 重启"
    fi
    echo "    状态查询：systemctl status ctforged"

elif [ -f /sbin/procd ]; then
    # OpenWrt procd（procd 二进制为 OpenWrt 独有）。条件不得把 init 标记
    # OR 进来：&&/|| 在 POSIX shell 等优先级左结合，'A || B && C' 实际是
    # '(A || B) && C'——真 SysV 系统（init.d＋/sbin/init）会被劫进本分支，
    # 而分支体是 rc.common 专用格式，enable 失败叠加 set -e 直接崩掉安装器。
    # 无 procd 的 init.d 系统由下方 SysV 分支（chkconfig/update-rc.d）承接。
    echo "==> 注册 OpenWrt procd 服务 ctforged..."
    cat > /etc/init.d/ctforged <<'UNIT'
#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /usr/sbin/ctforged
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
UNIT
    chmod +x /etc/init.d/ctforged
    /etc/init.d/ctforged enable
    /etc/init.d/ctforged start
    echo "    状态查询：/etc/init.d/ctforged status"

elif [ -d /etc/init.d ]; then
    # SysV init
    echo "==> 注册 SysV init 服务 ctforged..."
    cat > /etc/init.d/ctforged <<'UNIT'
#!/bin/sh
# chkconfig: 2345 99 10
### BEGIN INIT INFO
# Provides:          ctforged
# Required-Start:    $network
# Required-Stop:     $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Description:       CTForge Daemon (eBPF + embedded agent)
### END INIT INFO
case "$1" in
  start)   /usr/sbin/ctforged & echo $! > /var/run/ctforged.pid ;;
  stop)    [ -f /var/run/ctforged.pid ] && kill $(cat /var/run/ctforged.pid) ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status)  [ -f /var/run/ctforged.pid ] && kill -0 $(cat /var/run/ctforged.pid) && echo running || echo stopped ;;
  *) echo "usage: $0 {start|stop|restart|status}"; exit 1 ;;
esac
UNIT
    chmod +x /etc/init.d/ctforged
    chkconfig --add ctforged 2>/dev/null || update-rc.d ctforged defaults 2>/dev/null || true
    /etc/init.d/ctforged start
else
    # 无 init 系统（容器等）：直接后台起
    echo "==> 未检测到 init 系统，直接后台启动..."
    nohup /usr/sbin/ctforged > /var/log/ctforged.log 2>&1 &
    echo $! > /var/run/ctforged.pid
    echo "    已作为后台进程启动（PID: $(cat /var/run/ctforged.pid)）"
fi

echo ""
echo "==> 安装完成！（全家桶：ctforged + ctforgectl + payload）"
echo "    服务端将在控制台的【批准管理】中看到本机（%s），批准后开始监控。"
echo "    本机管理：/usr/sbin/ctforgectl（控制 ctforged 的 payload 加载/策略下发）"
echo "    payload 目录：/usr/share/ctforge/payload（服务端配套下发的已签名模块）"
echo "    日志查看：journalctl -u ctforged -f 或 tail -f /var/log/ctforged.log"
`,
		dl,
		serverHosts, port, useTLS, p.Fingerprint, p.RegKey, discPort, p.ServerHost)
	// 最终替换：把占位符替换为实际 URL/清单（Sprintf 之外的字符串替换，避免位置错位）
	script = strings.ReplaceAll(script, "__CTFD_URL__", ctfdURL)
	script = strings.ReplaceAll(script, "__CTL_URL__", ctlURL)
	script = strings.ReplaceAll(script, "__PAYLOAD_BASE__", payloadBase)
	script = strings.ReplaceAll(script, "__PAYLOAD_LIST__", payloadList)
	script = strings.ReplaceAll(script, "__SERVER_ID__", p.ServerID)
	return script
}

// GenCurlCommand 生成一行 curl 命令（用户直接粘贴执行）
func GenCurlCommand(p *ScriptParams) string {
	url := p.DownloadURL
	if url == "" {
		url = fmt.Sprintf("http://%s:8080/api/deploy/script.sh", p.ServerHost)
	}
	return fmt.Sprintf("curl -fsSL %s | sudo sh", url)
}
