package deploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGenScriptFullBundle 渲染全家桶安装脚本并校验：
// 1. 无占位符残留（__CTFD_URL__/__CTL_URL__/__PAYLOAD_BASE__/__PAYLOAD_LIST__）
// 2. 含配套组件段：依赖就位 / ctforgectl / payload 下发
// 3. 产物落盘 /tmp/opencode/oe-test/render/script.sh（供 sh -n 与人工检查）
func TestGenScriptFullBundle(t *testing.T) {
	p := &ScriptParams{
		ServerHost:   "192.168.122.1",
		ServerIPs:    []string{"192.168.122.1"},
		ServerPort:   9000,
		RegKey:       "test-reg-key",
		Fingerprint:  "sha256:abcd",
		DiscoverPort: 9001,
		Payloads:     []string{"ctforge_auditfile.so.xz", "ctforge_auditproc.so.xz", "ctforge_hardbase.so.xz"},
	}
	script := GenScript(p)

	for _, ph := range []string{"__CTFD_URL__", "__CTL_URL__", "__PAYLOAD_BASE__", "__PAYLOAD_LIST__", "__SERVER_ID__"} {
		if strings.Contains(script, ph) {
			t.Fatalf("占位符残留：%s", ph)
		}
	}
	for _, want := range []string{
		"install_runtime_deps()",
		"download_payloads()",
		"/download/ctforgectl",
		"/download/payload/",
		"ctforge_auditfile.so.xz",
		"/usr/sbin/ctforgectl",
		"/usr/share/ctforge/payload",
		"--skip-payload",
		"--skip-deps",
		// 合一配置：单一 ctforge.cfg（daemon + agent 字段顶层扁平 + machineid）
		`"machineid"`,
		`"server_host"`,
		`"bound_server_id"`,
		// 已安装检测：顶层扁平 "server_host" 或旧版嵌套 "agent" 段
		`grep -q '"server_host"' /etc/ctforge/ctforge.cfg`,
		`grep -q '"agent"' /etc/ctforge/ctforge.cfg`,
		// 绑定归属校验：旧一代服务端绑定清除逻辑随脚本下发
		"检测到旧一代服务端的绑定",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("缺少全家桶段：%s", want)
		}
	}

	// 合一配置后不应再写独立的 agent.conf
	if strings.Contains(script, "写入配置 /etc/ctforge/agent.conf") ||
		strings.Contains(script, "cat > /etc/ctforge/agent.conf") {
		t.Fatalf("脚本仍在写独立 agent.conf（应合一进 ctforge.cfg）")
	}

	// agent 字段应顶层扁平：模板中不应再有嵌套 "agent" 段包裹
	if strings.Contains(script, `"agent": {`) {
		t.Fatalf("配置模板仍是嵌套 agent 段（应顶层扁平）")
	}

	// 产物落盘固定路径：目录可能不存在（首跑/换机/清过 /tmp），先建目录再写
	out := "/tmp/opencode/oe-test/render/script.sh"
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		t.Fatalf("建目录失败：%v", err)
	}
	if err := os.WriteFile(out, []byte(script), 0755); err != nil {
		t.Fatalf("落盘失败：%v", err)
	}
	t.Logf("渲染脚本已写入 %s（%d 字节）", out, len(script))
}

// TestGenScriptProcdBranchGuardsOnlyProcd procd 分支条件必须只认 /sbin/procd。
// 此前的条件 `[ -f /sbin/procd ] || [ -d /etc/init.d ] && [ -f /sbin/init ]`
// 在 POSIX shell 中 &&/|| 等优先级左结合，实际语义是
// `([ -f /sbin/procd ] || [ -d /etc/init.d ]) && [ -f /sbin/init ]`——
// 真 SysV 系统（有 /etc/init.d 与 /sbin/init、无 procd）会被劫进 OpenWrt
// procd 分支：分支体写 `#!/bin/sh /etc/rc.common` + USE_PROCD=1 的 OpenWrt
// 专用格式，SysV 机器没有 /etc/rc.common，`/etc/init.d/ctforged enable`
// 执行失败且 set -e 生效无兜底——安装器在服务注册步崩溃退出，daemon 永不启动。
func TestGenScriptProcdBranchGuardsOnlyProcd(t *testing.T) {
	script := GenScript(&ScriptParams{ServerHost: "192.168.122.1", ServerPort: 9000})
	// procd 分支条件必须精确为 [ -f /sbin/procd ]（procd 二进制为 OpenWrt 独有）
	if !strings.Contains(script, "elif [ -f /sbin/procd ]; then") {
		t.Fatalf("procd 分支条件必须只认 /sbin/procd（当前条件把 SysV 系统劫进 rc.common 分支）")
	}
	// 不允许把 init 标记 OR/AND 进 procd 分支（等优先级左结合会劫持 SysV）
	for _, bad := range []string{"[ -f /sbin/procd ] ||", "&& [ -f /sbin/init ]"} {
		if strings.Contains(script, bad) {
			t.Fatalf("procd 分支条件含劫持性子句 %q（SysV 系统会被劫进 rc.common 分支后崩溃）", bad)
		}
	}
	// SysV 分支保持存在（procd 收窄后由其承接无 procd 的 init.d 系统）
	if !strings.Contains(script, "elif [ -d /etc/init.d ]; then") {
		t.Fatalf("SysV init 分支缺失（procd 收窄后由其承接 init.d 系统）")
	}
}

// TestGenScriptCtfdOnlyDownloadCarriesArch --ctforged-only 模式的 ctforged
// 下载地址必须带 ?arch=$BIN_ARCH。服务端 /download/ctforged 按 arch 参数
// 路由（arm64→ctforged-arm64，缺省按 amd64 兼容旧行为）：不带参数时
// aarch64 主机在该模式下拿到 amd64 二进制，安装流程一路成功，systemd
// 启动即 Exec format error——脚本明明检测了架构（aarch64|arm64 →
// BIN_ARCH="arm64"），主安装路径的 agent 下载也带 arch 参数，唯独此
// 模式漏带。断言用渲染后的实际 URL 形态（__CTFD_URL__ 占位符在产物中
// 已被替换）。
func TestGenScriptCtfdOnlyDownloadCarriesArch(t *testing.T) {
	script := GenScript(&ScriptParams{ServerHost: "192.168.122.1", ServerPort: 9000})
	// 渲染后的 ctfd 下载地址必须携带 arch 参数
	if !strings.Contains(script, "/download/ctforged?arch=$BIN_ARCH") {
		t.Fatalf("--ctforged-only 的 ctforged 下载地址未带 arch 参数：aarch64 主机会拿到 amd64 二进制，systemd 启动 Exec format error") // RED on HEAD
	}
	// 架构检测必须先于该下载地址（否则展开时 $BIN_ARCH 为空，缺省回 amd64 同样错）
	archDecl := strings.Index(script, `BIN_ARCH="amd64"`)
	ctfdUse := strings.Index(script, "/download/ctforged?arch=$BIN_ARCH")
	if archDecl < 0 || ctfdUse < archDecl {
		t.Fatalf("架构检测必须位于 --ctforged-only 下载地址之前（archDecl=%d ctfdUse=%d）", archDecl, ctfdUse)
	}
}
