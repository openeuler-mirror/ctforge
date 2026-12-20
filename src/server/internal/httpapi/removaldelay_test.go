package httpapi

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// TestUninstallRemovalDelayCommentTruth 锁定远程卸载清理延迟的注释/代码
// 一致性。对端事实：agent 收到 MSG_UNINSTALL 后先回 ack，fork 子进程
// sleep(2) 再自删（ctforged/agent/agent.c）；服务端 goroutine 必须等得
// 更久才 RemoveAgent——实际睡 2500ms，即客户端 2s 窗口 + 0.5s 余量。
// 此前注释只写「给客户端 2s」，读起来像 2500ms 是笔误，容易诱导后人
// 把 Sleep 改成 2000ms 而抹掉余量。注释与代码再漂移时本测试即红。
func TestUninstallRemovalDelayCommentTruth(t *testing.T) {
	src, err := os.ReadFile("ext.go")
	if err != nil {
		t.Fatalf("读取 ext.go: %v", err)
	}
	re := regexp.MustCompile(
		`// 给客户端 ([0-9.]+)s 执行自删[^\n]*?等 ([0-9.]+)s[^\n]*?留 ([0-9.]+)s 余量[^\n]*\n` +
			`\s*time\.Sleep\(([0-9]+) \* time\.Millisecond\)`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatalf("清理延迟的注释与代码已漂移：注释未紧邻 Sleep 声明客户端窗口/服务端等待/余量（应为 2s + 0.5s 余量 = 2.5s = Sleep 2500ms）")
	}
	client, _ := strconv.ParseFloat(string(m[1]), 64)
	wait, _ := strconv.ParseFloat(string(m[2]), 64)
	margin, _ := strconv.ParseFloat(string(m[3]), 64)
	sleepMs, _ := strconv.Atoi(string(m[4]))
	if client != 2 {
		t.Errorf("注释声称客户端自删窗口 %gs；agent 实际 sleep(2)（agent.c MSG_UNINSTALL 分支）", client)
	}
	if client+margin != wait {
		t.Errorf("注释自相矛盾：客户端 %gs + 余量 %gs != 等待 %gs", client, margin, wait)
	}
	if int(wait*1000) != sleepMs {
		t.Errorf("注释声称等待 %gs，代码却睡 %dms", wait, sleepMs)
	}
	if sleepMs <= int(client*1000) {
		t.Errorf("服务端必须等得严格长于客户端自删窗口：Sleep %dms 会抹掉余量", sleepMs)
	}
}
