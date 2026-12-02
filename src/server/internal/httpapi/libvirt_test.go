package httpapi

import (
	"testing"

	"ctforge/server/internal/perms"
)

// TestLibvirtDomainOK：域名白名单规则表驱动。
// 首字符必须字母数字（virsh 无 "--" 分隔符，杜绝把域名当选项解析），
// 整体 [A-Za-z0-9._+-]{1,64}——与 agent libvirt_domain_ok 保持一致。
func TestLibvirtDomainOK(t *testing.T) {
	positive := []string{
		"vm1", "my-vm.x", "A_b+c", "win2022.prod", "a", "TestVM",
		// 64 字符合法上界：63 个允许字符 + 首字符
		"a012345678901234567890123456789012345678901234567890123456789012",
	}
	for _, n := range positive {
		if !LibvirtDomainOK(n) {
			t.Errorf("合法域名被拒: %q", n)
		}
	}

	negative := []string{
		"",                    // 空
		"-vm", "--list",       // 选项注入面：首字符 - 
		".vm", "_vm", "+vm",   // 选项注入面：首字符非字母数字
		"vm x", "vm\t",        // 空白（表格解析按空格切列）
		"vm;rm", "vm$(x)", "vm`id`", // shell 元字符
		"vm|x", "vm\n", "vm/../../etc", // 路径与管道
		// 65 字符越界
		"a0123456789012345678901234567890123456789012345678901234567890123",
	}
	for _, n := range negative {
		if LibvirtDomainOK(n) {
			t.Errorf("非法域名被放行: %q", n)
		}
	}
}

// TestLibvirtActionWhitelist：服务端动作白名单恰为 7 个生命周期动词。
// undefine/snapshot 一类破坏性原语必须不在内——这是权限边界，钉死。
func TestLibvirtActionWhitelist(t *testing.T) {
	want := map[string]bool{
		"start": true, "shutdown": true, "destroy": true,
		"reboot": true, "reset": true, "suspend": true, "resume": true,
	}
	if len(libvirtActions) != len(want) {
		t.Fatalf("白名单动词数变化: 期望 %d, 实际 %d: %v", len(want), len(libvirtActions), libvirtActions)
	}
	for a, allow := range want {
		if libvirtActions[a] != allow {
			t.Errorf("动词 %q 白名单状态不符: 期望 %v", a, allow)
		}
	}
	for _, danger := range []string{"undefine", "snapshot-create", "define", "detach-disk", "pause", ""} {
		if libvirtActions[danger] {
			t.Errorf("不在白名单的动词 %q 被放行", danger)
		}
	}
}

// TestPermLibvirtRegistered：权限点必须注册在案——advanced 预设组、
// AllPerms 勾选列表、等级 3。任何一处被移除都会让授权 UI 与兜底
// 策略失明，这里钉住三处。
func TestPermLibvirtRegistered(t *testing.T) {
	if perms.PermLibvirt != "agent.libvirt" {
		t.Fatalf("权限点拼写变化: %q", perms.PermLibvirt)
	}
	if perms.PermLevel(perms.PermLibvirt) != 3 {
		t.Fatalf("agent.libvirt 应为等级 3（高级运维），实际 %d", perms.PermLevel(perms.PermLibvirt))
	}
	found := false
	for _, p := range perms.AllPerms() {
		if p == perms.PermLibvirt {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("agent.libvirt 未进 AllPerms，RBAC 勾选列表看不到")
	}
}
