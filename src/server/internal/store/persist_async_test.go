package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestSaveAsyncReportsError SaveAsync 内部 goroutine 的落盘失败必须经
// OnSaveError 上报。RED on HEAD：go func() { _ = p.Save() } 把错误吞掉，
// 且 store 包设计上不引日志——磁盘持续写坏对运维零可见（批准状态、
// CMDB 资产、告警环全走这条异步路径）。注入方式与 auth 侧一致：占住
// 原子写临时名，open(O_CREATE|O_WRONLY) 对目录报 EISDIR，root 下也成立。
// channel-sync：缓冲 1 通道收回调错误，收到即「已失败且已上报」，
// 无 sleep。
func TestSaveAsyncReportsError(t *testing.T) {
	s := New()
	path := filepath.Join(t.TempDir(), "persist.json")
	p := NewPersister(path, s)

	// 注入落盘必败：Save 的原子写临时名被目录占住
	if err := os.Mkdir(path+".tmp", 0o755); err != nil {
		t.Fatalf("inject persist failure: %v", err)
	}

	ch := make(chan error, 1)
	p.OnSaveError = func(err error) { ch <- err }
	p.SaveAsync()

	select {
	case err := <-ch:
		if err == nil {
			t.Fatal("expected non-nil persist error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("save error never reported (swallowed)")
	}
}
