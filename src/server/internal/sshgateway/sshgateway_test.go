package sshgateway

import (
	"io"
	"testing"
	"time"

	"ctforge/server/internal/store"
)

func newTestReader(buf int) (*inputReader, chan<- []byte) {
	ch := make(chan []byte, buf)
	return &inputReader{ch: ch}, ch
}

// 逐字节读必须按序吐出泵投递的所有内容，跨多个投递段也不乱序
func TestInputReaderReadByteWiseKeepsOrder(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("ab")
	ch <- []byte("cd")

	got := make([]byte, 0, 4)
	one := make([]byte, 1)
	for i := 0; i < 4; i++ {
		n, err := r.Read(one)
		if err != nil || n != 1 {
			t.Fatalf("read #%d: n=%d err=%v", i, n, err)
		}
		got = append(got, one[0])
	}
	if string(got) != "abcd" {
		t.Fatalf("got %q, want %q", got, "abcd")
	}
}

// 菜单→终端交接：readLine 逐字节消费到行尾后，剩余按键必须整段交给转发侧（TakeOr），
// 不能丢（对应缺陷：粘贴 "1\rfoo\r" 时 "foo\r" 必须进终端）
func TestInputReaderHandoffKeepsPending(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("1\rfoo\r")

	one := make([]byte, 1)
	for _, want := range []byte{'1', '\r'} {
		if _, err := r.Read(one); err != nil {
			t.Fatalf("read: %v", err)
		}
		if one[0] != want {
			t.Fatalf("read %q, want %q", one[0], want)
		}
	}

	never := make(chan struct{})
	data, ok := r.TakeOr(never)
	if !ok || string(data) != "foo\r" {
		t.Fatalf("TakeOr = %q,%v want %q,true", data, ok, "foo\r")
	}
}

// done 已关时 TakeOr 必须让位于退出且不消费数据：
// 滞留的按键由菜单侧 Read 继续消费——这是“回到菜单第一个按键被吞”缺陷的修复语义
func TestInputReaderTakeOrPrefersDoneAndKeepsData(t *testing.T) {
	r, ch := newTestReader(8)
	ch <- []byte("q\r")

	done := make(chan struct{})
	close(done)

	if data, ok := r.TakeOr(done); ok {
		t.Fatalf("TakeOr consumed %q after done closed", data)
	}

	// 数据必须仍在：菜单 readLine 能读到
	one := make([]byte, 1)
	if _, err := r.Read(one); err != nil || one[0] != 'q' {
		t.Fatalf("menu read = %q,%v want 'q',nil", one[0], err)
	}
}

// done 未关时 TakeOr 正常取数据转发；随后 done 关闭则退出
func TestInputReaderTakeOrDeliversThenStops(t *testing.T) {
	r, ch := newTestReader(8)
	done := make(chan struct{})

	ch <- []byte("ls\r")
	data, ok := r.TakeOr(done)
	if !ok || string(data) != "ls\r" {
		t.Fatalf("TakeOr = %q,%v want %q,true", data, ok, "ls\r")
	}

	close(done)
	if _, ok := r.TakeOr(done); ok {
		t.Fatal("TakeOr should stop after done closed")
	}
}

// 泵关闭（SSH 断开）：Read 返回 EOF，TakeOr 退出，Closed 置位
func TestInputReaderClosedAfterPumpExit(t *testing.T) {
	r, ch := newTestReader(8)
	close(ch)

	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("Read err = %v, want io.EOF", err)
	}
	never := make(chan struct{})
	if _, ok := r.TakeOr(never); ok {
		t.Fatal("TakeOr should report closed")
	}
	if !r.Closed() {
		t.Fatal("Closed() should be true")
	}
}

// Read 阻塞期间转发侧还回按键（还回的更早，应先于新投递返回）——
// 覆盖 Read 收到新数据后复查 pending 的排序路径
func TestInputReaderReadServesPushedBackFirst(t *testing.T) {
	r, ch := newTestReader(8)

	// Read 先阻塞（pending 空、通道无数据），随后“还回段”先到、泵投递后到：
	// Read 收到投递后必须复查 pending，先返回还回的旧按键
	got := make(chan byte, 2)
	go func() {
		one := make([]byte, 1)
		for i := 0; i < 2; i++ {
			if _, err := r.Read(one); err != nil {
				t.Errorf("read #%d: %v", i, err)
				return
			}
			got <- one[0]
		}
	}()
	time.Sleep(50 * time.Millisecond) // 等 Read 阻塞在 <-r.ch
	r.mu.Lock()
	r.pending = append(r.pending, 'x') // 模拟转发退出还回的更早按键
	r.mu.Unlock()
	ch <- []byte("y")

	if b := <-got; b != 'x' {
		t.Fatalf("first read = %q, want 'x'", b)
	}
	if b := <-got; b != 'y' {
		t.Fatalf("second read = %q, want 'y'", b)
	}
}

// 混合并发喂入+消费的冒烟：-race 下无数据竞争，总量不丢
func TestInputReaderConcurrentFeedConsume(t *testing.T) {
	r, ch := newTestReader(256)
	done := make(chan struct{})
	defer close(done)

	const total = 200
	go func() {
		for i := 0; i < total; i++ {
			ch <- []byte{byte('a' + i%26)}
		}
	}()

	got := 0
	for got < total {
		if got%2 == 0 {
			one := make([]byte, 1)
			n, err := r.Read(one)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			got += n
			continue
		}
		data, ok := r.TakeOr(done)
		if !ok {
			t.Fatal("TakeOr stopped early")
		}
		got += len(data)
	}
	_ = got
}

// 阻塞读在泵关闭后必须及时返回，不能卡死菜单
func TestInputReaderBlockedReadUnblocksOnClose(t *testing.T) {
	r, ch := newTestReader(8)
	errC := make(chan error, 1)
	go func() {
		_, err := r.Read(make([]byte, 1))
		errC <- err
	}()
	close(ch)
	select {
	case err := <-errC:
		if err != io.EOF {
			t.Fatalf("err = %v, want io.EOF", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Read did not return after pump close")
	}
}

// TestPaginateAgentsFallsBackOnExactBoundary 分页越界回退：
// 21 台翻到第 2 页（page=1）后主机缩到恰好 20 台，起点 start==len(agents)，
// 旧判定 `start > len` 不重置——菜单卡在"第 2/1 页"的空白页且按 l 刷新不恢复；
// 回退判定必须是 >=。
func TestPaginateAgentsFallsBackOnExactBoundary(t *testing.T) {
	mk := func(n int) []*store.Agent {
		out := make([]*store.Agent, n)
		for i := range out {
			out[i] = &store.Agent{AgentID: string(rune('a' + i))}
		}
		return out
	}

	// 核心回归：start == len(agents) 恰好越界（21 台第 2 页 → 缩到 20 台）
	got, page, totalPages := paginateAgents(mk(20), 1, 20)
	if page != 0 || totalPages != 1 || len(got) != 20 {
		t.Fatalf("恰好越界未回退第 0 页: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 常规翻页不受影响：21 台第 2 页 → 1 台
	got, page, totalPages = paginateAgents(mk(21), 1, 20)
	if page != 1 || totalPages != 2 || len(got) != 1 {
		t.Fatalf("常规第 2 页错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 深越界（page 远超总页数）
	got, page, totalPages = paginateAgents(mk(5), 3, 20)
	if page != 0 || totalPages != 1 || len(got) != 5 {
		t.Fatalf("深越界未回退: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 空列表 & 第 0 页
	got, page, totalPages = paginateAgents(nil, 0, 20)
	if page != 0 || totalPages != 1 || len(got) != 0 {
		t.Fatalf("空列表错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}

	// 45 台第 3 页 → 5 台
	got, page, totalPages = paginateAgents(mk(45), 2, 20)
	if page != 2 || totalPages != 3 || len(got) != 5 {
		t.Fatalf("45 台第 3 页错误: page=%d totalPages=%d len=%d", page, totalPages, len(got))
	}
}
