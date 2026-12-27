package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"ctforge/server/internal/auth"
)

func newReleaseTestServer(t *testing.T) (*Server, *auth.Session) {
	t.Helper()
	authMgr, err := auth.NewManager(t.TempDir() + "/auth.json")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	s := &Server{dataDir: t.TempDir(), auth: authMgr}
	return s, &auth.Session{Username: "admin", Role: auth.RoleAdmin}
}

// elfBody 构造带 ELF 魔数的测试载荷
func elfBody(tag string, size int) []byte {
	b := make([]byte, size)
	copy(b, "\x7fELF")
	copy(b[4:], tag)
	return b
}

// publishRequest 构造发布请求的 multipart 体（files: 表单字段名 → 内容）
func publishRequest(t *testing.T, version string, files map[string][]byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("version", version)
	_ = mw.WriteField("notes", "test")
	for field, content := range files {
		w, err := mw.CreateFormFile(field, "bin")
		if err != nil {
			t.Fatalf("CreateFormFile(%s): %v", field, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("write form file(%s): %v", field, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/agent-releases", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// TestReleasePublishFailureLeavesNoFiles 发布部分失败不得留孤儿文件。
// 此前逐 arch 处理：先处理完的 arch 已 rename 成品，后一个 arch 校验
// 失败（空文件/非 ELF）直接 400——先完成的成品留在盘上无清单背书，
// 直到同版本重发布才会被覆盖。失败路径必须清理本请求的全部文件。
func TestReleasePublishFailureLeavesNoFiles(t *testing.T) {
	s, sess := newReleaseTestServer(t)
	rec := httptest.NewRecorder()
	s.releasePublish(rec, publishRequest(t, "0.2.9", map[string][]byte{
		"file_amd64": elfBody("amd", 4096),
		"file_arm64": nil, // 空文件：触发 40023
	}), sess)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("部分无效的上传应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	entries, err := os.ReadDir(s.releasesDir())
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("失败发布应清理全部临时文件（成品与 .part 均不得残留），残留: %v", names)
	}
}

// TestReleasePublishConcurrentSameVersionConsistent 同版本并发重发布：
// 磁盘文件内容必须与清单记录的 SHA256 一致。此前 8 个请求写同一个
// .part（O_TRUNC 交叉写）——盘上字节是多个上传的混合物，而清单 SHA
// 只属于其中一个，agent 升级校验必然失败。修复后各请求写唯一临时名，
// 锁内统一 rename + 更新清单，终态永远自洽。
func TestReleasePublishConcurrentSameVersionConsistent(t *testing.T) {
	s, sess := newReleaseTestServer(t)
	const N = 8
	const size = 64 * 1024
	var wg sync.WaitGroup
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			content := elfBody(fmt.Sprintf("content-%02d", i), size)
			rec := httptest.NewRecorder()
			s.releasePublish(rec, publishRequest(t, "0.3.0",
				map[string][]byte{"file_amd64": content}), sess)
			if rec.Code != http.StatusOK {
				t.Errorf("并发发布应全部 200，goroutine %d: %d %s", i, rec.Code, rec.Body.String())
			}
		}(i)
	}
	wg.Wait()

	relMu.Lock()
	rel := releaseFind("0.3.0")
	relMu.Unlock()
	if rel == nil {
		t.Fatal("发布记录缺失")
	}
	f := rel.Files["amd64"]
	if f == nil {
		t.Fatal("amd64 文件记录缺失")
	}
	data, err := os.ReadFile(filepath.Join(s.releasesDir(), f.Name))
	if err != nil {
		t.Fatalf("读盘上文件: %v", err)
	}
	if len(data) != size {
		t.Fatalf("文件长度应完整 %d 字节，实际 %d（交叉写坏）", size, len(data))
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != f.SHA256 {
		t.Fatalf("磁盘内容与清单 SHA256 不一致：manifest=%s disk=%s（并发写坏同一 .part）",
			f.SHA256, hex.EncodeToString(sum[:]))
	}
}

// TestReleasePublishBodyCap 锁定发布端点在 multipart 解析前的请求体总上限。
// /api/agent-releases 是 limitBody 8MB 全局上限的唯一豁免路径，此前唯一的
// 尺寸控制是 per-file 128MB——但 ParseMultipartForm 会先把超过 32MB 内存
// 阈值的部分整段溢写临时文件，per-file 检查在解析完成后才执行，解析阶段
// 等于无界落盘。修复后解析前先包 MaxBytesReader；本测试把上限压到 1MB，
// 证明超额体的拒绝点在解析阶段（40020），而非事后的 per-file 校验。
func TestReleasePublishBodyCap(t *testing.T) {
	// 关系锁定：总上限必须容纳两个 arch 同时满额 128MB＋封套，否则合法的
	// 满额双架构发布会在解析阶段被拒
	if maxReleaseBody < 2*maxReleaseSize {
		t.Fatalf("maxReleaseBody=%d 必须不小于 2*maxReleaseSize=%d", maxReleaseBody, 2*maxReleaseSize)
	}
	s, sess := newReleaseTestServer(t)

	// 压缩上限：2MB 载荷超过 1MB 总上限，必须在解析阶段被拒
	old := maxReleaseBody
	maxReleaseBody = 1 << 20
	rec := httptest.NewRecorder()
	s.releasePublish(rec, publishRequest(t, "9.9.9", map[string][]byte{
		"file_amd64": elfBody("big", 2<<20),
	}), sess)
	maxReleaseBody = old
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("超额请求体应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("40020")) {
		t.Fatalf("拒绝点应在 multipart 解析阶段（40020），body=%s", rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("too large")) {
		t.Fatalf("应透出请求体超限错误（too large），body=%s", rec.Body.String())
	}

	// 恢复真实上限后，合法发布照常成功
	rec = httptest.NewRecorder()
	s.releasePublish(rec, publishRequest(t, "0.9.9", map[string][]byte{
		"file_amd64": elfBody("ok", 4096),
	}), sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("真实上限下合法发布应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestReleaseVPrefixIsOneIdentity v 前缀拼写不得分裂发布 identity。
// versionRe 同时接受 0.2.1 与 v0.2.1，而存储文件名剥 v（agent-<version>-<arch>）：
// identity 若保留原样拼写，同一版本的两种写法会各建一条记录、共享同一
// 文件槽——后发布覆盖磁盘内容，先发布条目的 SHA256 从此对不上盘上字节
// （activate 它 → 下发新字节＋旧 SHA 头，agent 升级校验必炸）。归一化后
// 两种拼写是同一 identity：合并为一条记录，重发布覆盖语义保持。
func TestReleaseVPrefixIsOneIdentity(t *testing.T) {
	defer func() {
		relMu.Lock()
		relMani = releaseManifest{}
		relMu.Unlock()
	}()
	relMu.Lock()
	relMani = releaseManifest{} // 全局清单被其他测试逐条累积，计数断言前先清零
	relMu.Unlock()
	s, sess := newReleaseTestServer(t)

	rec := httptest.NewRecorder()
	s.releasePublish(rec, publishRequest(t, "0.2.1", map[string][]byte{
		"file_amd64": elfBody("AAA", 4096),
	}), sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("首发 0.2.1 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.releasePublish(rec, publishRequest(t, "v0.2.1", map[string][]byte{
		"file_amd64": elfBody("BBB", 4096),
	}), sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("v 前缀重发应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// 两种拼写＝同一 identity：清单必须恰一条记录
	relMu.Lock()
	n := len(relMani.Versions)
	relMu.Unlock()
	if n != 1 {
		t.Fatalf("v 前缀拼写是同一 identity，清单应恰 1 条记录，实际 %d 条（两条共享同一文件槽，SHA 互相撒谎）", n) // RED on HEAD
	}

	// 激活 0.2.1：下发的 SHA 头必须对得上盘上字节
	rec = httptest.NewRecorder()
	s.releaseActivate(rec, httptest.NewRequest(http.MethodPost, "/api/agent-releases/0.2.1/activate", nil), "0.2.1", sess)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate 0.2.1 应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	p, shaHdr, _ := s.releaseFileInfo("amd64")
	if p == "" {
		t.Fatal("生效版本应有 amd64 文件")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读盘上文件: %v", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != shaHdr {
		t.Fatalf("激活 0.2.1 后 SHA 头对不上盘上字节：header=%s disk=%s（两条记录共享文件槽，后者覆盖了磁盘）", shaHdr, hex.EncodeToString(sum[:])) // RED on HEAD
	}
	// 重发布覆盖语义保持：盘上必须是后发布的内容
	if !bytes.Contains(data, []byte("BBB")) {
		t.Fatal("同版本重发布应覆盖为后发布内容，盘上仍为旧内容")
	}
}
