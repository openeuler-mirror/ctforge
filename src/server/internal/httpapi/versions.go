// 版本信息与 agent 版本发布管理：
//
//	/api/versions           内置组件版本（构建期 versions.json）+ 当前发布版本
//	/api/agent-releases     已发布 agent 版本列表 / 发布 / 激活 / 删除
//	/download/agent 与 /download/ctforged 优先分发已发布版本（未发布回退内置）
//
// 合体形态说明：agent 无独立二进制，ctforge-agent 即合体 ctforged（内嵌 agent 线程），
// 发布的"agent 版本"即合体二进制版本；升级走 MsgUpgrade（ctc_upgrade_json 合体感知）。
package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"ctforge/server/internal/auth"
	"ctforge/server/internal/perms"
)

// ==================== 内置版本（构建期 versions.json） ====================

type builtinVersions struct {
	Ctforged string `json:"ctforged"` // 合体二进制 daemon 侧版本（v0.1.1-20261127）
	Agent    string `json:"agent"`    // agent 协议侧版本（0.2.1）
}

var (
	builtinOnce  sync.Once
	builtinCache builtinVersions
)

// builtinVersionsLoad 读取构建期版本清单：CTF_VERSIONS_FILE > /app/versions.json > ./versions.json
func builtinVersionsLoad() builtinVersions {
	builtinOnce.Do(func() {
		candidates := []string{os.Getenv("CTF_VERSIONS_FILE"), "/app/versions.json", "versions.json"}
		for _, c := range candidates {
			if c == "" {
				continue
			}
			data, err := os.ReadFile(c)
			if err != nil {
				continue
			}
			var v builtinVersions
			if json.Unmarshal(data, &v) == nil && (v.Ctforged != "" || v.Agent != "") {
				builtinCache = v
				return
			}
		}
	})
	return builtinCache
}

// ==================== agent 版本发布存储 ====================

type ReleaseFile struct {
	Name   string `json:"name"`   // 存储文件名
	SHA256 string `json:"sha256"` // 内容摘要（升级下发供 agent 校验）
	Size   int64  `json:"size"`
}

type AgentRelease struct {
	Version     string                  `json:"version"`
	Notes       string                  `json:"notes,omitempty"`
	PublishedAt int64                   `json:"published_at"`
	PublishedBy string                  `json:"published_by,omitempty"`
	Files       map[string]*ReleaseFile `json:"files"` // arch → file（amd64/arm64）
}

type releaseManifest struct {
	Versions []AgentRelease `json:"versions"`
	Latest   string         `json:"latest"` // 生效版本；空 = 未发布（用内置）
}

var (
	relMu   sync.Mutex
	relOnce sync.Once
	relMani releaseManifest
)

func (s *Server) releasesDir() string { return filepath.Join(s.dataDir, "agent-releases") }

// releasesLoad 启动时恢复发布清单（失败静默：视为未发布过）
func (s *Server) releasesLoad() {
	relOnce.Do(func() {
		relMani = loadReleaseManifest(s.releasesDir())
	})
}

// loadReleaseManifest 从 dir 读发布清单。读错误（文件不存在等）不算损坏，
// 照旧视为未发布；解析失败才是损坏——此前 Unmarshal 的错误被整体丢弃：
// 生效版本静默回退内置二进制（agent 更新拿到错误版本），半解析残留还可能
// 留在全局清单里，坏文件更会在下一次发布时被覆盖、现场销毁。与仓库既有
// 纪律一致（auth/history/perms/rules/store 等 10 处同款）：先挪 .corrupt
// 留最近一代供人工抢救，留日志，回到未发布继续。
func loadReleaseManifest(dir string) releaseManifest {
	man := releaseManifest{}
	path := filepath.Join(dir, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return man // 文件不存在：视为未发布
	}
	if err := json.Unmarshal(data, &man); err != nil {
		if rerr := os.Rename(path, path+".corrupt"); rerr == nil {
			log.Printf("[httpapi] 发布清单损坏，已备份为 %s.corrupt，视为未发布继续: %v", path, err)
		}
		return releaseManifest{} // 半解析状态不可信：回到未发布
	}
	return canonicalManifest(man)
}

// canonicalManifest 把清单 identity 归一化到与存储名同一规范形（剥 v），
// 并合并因此现身的重复行：历史上 identity 保留原样拼写，同一版本的
// 0.2.1 与 v0.2.1 两行共享同一文件槽，先写行的 SHA256 早已对不上盘上
// 字节，而 releaseFind 先命中先写行，生效版本跟着撒谎。合并以
// PublishedAt 较新者为主（发布侧 rename 与清单落盘同一临界区，盘上
// 字节属于最后写入的行），较旧者补上新行缺失的 arch（与发布合并同款
// per-arch 语义）。仅内存归一：下一次 releasesSave 把规范形落盘。
func canonicalManifest(man releaseManifest) releaseManifest {
	out := make([]AgentRelease, 0, len(man.Versions))
	for _, v := range man.Versions {
		v.Version = versionKey(v.Version)
		dup := -1
		for i := range out {
			if out[i].Version == v.Version {
				dup = i
				break
			}
		}
		if dup < 0 {
			out = append(out, v)
			continue
		}
		base, fill := v, out[dup]
		if out[dup].PublishedAt > v.PublishedAt {
			base, fill = out[dup], v
		}
		if base.Files == nil {
			base.Files = map[string]*ReleaseFile{}
		}
		for arch, f := range fill.Files {
			if base.Files[arch] == nil {
				base.Files[arch] = f
			}
		}
		out[dup] = base
	}
	man.Versions = out
	man.Latest = versionKey(man.Latest)
	return man
}

func (s *Server) releasesSave() error {
	data, err := json.MarshalIndent(relMani, "", "  ")
	if err != nil {
		return err
	}
	dir := s.releasesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "manifest.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "manifest.json"))
}

// versionKey 版本号的 identity 归一化（剥 v 前缀）。versionRe 同时接受
// 0.2.1 与 v0.2.1 两种拼写，而存储文件名一直按剥 v 形拼写
// （agent-<version>-<arch>）：identity 若保留原样，同一版本的两种写法
// 会各建一条记录、共享同一文件槽——后发布覆盖磁盘内容，先发布条目的
// SHA256 从此对不上盘上字节（activate 它 → 下发新字节＋旧 SHA 头，
// agent 升级校验必炸）。所有 identity 比对必须同走本归一化。
func versionKey(version string) string {
	return strings.TrimPrefix(version, "v")
}

// releaseFind 按版本号查发布记录（identity 归一化比对，兼容带 v 前缀的旧清单行）
func releaseFind(version string) *AgentRelease {
	key := versionKey(version)
	for i := range relMani.Versions {
		if versionKey(relMani.Versions[i].Version) == key {
			return &relMani.Versions[i]
		}
	}
	return nil
}

// releaseLatest 当前生效的发布版本（无发布返回 nil，用内置）
func releaseLatest() *AgentRelease {
	if relMani.Latest == "" {
		return nil
	}
	return releaseFind(relMani.Latest)
}

// releaseFileInfo 当前生效版本的指定 arch 文件（无发布回退内置二进制）
func (s *Server) releaseFileInfo(arch string) (path string, sha string, version string) {
	relMu.Lock()
	rel := releaseLatest()
	var f *ReleaseFile
	ver := ""
	if rel != nil {
		f = rel.Files[arch]
		ver = rel.Version
	}
	relMu.Unlock()
	if f != nil {
		return filepath.Join(s.releasesDir(), f.Name), f.SHA256, ver
	}
	// 回退内置：合体二进制（amd64 默认）
	bin := builtinAgentBinPath(arch)
	if bin == "" {
		return "", "", ""
	}
	return bin, builtinBinSHA(bin), builtinVersionsLoad().Agent
}

// builtinAgentBinPath 内置合体二进制候选路径（与 /download/agent 口径一致）
func builtinAgentBinPath(arch string) string {
	binDir := os.Getenv("CTF_AGENT_BIN_DIR")
	if binDir == "" {
		binDir = "bin"
	}
	var names []string
	switch arch {
	case "arm64", "aarch64":
		names = []string{"ctforge-agent-arm64", "ctforged-arm64"}
	case "amd64", "x86_64":
		names = []string{"ctforge-agent-amd64", "ctforged-amd64"}
	default:
		names = []string{"ctforge-agent-amd64", "ctforged-amd64", "ctforge-agent-arm64"}
	}
	for _, n := range names {
		for _, d := range []string{binDir, "/usr/local/bin"} {
			p := filepath.Join(d, n)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	return ""
}

var (
	binSHAMu    sync.Mutex
	binSHACache = map[string]string{}
)

// builtinBinSHA 内置二进制 sha256（缓存；文件更换极少）
func builtinBinSHA(path string) string {
	binSHAMu.Lock()
	defer binSHAMu.Unlock()
	if v, ok := binSHACache[path]; ok {
		return v
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	binSHACache[path] = sum
	return sum
}

// archKey 归一化架构参数（uname 风格 → Go 风格；缺省 amd64 兼容旧行为）
func archKey(q string) string {
	switch q {
	case "arm64", "aarch64":
		return "arm64"
	case "amd64", "x86_64":
		return "amd64"
	}
	return "amd64"
}

// ==================== /api/versions ====================

// handleVersions GET /api/versions：内置组件版本 + 当前发布（viewer 可见，供页面版本对比）
func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		fail(w, http.StatusMethodNotAllowed, 40500, "method not allowed")
		return
	}
	s.releasesLoad()
	bv := builtinVersionsLoad()
	relMu.Lock()
	rel := releaseLatest()
	relMu.Unlock()
	var relOut *AgentRelease
	if rel != nil {
		cp := *rel
		relOut = &cp
	}
	ok(w, map[string]any{
		"ctforged":      bv.Ctforged, // 页面与各主机 daemon 版本对比的基准
		"agent":         bv.Agent,    // 内置 agent 版本（未发布时的升级目标）
		"agent_release": relOut,      // 当前生效的发布版本（nil = 未发布）
	})
}

// ==================== /api/agent-releases ====================

var versionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`)

const maxReleaseSize = 128 << 20 // 128MB 上限（合体二进制 ~3MB，留足余量）

// 发布请求体总上限：两 arch 同时满额 128MB＋multipart 封套余量。
// /api/agent-releases 豁免 limitBody 的 8MB 全局上限，而 ParseMultipartForm
// 会把超过内存阈值（32MB）的部分整段溢写临时文件，per-file 128MB 检查
// 在解析完成后才跑——解析阶段必须先有总上限，否则豁免路径等于无界落盘。
// var 而非 const：测试把它压小以证明拒绝点在解析阶段。
var maxReleaseBody int64 = 2*maxReleaseSize + 8<<20

// handleAgentReleases GET 列表 / POST 发布（multipart）
//
//	GET  /api/agent-releases                       → { versions, latest, builtin: {version, files} }
//	POST /api/agent-releases                       → 发布（multipart: version/notes/file_amd64/file_arm64）
//	POST /api/agent-releases/{version}/activate    → 设为生效版本
//	POST /api/agent-releases/{version}/delete      → 删除发布
func (s *Server) handleAgentReleases(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	if sess == nil {
		fail(w, http.StatusForbidden, 40300, "权限不足")
		return
	}
	s.releasesLoad()

	rest := strings.TrimPrefix(r.URL.Path, "/api/agent-releases")
	rest = strings.Trim(rest, "/")
	// 版本发布/激活/删除：system.deploy（菜单 perm 一致）；
	// 列表查看保持登录可读（升级弹窗需读取可选版本）
	if !(rest == "" && r.Method == http.MethodGet) && !s.hasPerm(sess.Username, perms.PermDeploy, "") {
		s.auth.AddAudit(sess.Username, "perm_denied", perms.PermDeploy, clientIP(r), false, "")
		fail(w, http.StatusForbidden, 40300, "无 agent 版本发布权限（system.deploy）")
		return
	}
	switch {
	case rest == "" && r.Method == http.MethodGet:
		s.releaseList(w)
	case rest == "" && r.Method == http.MethodPost:
		s.releasePublish(w, r, sess)
	case strings.HasSuffix(rest, "/activate") && r.Method == http.MethodPost:
		s.releaseActivate(w, r, strings.TrimSuffix(rest, "/activate"), sess)
	case strings.HasSuffix(rest, "/delete") && r.Method == http.MethodPost:
		s.releaseDelete(w, r, strings.TrimSuffix(rest, "/delete"), sess)
	default:
		fail(w, http.StatusNotFound, 40400, "unknown agent-releases action")
	}
}

func (s *Server) releaseList(w http.ResponseWriter) {
	relMu.Lock()
	versions := make([]AgentRelease, len(relMani.Versions))
	copy(versions, relMani.Versions)
	latest := relMani.Latest
	relMu.Unlock()

	sort.Slice(versions, func(i, j int) bool { return versions[i].PublishedAt > versions[j].PublishedAt })

	// 内置信息（各 arch sha256 + 版本）
	files := map[string]*ReleaseFile{}
	for _, arch := range []string{"amd64", "arm64"} {
		if p := builtinAgentBinPath(arch); p != "" {
			if st, err := os.Stat(p); err == nil {
				files[arch] = &ReleaseFile{Name: p, SHA256: builtinBinSHA(p), Size: st.Size()}
			}
		}
	}
	ok(w, map[string]any{
		"versions": versions,
		"latest":   latest,
		"builtin": map[string]any{
			"version": builtinVersionsLoad().Agent,
			"files":   files,
		},
	})
}

func (s *Server) releasePublish(w http.ResponseWriter, r *http.Request, sess *auth.Session) {
	r.Body = http.MaxBytesReader(w, r.Body, maxReleaseBody)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		fail(w, http.StatusBadRequest, 40020, "multipart 解析失败: "+err.Error())
		return
	}
	version := strings.TrimSpace(r.FormValue("version"))
	notes := strings.TrimSpace(r.FormValue("notes"))
	if !versionRe.MatchString(version) {
		fail(w, http.StatusBadRequest, 40021, "版本号格式无效（期望 0.2.1 / v0.1.1-20261127 形式）")
		return
	}
	// identity 与存储名同源归一化（见 versionKey）：新记录以规范形入清单，
	// 两种拼写重发布命中同一条记录，覆盖语义保持
	version = versionKey(version)

	dir := s.releasesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fail(w, http.StatusInternalServerError, 50010, err.Error())
		return
	}

	rel := AgentRelease{
		Version:     version,
		Notes:       notes,
		PublishedAt: time.Now().Unix(),
		PublishedBy: sess.Username,
		Files:       map[string]*ReleaseFile{},
	}

	// version 已在入口归一化，存储名与清单 identity 同源；同版本重发布覆盖旧文件
	// 各 arch 先落唯一临时名，全部校验通过后在锁内统一 rename：
	// ① 任一 arch 校验失败（空文件/非 ELF/超限）时只清理本请求的临时文件，
	//   不留无清单背书的孤儿成品（此前先处理完的 arch 已 rename，留在盘上）
	// ② 同版本并发重发布各写各的 .part——此前写同一文件会交叉写坏内容，
	//   盘上字节与清单 SHA256 不一致，agent 升级校验必然失败
	type stagedFile struct {
		arch  string
		part  string
		final string
		rf    *ReleaseFile
	}
	var pending []stagedFile
	cleanupParts := func() {
		for _, p := range pending {
			_ = os.Remove(p.part)
		}
	}
	// failClean 循环内失败出口：清掉本请求已 staged 的临时文件再应答
	failClean := func(status int, code int, msg string) {
		cleanupParts()
		fail(w, status, code, msg)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		fh := fileFromForm(r, "file_"+arch)
		if fh == nil {
			continue
		}
		in, err := fh.Open()
		if err != nil {
			failClean(http.StatusBadRequest, 40022, "读取上传文件失败: "+err.Error())
			return
		}
		name := fmt.Sprintf("agent-%s-%s", version, arch)
		path := filepath.Join(dir, name)
		tmp, err := os.CreateTemp(dir, name+".part-*")
		if err != nil {
			in.Close()
			failClean(http.StatusInternalServerError, 50011, err.Error())
			return
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(in, maxReleaseSize+1))
		tmp.Close()
		in.Close()
		if err != nil {
			_ = os.Remove(tmp.Name())
			failClean(http.StatusInternalServerError, 50012, "落盘失败: "+err.Error())
			return
		}
		if n == 0 {
			_ = os.Remove(tmp.Name())
			failClean(http.StatusBadRequest, 40023, "上传文件为空")
			return
		}
		if n > maxReleaseSize {
			_ = os.Remove(tmp.Name())
			failClean(http.StatusBadRequest, 40024, "文件超过大小上限 128MB")
			return
		}
		// ELF 魔数校验（与 agent 升级侧口径一致）：
		// 只读头部 4 字节——此前整读 .part（上限 128MB）仅为比对魔数，白耗一整块内存
		hf, err := os.Open(tmp.Name())
		if err != nil {
			_ = os.Remove(tmp.Name())
			failClean(http.StatusInternalServerError, 50011, err.Error())
			return
		}
		var head [4]byte
		_, herr := io.ReadFull(hf, head[:])
		hf.Close()
		if herr != nil || head[0] != 0x7f || head[1] != 'E' || head[2] != 'L' || head[3] != 'F' {
			_ = os.Remove(tmp.Name())
			failClean(http.StatusBadRequest, 40025, "上传文件不是有效的 ELF 二进制")
			return
		}
		pending = append(pending, stagedFile{arch: arch, part: tmp.Name(), final: path,
			rf: &ReleaseFile{Name: name, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}})
	}

	if len(pending) == 0 {
		cleanupParts()
		fail(w, http.StatusBadRequest, 40026, "至少需要上传一个架构的二进制（file_amd64 / file_arm64）")
		return
	}

	relMu.Lock()
	// 锁内统一 rename 并更新清单：文件终态与清单同一临界区落定，
	// 谁最后更新清单谁最后落文件——磁盘内容与记录的 SHA256 永远一致
	for _, p := range pending {
		if err := os.Rename(p.part, p.final); err != nil {
			relMu.Unlock()
			cleanupParts()
			fail(w, http.StatusInternalServerError, 50013, err.Error())
			return
		}
	}
	// 同版本重发布：合并文件（允许先发 amd64 后补 arm64）
	if old := releaseFind(version); old != nil {
		for arch, f := range old.Files {
			if rel.Files[arch] == nil {
				rel.Files[arch] = f
			}
		}
		relMani.Versions = append(filteredVersions(version), rel)
	} else {
		relMani.Versions = append(relMani.Versions, rel)
	}
	for _, p := range pending {
		rel.Files[p.arch] = p.rf
	}
	relMani.Latest = version // 发布即生效
	err := s.releasesSave()
	relMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, 50014, "保存发布清单失败: "+err.Error())
		return
	}

	s.auth.AddAudit(sess.Username, "agent_release_publish", "server", clientIP(r), true,
		fmt.Sprintf("%s arch=%s", version, strings.Join(mapKeys(rel.Files), ",")))
	ok(w, rel)
}

func filteredVersions(exclude string) []AgentRelease {
	key := versionKey(exclude)
	out := make([]AgentRelease, 0, len(relMani.Versions))
	for _, v := range relMani.Versions {
		if versionKey(v.Version) != key {
			out = append(out, v)
		}
	}
	return out
}

func mapKeys(m map[string]*ReleaseFile) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func fileFromForm(r *http.Request, field string) *multipart.FileHeader {
	if r.MultipartForm == nil {
		return nil
	}
	fhs := r.MultipartForm.File[field]
	if len(fhs) == 0 {
		return nil
	}
	return fhs[0]
}

func (s *Server) releaseActivate(w http.ResponseWriter, r *http.Request, version string, sess *auth.Session) {
	version = versionKey(version) // URL 路径携带的拼写不定，identity 比对前归一化
	relMu.Lock()
	if releaseFind(version) == nil {
		relMu.Unlock()
		fail(w, http.StatusNotFound, 40430, "发布版本不存在: "+version)
		return
	}
	relMani.Latest = version
	err := s.releasesSave()
	relMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, 50015, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "agent_release_activate", "server", clientIP(r), true, version)
	ok(w, map[string]any{"latest": version})
}

func (s *Server) releaseDelete(w http.ResponseWriter, r *http.Request, version string, sess *auth.Session) {
	version = versionKey(version) // URL 路径携带的拼写不定，identity 比对前归一化
	relMu.Lock()
	rel := releaseFind(version)
	if rel == nil {
		relMu.Unlock()
		fail(w, http.StatusNotFound, 40431, "发布版本不存在: "+version)
		return
	}
	// 删除文件（best-effort）
	for _, f := range rel.Files {
		_ = os.Remove(filepath.Join(s.releasesDir(), f.Name))
	}
	relMani.Versions = filteredVersions(version)
	if versionKey(relMani.Latest) == version { // 旧清单 Latest 可能带 v 前缀
		relMani.Latest = "" // 回退内置
	}
	err := s.releasesSave()
	relMu.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, 50016, err.Error())
		return
	}
	s.auth.AddAudit(sess.Username, "agent_release_delete", "server", clientIP(r), true, version)
	ok(w, map[string]any{"deleted": version})
}
