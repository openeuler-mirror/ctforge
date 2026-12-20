package crash

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Manager 管理宕机知识库：内置模式恒在（可停用、不可删），自定义模式全量
// 持久化到 <dataDir>/crash_patterns.json（.tmp+rename 原子写；损坏文件挪
// .corrupt 降级重建，与 rules/perms 同纪律）。
type Manager struct {
	mu       sync.RWMutex
	path     string
	custom   []Pattern
	disabled map[string]bool // 被停用的内置模式 ID
}

type persistShape struct {
	Custom   []Pattern `json:"custom_patterns"`
	Disabled []string  `json:"disabled_builtins,omitempty"`
}

func NewManager(path string) (*Manager, error) {
	m := &Manager{path: path, disabled: map[string]bool{}}
	if err := m.load(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		if os.IsNotExist(err) {
			return m.save() // 首次：落一份空库
		}
		return err
	}
	var ps persistShape
	if err := json.Unmarshal(data, &ps); err != nil {
		// 损坏降级：先挪 .corrupt 留最近一代供人工抢救（重命名覆盖
		// 式），降级空库继续跑；备份自身失败则原样上抛根因、不动原
		// 文件——与 auth/history/perms/rules/tasks 同纪律。此前吞掉
		// 备份错误，save() 会直接覆盖损坏原件，抢救现场一并销毁。
		if rerr := os.Rename(m.path, m.path+".corrupt"); rerr == nil {
			log.Printf("[crash] 知识库文件损坏，已备份为 %s.corrupt，将重建默认知识库: %v", m.path, err)
			return m.save()
		}
		return err
	}
	m.custom = ps.Custom
	m.disabled = map[string]bool{}
	for _, id := range ps.Disabled {
		m.disabled[id] = true
	}
	return nil
}

func (m *Manager) save() error {
	ps := persistShape{Custom: m.custom}
	for id := range m.disabled {
		ps.Disabled = append(ps.Disabled, id)
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(m.path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

// Patterns 返回全量生效视图：内置模式（跳过停用）在前、自定义在后。
func (m *Manager) Patterns() []Pattern {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Pattern, 0, len(builtinPatterns)+len(m.custom))
	for _, p := range builtinPatterns {
		if m.disabled[p.ID] {
			continue
		}
		out = append(out, p)
	}
	out = append(out, m.custom...)
	return out
}

// All 返回全量条目（含停用态），管理界面用；Enabled 反映生效状态。
func (m *Manager) All() []Pattern {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Pattern, 0, len(builtinPatterns)+len(m.custom))
	for _, p := range builtinPatterns {
		if m.disabled[p.ID] {
			p.Enabled = false
		}
		out = append(out, p)
	}
	out = append(out, m.custom...)
	return out
}

var (
	ErrBuiltinImmutable = errors.New("builtin pattern cannot be modified or removed")
	ErrNotFound         = errors.New("pattern not found")
)

// validate 校验一条模式：名称必填、严重度合法、至少一组线索且线索非空白。
func validate(p Pattern) error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("pattern name is required")
	}
	if p.Severity != "info" && p.Severity != "warning" && p.Severity != "critical" {
		return fmt.Errorf("severity must be one of info|warning|critical")
	}
	if len(trimAll(p.Keywords)) == 0 && len(trimAll(p.Funcs)) == 0 {
		return fmt.Errorf("at least one keyword or function signature is required")
	}
	return nil
}

func trimAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Create 追加一条自定义模式（清洗空白线索、分配 ID、强制 Builtin=false）。
func (m *Manager) Create(p Pattern) (Pattern, error) {
	p.ID = ""
	p.Builtin = false
	if err := validate(p); err != nil {
		return p, err
	}
	p.Keywords = trimAll(p.Keywords)
	p.Funcs = trimAll(p.Funcs)
	m.mu.Lock()
	defer m.mu.Unlock()
	for {
		p.ID = fmt.Sprintf("cp-%d", time.Now().UnixNano())
		if !m.idExistsLocked(p.ID) {
			break
		}
	}
	p.Enabled = true
	m.custom = append(m.custom, p)
	if err := m.save(); err != nil {
		m.custom = m.custom[:len(m.custom)-1]
		return p, err
	}
	return p, nil
}

// Update 覆写一条自定义模式（内置条目只允许 SetEnabled）。
func (m *Manager) Update(id string, p Pattern) error {
	if err := validate(p); err != nil {
		return err
	}
	p.Keywords = trimAll(p.Keywords)
	p.Funcs = trimAll(p.Funcs)
	m.mu.Lock()
	defer m.mu.Unlock()
	if isBuiltin(id) {
		return ErrBuiltinImmutable
	}
	for i := range m.custom {
		if m.custom[i].ID == id {
			p.ID = id
			p.Builtin = false
			p.Enabled = m.custom[i].Enabled // 启用态由 SetEnabled 单独管
			m.custom[i] = p
			return m.save()
		}
	}
	return ErrNotFound
}

// Delete 删除一条自定义模式；内置条目拒绝删除。
func (m *Manager) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if isBuiltin(id) {
		return ErrBuiltinImmutable
	}
	for i := range m.custom {
		if m.custom[i].ID == id {
			m.custom = append(m.custom[:i], m.custom[i+1:]...)
			return m.save()
		}
	}
	return ErrNotFound
}

// SetEnabled 停用/启用：内置记入 disabled 集，自定义改自身字段。
func (m *Manager) SetEnabled(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if isBuiltin(id) {
		if enabled {
			delete(m.disabled, id)
		} else {
			m.disabled[id] = true
		}
		return m.save()
	}
	for i := range m.custom {
		if m.custom[i].ID == id {
			m.custom[i].Enabled = enabled
			return m.save()
		}
	}
	return ErrNotFound
}

// Reset 清空自定义条目与停用记录，恢复出厂知识库。
func (m *Manager) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.custom = nil
	m.disabled = map[string]bool{}
	return m.save()
}

func isBuiltin(id string) bool {
	for _, p := range builtinPatterns {
		if p.ID == id {
			return true
		}
	}
	return false
}

func (m *Manager) idExistsLocked(id string) bool {
	for _, p := range builtinPatterns {
		if p.ID == id {
			return true
		}
	}
	for _, p := range m.custom {
		if p.ID == id {
			return true
		}
	}
	return false
}
