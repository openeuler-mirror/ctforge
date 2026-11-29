package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// Settings 服务端全局设置（持久化到 <dataDir>/settings.json）。
// 目前包含批准管理的准入策略，后续可扩展。
type Settings struct {
	mu sync.Mutex
	// path 为空时不落盘（纯内存，便于测试）
	path string

	// autoApprove 批准管理「默认批准」开关：
	//   true  = 默认准入——新主机握手即自动批准（已被明确拒绝的除外）
	//   false = 人工确认——新主机注册为待批准，等管理员在控制台批准
	// 默认 true。
	autoApprove bool
}

// NewSettings 创建全局设置。文件不存在时保持默认值（默认批准=开）。
func NewSettings(path string) *Settings {
	return &Settings{path: path, autoApprove: true}
}

// AutoApprove 返回「默认批准」开关当前值
func (s *Settings) AutoApprove() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.autoApprove
}

// SetAutoApprove 更新「默认批准」开关并同步落盘
func (s *Settings) SetAutoApprove(v bool) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.autoApprove = v
	return s.saveLocked()
}

// Load 从磁盘恢复设置（文件缺失/损坏时保持默认值）
func (s *Settings) Load() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f struct {
		AutoApprove *bool `json:"auto_approve"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	if f.AutoApprove != nil {
		s.autoApprove = *f.AutoApprove
	}
	return nil
}

// Save 立即落盘
func (s *Settings) Save() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

type settingsFile struct {
	AutoApprove bool `json:"auto_approve"`
}

func (s *Settings) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(settingsFile{AutoApprove: s.autoApprove}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
