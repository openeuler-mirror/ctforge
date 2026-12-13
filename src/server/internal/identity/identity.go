// Package identity 管理服务端唯一身份标识。
// server_id 在首次启动时生成并持久化到磁盘，之后不变；
// agent 通过 server_id 识别"是否是同一个服务端换了 IP"。
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

type Manager struct {
	serverID   string
	serverName string
	path       string
}

func NewManager(path, name string) (*Manager, error) {
	m := &Manager{path: path, serverName: name}
	if err := m.load(); err != nil {
		if os.IsNotExist(err) {
			if err := m.generate(); err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}
	return m, nil
}

// validID 校验 server_id 的可信字符集：字母数字与 -_.（UUID v4 与
// 常见手写标识都在此集合内）。该值会经 deploy.GenScript 内插进 root
// 安装脚本的引号上下文，任何引号/命令替换/通配字符都是注入向量——
// 与 deploy.ValidHost 对 host 参数执行同一白名单纪律。
func validID(id string) bool {
	if id == "" || len(id) > 255 {
		return false
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

func (m *Manager) load() error {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(data))
	// 空白或携带非法字符（手改/模板注入）的文件都视同未初始化：
	// 走重新生成分支覆盖，绝不把越界内容当身份穿透到安装脚本。
	if !validID(id) {
		return os.ErrNotExist
	}
	m.serverID = id
	return nil
}

func (m *Manager) generate() error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	// UUID v4 格式：第 7 字节高半字节固定 4（版本），第 9 字节高两位固定 10（变体）
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	id := hex.EncodeToString(b[:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])

	m.serverID = id
	dir := filepath.Dir(m.path)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(m.path, []byte(id+"\n"), 0600)
}

func (m *Manager) ServerID() string   { return m.serverID }
func (m *Manager) ServerName() string { return m.serverName }
