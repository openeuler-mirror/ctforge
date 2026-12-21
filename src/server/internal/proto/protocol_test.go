package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestEncodeDecode(t *testing.T) {
	orig := &Message{
		ID:      "test-1",
		Type:    MsgRegister,
		Version: 1,
		AgentID: "agent-42",
		Token:   "secret-token",
		Payload: json.RawMessage(`{"hostname":"web-01","os":"linux"}`),
	}

	var buf bytes.Buffer
	if err := Encode(&buf, orig); err != nil {
		t.Fatalf("Encode failed: %v", err)
	}

	decoded, err := Decode(&buf)
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}

	if decoded.ID != orig.ID {
		t.Errorf("ID mismatch: got %s, want %s", decoded.ID, orig.ID)
	}
	if decoded.Type != orig.Type {
		t.Errorf("Type mismatch: got %s, want %s", decoded.Type, orig.Type)
	}
	if decoded.AgentID != orig.AgentID {
		t.Errorf("AgentID mismatch: got %s, want %s", decoded.AgentID, orig.AgentID)
	}
}

func TestCtforgeMessageConstants(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"MsgCtfLsmod", MsgCtfLsmod, "ctf_lsmod"},
		{"MsgCtfInsmod", MsgCtfInsmod, "ctf_insmod"},
		{"MsgCtfRmmod", MsgCtfRmmod, "ctf_rmmod"},
		{"MsgCtfMod", MsgCtfMod, "ctf_mod"},
		{"MsgCtfStatus", MsgCtfStatus, "ctf_status"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("%s = %s, want %s", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestMaxMessageSize(t *testing.T) {
	if MaxMessageSize != 32<<20 {
		t.Errorf("MaxMessageSize = %d, want %d", MaxMessageSize, 32<<20)
	}
}

func TestPayloadRoundTrip(t *testing.T) {
	type customPayload struct {
		Module string `json:"module"`
		Subcmd string `json:"subcmd"`
	}

	p := customPayload{Module: "firewall", Subcmd: "stats"}
	m := &Message{Type: MsgCtfMod}
	m.Payload = MustPayload(p)

	var decoded customPayload
	if err := DecodePayload(m, &decoded); err != nil {
		t.Fatalf("DecodePayload failed: %v", err)
	}
	if decoded.Module != p.Module {
		t.Errorf("Module mismatch: got %s, want %s", decoded.Module, p.Module)
	}
	if decoded.Subcmd != p.Subcmd {
		t.Errorf("Subcmd mismatch: got %s, want %s", decoded.Subcmd, p.Subcmd)
	}
}

// errBodySentinel 与 bodySentinelReader：头部 4 字节如实供给，其后恒定
// 返回哨兵错误。哨兵是否被 Decode 触达＝大小门是否放行的确定性判据——
// 门在分配前拒绝时，读体阶段（分配之后）根本不会发生；门放行时，
// io.ReadFull 必然撞上哨兵。判据不依赖错误消息文本，测试自身也绝不
// 分配恶意声明的尺寸。
var errBodySentinel = errors.New("body sentinel")

type bodySentinelReader struct {
	hdr [4]byte
	off int
}

func (b *bodySentinelReader) Read(p []byte) (int, error) {
	if b.off < len(b.hdr) {
		n := copy(p, b.hdr[b.off:])
		b.off += n
		return n, nil
	}
	return 0, errBodySentinel
}

// newHostilePrefixReader 构造一个只携带恶意长度前缀的连接：前缀之后
// 永远是哨兵错误（相当于对端声明了巨帧却从不发送帧体）。
func newHostilePrefixReader(n uint32) *bodySentinelReader {
	r := &bodySentinelReader{}
	binary.BigEndian.PutUint32(r.hdr[:], n)
	return r
}

// TestDecodeRejectsOversizePrefixBeforeReading Decode 的大小门是预认证
// 方向上唯一的分配防线：尚未通过 token 校验的对端送来超过
// MaxMessageSize 的长度前缀（极端可到 4GB 声明）时，必须在 make 之前
// 拒绝。此前 TestMaxMessageSize 只断言常量数值，拒绝行为从未被钉住。
// 判据＝哨兵不可触达——超界帧被门拒绝则读体阶段不存在；若测试观察到
// 哨兵，说明门已放行、分配已发生。
func TestDecodeRejectsOversizePrefixBeforeReading(t *testing.T) {
	for _, n := range []uint32{uint32(MaxMessageSize) + 1, uint32(MaxMessageSize) * 2} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			m, err := Decode(newHostilePrefixReader(n))
			if err == nil {
				t.Fatalf("超界前缀 n=%d 被放行并解码: %+v", n, m)
			}
			if errors.Is(err, errBodySentinel) {
				t.Fatalf("门被绕过：哨兵被触达说明 Decode 已进入读体阶段，n=%d", n)
			}
		})
	}
	// 零长度帧同样在门处拒绝：协议不允许无载荷消息
	if _, err := Decode(newHostilePrefixReader(0)); err == nil || errors.Is(err, errBodySentinel) {
		t.Fatalf("零长度帧必须在门处拒绝: %v", err)
	}
}

// TestDecodeAdmitsCapSizedFrame 门值契约：恰好等于 MaxMessageSize 的上界
// 帧（合法的大 metrics/log 批量）必须过门进入读体——门只拒绝「过界」，
// 不得漂移成更紧的值。判据＝哨兵必须被触达。
func TestDecodeAdmitsCapSizedFrame(t *testing.T) {
	m, err := Decode(newHostilePrefixReader(uint32(MaxMessageSize)))
	if err == nil {
		t.Fatalf("哨兵 reader 必须让 Decode 失败: %+v", m)
	}
	if !errors.Is(err, errBodySentinel) {
		t.Fatalf("上界帧被门拒绝（门值漂移为更紧的拒绝界）: %v", err)
	}
}
