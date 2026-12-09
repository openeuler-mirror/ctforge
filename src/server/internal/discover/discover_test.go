package discover

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
	"time"

	"ctforge/server/internal/proto"
	"ctforge/server/internal/store"
)

// craftPacket 构造 4B 魔数 + 2B BE 长度 + body 的发现协议报文
func craftPacket(t *testing.T, body []byte) []byte {
	t.Helper()
	pkt := make([]byte, 6+len(body))
	copy(pkt, discoverMagic)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(body)))
	copy(pkt[6:], body)
	return pkt
}

// broadcast 以 srcIP 为来源地址注入一条 agent 广播报文
// （广播路径不触达 conn，nil 即可）
func broadcast(t *testing.T, st *store.Store, srcIP string, d *proto.DiscoverPayload) {
	t.Helper()
	body, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	handlePacket(nil, st, &net.UDPAddr{IP: net.ParseIP(srcIP), Port: 44000}, craftPacket(t, body), Info{})
}

// TestHandlePacketBroadcastUpsertsAgent 广播报文按协议落库：payload 带 IP
// 优先、缺省回填来源地址；agent_id 缺省回填 hostname；两者皆空直接丢弃。
func TestHandlePacketBroadcastUpsertsAgent(t *testing.T) {
	st := store.New()
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{
		AgentID: "a-1", Hostname: "h1", IP: "10.0.0.5",
		OS: "openEuler", Arch: "x86_64", Version: "1.2.3",
	})
	a, ok := st.GetAgent("a-1")
	if !ok {
		t.Fatal("广播后应生成待接入记录")
	}
	if !a.Discovered || a.Approval != "pending" {
		t.Fatalf("新发现主机应为 Discovered+pending，实际 Discovered=%v Approval=%q", a.Discovered, a.Approval)
	}
	if a.IP != "10.0.0.5" {
		t.Fatalf("payload 自带 IP 应优先，实际 %q", a.IP)
	}

	// 第二次广播不带 IP：回填来源地址并刷新记录
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{AgentID: "a-1", Hostname: "h1"})
	if a, _ = st.GetAgent("a-1"); a.IP != "192.168.1.9" {
		t.Fatalf("缺省 IP 应回填来源地址，实际 %q", a.IP)
	}

	// agent_id 缺省回填 hostname
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{Hostname: "h2"})
	if _, ok := st.GetAgent("h2"); !ok {
		t.Fatal("agent_id 缺省时应以 hostname 作为标识")
	}

	// agent_id 与 hostname 皆空：丢弃
	before := len(st.ListAgents())
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{IP: "1.2.3.4"})
	if after := len(st.ListAgents()); after != before {
		t.Fatalf("无标识广播应丢弃，记录数 %d -> %d", before, after)
	}
}

// TestHandlePacketRejectsMalformedPackets 畸形报文必须全部静默丢弃：
// 短包、坏魔数、长度为 0、长度越界、非 JSON body 均不得建记录。
func TestHandlePacketRejectsMalformedPackets(t *testing.T) {
	st := store.New()
	src := &net.UDPAddr{IP: net.ParseIP("192.168.1.9"), Port: 44000}
	bad := [][]byte{
		nil,
		[]byte("CTC"),
		[]byte("XXXX\x00\x04abcd"), // 坏魔数（内容即便合法也不得处理）
		append([]byte("CTC1\x00\x00"), []byte("abcd")...), // 长度 0
		append([]byte("CTC1\x27\x10"), []byte("abcd")...), // 长度 10000 越界
	}
	for i, pkt := range bad {
		handlePacket(nil, st, src, pkt, Info{})
		if n := len(st.ListAgents()); n != 0 {
			t.Fatalf("畸形报文 #%d 不应建记录，已有 %d 条", i, n)
		}
	}
	// 魔数合法但 body 非 JSON
	handlePacket(nil, st, src, craftPacket(t, []byte("not-json")), Info{})
	if n := len(st.ListAgents()); n != 0 {
		t.Fatalf("非 JSON body 不应建记录，已有 %d 条", n)
	}
}

// TestScanReqRepliesWithServerInfo scan_req 应回 scan_resp（port/server_id/
// server_name）——agent 靠它扫描服务端并据此发起握手。
func TestScanReqRepliesWithServerInfo(t *testing.T) {
	st := store.New()
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.Close()

	pkt := craftPacket(t, []byte(`{"type":"scan_req"}`))
	handlePacket(serverConn, st, clientConn.LocalAddr().(*net.UDPAddr), pkt,
		Info{ServerID: "sid-1", ServerName: "srv-x", Port: 9443})

	if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, _, err := clientConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("应收到 scan_resp: %v", err)
	}
	reply := buf[:n]
	if len(reply) < 6 || string(reply[:4]) != discoverMagic {
		t.Fatalf("应答应带协议魔数，实际 %q", reply)
	}
	bodyLen := int(binary.BigEndian.Uint16(reply[4:6]))
	if bodyLen <= 0 || 6+bodyLen > len(reply) {
		t.Fatalf("应答长度字段非法: %d (包长 %d)", bodyLen, len(reply))
	}
	var resp struct {
		Type       string `json:"type"`
		Port       int    `json:"port"`
		ServerID   string `json:"server_id"`
		ServerName string `json:"server_name"`
	}
	if err := json.Unmarshal(reply[6:6+bodyLen], &resp); err != nil {
		t.Fatalf("应答 body 应为 JSON: %v", err)
	}
	if resp.Type != "scan_resp" || resp.Port != 9443 || resp.ServerID != "sid-1" || resp.ServerName != "srv-x" {
		t.Fatalf("scan_resp 内容不符: %+v", resp)
	}
}

// TestPruneAndTombstoneGuards 剪枝只清「未决策」的 pending 预记录；
// 已批准的保留；黑名单（管理员删除）主机不得借广播复活。
func TestPruneAndTombstoneGuards(t *testing.T) {
	st := store.New()
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{AgentID: "a-pend", Hostname: "hp"})
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{AgentID: "a-appr", Hostname: "ha"})
	st.SetApproval("a-appr", "approved", "")

	// timeout=0：所有 LastSeen 均早于 cutoff，pending 应被清、approved 保留
	st.PruneDiscovered(0)
	if _, ok := st.GetAgent("a-pend"); ok {
		t.Fatal("pending 且过期的发现记录应被剪枝")
	}
	if _, ok := st.GetAgent("a-appr"); !ok {
		t.Fatal("已批准主机不得随广播静默被剪掉（批准状态会凭空消失）")
	}

	// 黑名单：删除后再广播不得复活
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{AgentID: "a-del", Hostname: "hd"})
	st.RemoveAgent("a-del")
	broadcast(t, st, "192.168.1.9", &proto.DiscoverPayload{AgentID: "a-del", Hostname: "hd"})
	if _, ok := st.GetAgent("a-del"); ok {
		t.Fatal("黑名单主机不得借广播复活")
	}
}
