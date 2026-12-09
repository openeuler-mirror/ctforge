package tlscfg

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// readCert 解析落盘证书，供断言其内容
func readCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s 应为 PEM 编码", path)
	}
	crt, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

// TestEnsureCertGeneratesAndReloadsStable 首次启动生成自签证书并落盘；
// 再次调用必须原样读回同一指纹——指纹是 agent 端 pinning 的锚点
// （server_fingerprint 固定校验），静默重新生成等于全体 agent 的
// 固定信任全部失效。
func TestEnsureCertGeneratesAndReloadsStable(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	cfg, fp1, err := EnsureCert(certPath, keyPath, []string{"localhost", "127.0.0.1", "::1"})
	if err != nil {
		t.Fatalf("首次生成: %v", err)
	}
	if cfg == nil || len(cfg.Certificates) == 0 {
		t.Fatal("应返回带证书的 tls.Config")
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("最低 TLS 版本应为 1.2，实际 %x", cfg.MinVersion)
	}
	if len(fp1) != 64 {
		t.Fatalf("指纹应为 SHA-256 hex（64 字符），实际 %q", fp1)
	}
	if fi, err := os.Stat(certPath); err != nil || fi.Mode().Perm() != 0644 {
		t.Fatalf("证书应 0644 落盘: %v", err)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("私钥应 0600 落盘: %v", err)
	}

	// 证书内容：ECDSA P-256、CN、SAN、10 年有效期
	crt := readCert(t, certPath)
	if crt.Subject.CommonName != "ctforge-server" {
		t.Fatalf("CN 应为 ctforge-server，实际 %q", crt.Subject.CommonName)
	}
	pub, ok := crt.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("应为 ECDSA P-256，实际 %T", crt.PublicKey)
	}
	if crt.NotAfter.Before(time.Now().AddDate(9, 0, 0)) {
		t.Fatalf("证书有效期应约 10 年，实际到期 %v", crt.NotAfter)
	}
	if len(crt.DNSNames) != 1 || crt.DNSNames[0] != "localhost" {
		t.Fatalf("SAN DNS 应含 localhost，实际 %v", crt.DNSNames)
	}
	if !crt.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) || !crt.IPAddresses[1].Equal(net.ParseIP("::1")) {
		t.Fatalf("SAN IP 应含 127.0.0.1 与 ::1，实际 %v", crt.IPAddresses)
	}

	// 重载稳定：同一对文件必须读回同一指纹
	_, fp2, err := EnsureCert(certPath, keyPath, []string{"localhost"})
	if err != nil {
		t.Fatalf("重载: %v", err)
	}
	if fp2 != fp1 {
		t.Fatalf("重载必须得到同一指纹（agent pinning 锚点）: %q vs %q", fp1, fp2)
	}
}

// TestEnsureCertRegeneratesWhenKeyMissing 证书在而私钥丢失（恢复备份漏了
// key/被误删）时必须整套重新生成：新私钥配旧证书无法配对，靠自愈重生
// 恢复服务可用，代价是指纹变化（可观测、可重新下发）。
func TestEnsureCertRegeneratesWhenKeyMissing(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")

	_, fp1, err := EnsureCert(certPath, keyPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	cfg, fp2, err := EnsureCert(certPath, keyPath, nil)
	if err != nil {
		t.Fatalf("私钥缺失应自愈重生: %v", err)
	}
	if cfg == nil {
		t.Fatal("重生后应返回可用 tls.Config")
	}
	if fp2 == fp1 {
		t.Fatal("私钥缺失应整套重生（指纹应变化），不得沿用旧证书")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("私钥应回写: %v", err)
	}
}

// TestFingerprintFromPEMFile 指纹 = 证书 DER 字节的 SHA-256 hex——agent
// 端按同一算法校验，此定义是对外契约；非 PEM 文件必须报错。
func TestFingerprintFromPEMFile(t *testing.T) {
	dir := t.TempDir()
	der := []byte("fake-der-bytes")
	path := filepath.Join(dir, "x.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		t.Fatal(err)
	}
	fp, err := FingerprintFromPEMFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(der)
	if fp != hex.EncodeToString(want[:]) {
		t.Fatalf("指纹应为 sha256(DER) 的 hex: %q != %q", fp, hex.EncodeToString(want[:]))
	}

	bad := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(bad, []byte("not a pem file"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := FingerprintFromPEMFile(bad); err == nil {
		t.Fatal("非 PEM 文件应报错")
	}
}
