package main

// mitm_ca_go.go —— 用 Go 自己生成 CA 证书（2026-09-25 改）
// ★ 为什么不用 openssl ✗：Termux 仓库里的 openssl-tool 3.6.3 和它的 libcrypto
//   符号对不上 ✗（实测缺 EVP_SKEYMGMT_free ✗）→ 干脆自己生成 ✓ 少一个依赖 ✓

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func mitmGenCA(dir string) (bool, string) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, "建目录失败: " + err.Error()
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return false, "生成私钥失败: " + err.Error()
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return false, "生成序列号失败: " + err.Error()
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "LOCAmcp", Organization: []string{"LOCAmcp"}},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return false, "签证书失败: " + err.Error()
	}
	certPath := filepath.Join(dir, "ca.pem")
	keyPath := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return false, "写 ca.pem 失败: " + err.Error()
	}
	kbytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(keyPath, kbytes, 0o600); err != nil {
		return false, "写 ca.key 失败: " + err.Error()
	}
	return true, "ca.pem + ca.key 已生成（Go 直出 ✓ 不依赖 openssl ✓）"
}
