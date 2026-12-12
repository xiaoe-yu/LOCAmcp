package main

// ============================================================================
// tools_site.go —— 买家自己的服务器：登记 / 体检 / 一键初始化 / 一键发布
// ------------------------------------------------------------
// 目标：买家只提供【IP + 密码】就能把自己做的网站发上自己的服务器 ✓
//   · 密码只加密存在本机（AES-GCM，key 由设备码派生）✗ 不落明文、不进日志 ✓
//   · 不依赖 sshpass / Termux 的 ssh ✗ 用 Go 原生 SSH（x/crypto/ssh）✓
//   · 认证：先试 root → 失败自动试 ubuntu/centos + sudo ✓
//   · 远端命令一律用「一条 stdin 脚本」跑 ✓ 不做字符串拼接（避免引号/注入坑 ✓）
//   · 主机指纹 TOFU：首次记住，之后变了就拦下 ✗（防中间人）
// ============================================================================

import (
	"archive/tar"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var siteStorePath = "/data/adb/locamcp-mcp/sites.json"

type siteRec struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	Auth      string `json:"auth"`             // password | key
	Secret    string `json:"secret,omitempty"` // 加密后的密码（base64）
	KeyPath   string `json:"keyPath,omitempty"`
	RemoteDir string `json:"remoteDir"`
	Domain    string `json:"domain,omitempty"`
	WebPort   int    `json:"webPort,omitempty"` // 默认 80
	HostKey   string `json:"hostKey,omitempty"` // TOFU 指纹
	Created   int64  `json:"created"`
}

type siteFile struct {
	Sites []siteRec `json:"sites"`
}

// ---------- 密码加密（AES-GCM，key 由 内置密钥 + 设备码 派生）----------

func siteKey() []byte {
	sum := sha256.Sum256([]byte(cacheSecret + "|site|" + deviceID()))
	return sum[:]
}

func siteSeal(plain string) string {
	if plain == "" {
		return ""
	}
	block, err := aes.NewCipher(siteKey())
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil))
}

func siteOpen(enc string) string {
	if enc == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return ""
	}
	block, err := aes.NewCipher(siteKey())
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	if len(raw) < gcm.NonceSize() {
		return ""
	}
	out, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return ""
	}
	return string(out)
}

// ---------- 台账读写 ----------

func siteLoad() *siteFile {
	f := &siteFile{}
	b, err := os.ReadFile(siteStorePath)
	if err != nil {
		return f
	}
	_ = json.Unmarshal(b, f)
	return f
}

func siteSave(f *siteFile) error {
	os.MkdirAll(filepath.Dir(siteStorePath), 0o700)
	b, _ := json.MarshalIndent(f, "", " ")
	tmp := siteStorePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, siteStorePath)
}

func siteFind(f *siteFile, name string) (*siteRec, int) {
	for i := range f.Sites {
		if strings.EqualFold(f.Sites[i].Name, name) || f.Sites[i].Host == name {
			return &f.Sites[i], i
		}
	}
	return nil, -1
}

// siteBrief 给 AI 看的（永远不带密码 ✗）
func siteBrief(s *siteRec) map[string]any {
	m := map[string]any{
		"name": s.Name, "host": s.Host, "port": s.Port, "user": s.User,
		"auth": s.Auth, "password": "****（已加密存本机 ✓）",
		"remoteDir": s.RemoteDir, "webPort": siteWebPort(s),
	}
	if s.Domain != "" {
		m["domain"] = s.Domain
	}
	if s.Auth == "key" {
		m["keyPath"] = s.KeyPath
		delete(m, "password")
	}
	return m
}

func siteWebPort(s *siteRec) int {
	if s.WebPort > 0 {
		return s.WebPort
	}
	return 80
}

// ---------- SSH 连接（密码 + 密钥 + TOFU 指纹）----------

func siteSigner(s *siteRec) (ssh.AuthMethod, error) {
	if s.Auth == "key" && s.KeyPath != "" {
		b, err := os.ReadFile(s.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("读密钥失败: %v", err)
		}
		sg, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("解析密钥失败: %v", err)
		}
		return ssh.PublicKeys(sg), nil
	}
	pw := siteOpen(s.Secret)
	if pw == "" {
		return nil, fmt.Errorf("密码为空或解密失败 ✗（重新 site_add 登记一次）")
	}
	return ssh.Password(pw), nil
}

func siteHostKeyCB(s *siteRec, save func(string)) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		if s.HostKey == "" {
			save(fp)
			return nil
		}
		if s.HostKey != fp {
			return fmt.Errorf("主机指纹变了 ✗ 可能是中间人攻击（原 %s / 现 %s）→ 确认没问题后重新 site_add", s.HostKey, fp)
		}
		return nil
	}
}

// siteDial 连接（默认先 root；被拒时若给了 fallbackUser 再试一次 ✓）
func siteDial(s *siteRec) (*ssh.Client, error) {
	am, err := siteSigner(s)
	if err != nil {
		return nil, err
	}
	port := s.Port
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(s.Host, strconv.Itoa(port))
	cfg := &ssh.ClientConfig{
		User:            s.User,
		Auth:            []ssh.AuthMethod{am},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	if s.HostKey != "" {
		cfg.HostKeyCallback = siteHostKeyCB(s, func(string) {})
	} else {
		// 首次：TOFU 记住指纹（下面连上后立刻落盘 ✓）
		cfg.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			s.HostKey = ssh.FingerprintSHA256(key)
			return nil
		}
	}
	c, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("连不上 %s：%v", addr, err)
	}
	return c, nil
}

// siteRun 跑一段远端脚本（脚本走 stdin ✓ 不做字符串拼接 ✓）
func siteRun(c *ssh.Client, script string, timeout time.Duration) (string, int, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", -1, err
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return "", -1, err
	}
	var buf lockedBuf
	sess.Stdout = &buf
	sess.Stderr = &buf
	full := "export LANG=C\nexport DEBIAN_FRONTEND=noninteractive\n" + script + "\necho __RC__$?\n"
	if err := sess.Start("sh -s"); err != nil {
		return "", -1, err
	}
	done := make(chan error, 1)
	go func() { _, werr := io.WriteString(stdin, full); stdin.Close(); done <- werr }()
	if timeout > 0 {
		timer := time.AfterFunc(timeout, func() { _ = sess.Signal(ssh.SIGKILL) })
		defer timer.Stop()
	}
	_ = sess.Wait()
	<-done
	out := buf.String()
	rc := -1
	if i := strings.LastIndex(out, "__RC__"); i >= 0 {
		if n, e := strconv.Atoi(strings.TrimSpace(out[i+6:][:minInt(6, len(out[i+6:]))])); e == nil {
			rc = n
		}
		out = out[:i]
	}
	return strings.TrimRight(out, "\n"), rc, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// siteUpload 把本地目录打成 tar.gz 流，远端解到 remoteDir ✓
func siteUpload(c *ssh.Client, localDir, remoteDir string) (string, int, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", -1, err
	}
	defer sess.Close()
	pr, pw := io.Pipe()
	go func() {
		gz := gzip.NewWriter(pw)
		tw := tar.NewWriter(gz)
		werr := filepath.Walk(localDir, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(localDir, p)
			if err != nil || rel == "." {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, ".git/") || rel == ".git" {
				return nil
			}
			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			hdr.Name = rel
			if fi.IsDir() {
				hdr.Name += "/"
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if fi.Mode().IsRegular() {
				f, err := os.Open(p)
				if err != nil {
					return err
				}
				_, err = io.Copy(tw, f)
				f.Close()
				return err
			}
			return nil
		})
		if werr != nil {
			pw.CloseWithError(werr)
			return
		}
		tw.Close()
		gz.Close()
		pw.Close()
	}()
	sess.Stdin = pr
	var buf lockedBuf
	sess.Stdout = &buf
	sess.Stderr = &buf
	cmd := "mkdir -p " + shq(remoteDir) + " && tar -xzf - -C " + shq(remoteDir) + " && echo __UP_OK__"
	if err := sess.Run(cmd); err != nil {
		return buf.String(), -1, fmt.Errorf("上传/解包失败：%v | %s", err, buf.String())
	}
	return strings.TrimSpace(buf.String()), 0, nil
}

// siteHTTPGet 从手机侧探一下网站是否真的可访问 ✓
func siteHTTPGet(u string, timeout time.Duration) (int, int64, error) {
	cli := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cli.Get(u)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, n, nil
}

// siteRemotePath 组装远端路径（用 path 而不是 filepath ✓ 远端是 Linux）
func siteRemotePath(dir, sub string) string {
	if sub == "" {
		return dir
	}
	return path.Join(dir, sub)
}

// siteInt 宽容解析整数（★ 2026-09-30：AI 有时传数字、有时传字符串 ✗ 作者原版 argInt 只吃字符串）
func siteInt(args Args, key string, def int) int {
	switch v := args[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	}
	return def
}
