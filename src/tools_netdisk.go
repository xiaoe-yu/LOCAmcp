package main

// ============================================================================
// tools_netdisk.go —— 买家"没有服务器"也能上线（传到作者网盘）
// ------------------------------------------------------------
// 体验：AI 说一句「帮我把这个网页放到网盘上」→ 自动带当前卡密 → 返回网址 ✓
//   · 身份 = 当前激活的卡密（licState.card）✗ 买家不用填任何东西 ✓
//   · 走模块自带的 newHTTPClient（带公共 DNS 兜底 ✓ 开 VPN/Clash 也能传 ✓）
//   · 纯静态（服务端白名单后缀 + 配额：荣耀 10MB / 钻石 5MB ✓）
//   · 隐藏文件（.git 等）自动跳过 ✓ 改完再调一次即覆盖 ✓
// ============================================================================

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ★ 网盘地址不写明文 ✗ 和别的字符串一样走加密 ✓（否则整包混淆等于白做 ✓）
var netdiskBase = "https://your-domain.example/u/api"

func init() {
	reg(&Tool{Name: "web_put", Description: "★ 把本地网站目录传到作者网盘（买家没有服务器时用 ✓ 自动带当前卡密、零配置）；返回一个网盘网址 ✓", InputSchema: obj(
		prop("dir", "本地网站目录（含 index.html ✓）", true), prop("php", "要开启 PHP 吗（默认不要 ✓ 纯静态更安全；开了才能传 .php）", false),
	), Handler: toolWebPut})

	reg(&Tool{Name: "web_put_info", Description: "查网盘用量 / 配额 / 网址（按当前卡密 ✓）", InputSchema: obj(), Handler: toolWebPutInfo})
}

func netdiskAuth() (string, string, string) {
	licState.Lock()
	card, active := licState.card, licState.active
	licState.Unlock()
	if !active || card == "" {
		return "", "", "当前没有有效卡密 ✗ 先激活卡密（卡片上的卡密就是网盘身份 ✓）"
	}
	return licHashOf(card), deviceCode(), ""   // ★ 2026-09-30 修：卡密可能是 sha256: 形式 ✗ 统一归一化成无盐 hex（服务端按 hash 字段匹配 ✓）
}

func netdiskPost(path, extra string, body []byte, timeout time.Duration) (int, []byte, error) {
	card, dev, errMsg := netdiskAuth()
	if errMsg != "" {
		return 0, []byte(errMsg), fmt.Errorf("%s", errMsg)
	}
	u := netdiskBase + path + "?card=" + url.QueryEscape(card) + "&dev=" + url.QueryEscape(dev) + extra
	cli := newHTTPClient(timeout)
	var req *http.Request
	var err error
	if body == nil {
		req, err = http.NewRequest("GET", u, nil)
	} else {
		req, err = http.NewRequest("POST", u, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/x-tar")
	}
	if err != nil {
		return 0, nil, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, nil
}

func toolWebPut(args Args) (string, bool) {
	dir := strings.TrimSpace(argString(args, "dir"))
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "目录不存在：" + dir}), true
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	n := 0
	werr := filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, ".") || strings.Contains(rel, "/.") {
			return nil // 隐藏文件（.git/.env 等）不上传 ✓
		}
		hdr, herr := tar.FileInfoHeader(fi, "")
		if herr != nil {
			return herr
		}
		hdr.Name = rel
		if fi.IsDir() {
			hdr.Name += "/"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			f, oerr := os.Open(p)
			if oerr != nil {
				return oerr
			}
			_, cerr := io.Copy(tw, f)
			f.Close()
			n++
			return cerr
		}
		return nil
	})
	if werr != nil {
		return jsonString(map[string]any{"ok": false, "error": "打包失败：" + werr.Error()}), true
	}
	tw.Close()
	gz.Close()
	if n == 0 {
		return jsonString(map[string]any{"ok": false, "error": "目录里没有可上传的文件 ✗"}), true
	}
	// ★ 2026-10-24：name=子目录隔离（/u/<short>/<name>/）、confirm=1 确认覆盖
	//   用户实测：整目录覆盖且不可回滚 ✗ 随手传个别的目录就把正式站顶掉了 ✓
	extra := phpQuery(args)
	if nm := strings.TrimSpace(argString(args, "name")); nm != "" {
		extra += "&name=" + url.QueryEscape(nm)
	}
	if argBool(args, "confirm", false) {
		extra += "&confirm=1"
	}
	code, b, err := netdiskPost("/put", extra, buf.Bytes(), 3*time.Minute)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "上传失败：" + err.Error()}), true
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		m = map[string]any{"raw": string(b)}
	}
	if code != 200 {
		m["ok"] = false
		m["HTTP"] = code
		return jsonString(m), true
	}
	m["提示"] = "用 web_preview 打开这个网址就能看到你的站点 ✓ 以后改完再调一次 web_put 就会覆盖更新 ✓"
	m["打包文件数"] = n
	m["压缩后字节"] = buf.Len()
	return jsonString(m), false
}

func toolWebPutInfo(args Args) (string, bool) {
	code, b, err := netdiskPost("/info", "", nil, 20*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return jsonString(map[string]any{"ok": false, "raw": string(b), "HTTP": code}), true
	}
	if used, ok := m["used"].(float64); ok {
		if q, ok2 := m["quota"].(float64); ok2 && q > 0 {
			m["用量"] = fmt.Sprintf("%.1f KB / %.1f MB（%.0f%%）", used/1024, q/1048576, used/q*100)
		}
	}
	return jsonString(m), false
}

// phpQuery ★ 2026-09-30：买家显式要 PHP 才带 &php=1（默认纯静态更安全 ✓）
func phpQuery(args Args) string {
	if argBool(args, "php", false) {
		return "&php=1"
	}
	return ""
}
