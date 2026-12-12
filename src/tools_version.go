package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	verUpdateURL = "<替换成你的备用授权链接>?qq_aio_chat_type=2"
	verShareKey  = "c77205415c6b6573d5cb3d5d1695a771"
	verDlURL     = "<替换成你的迅雷链接>?pwd=p83t"
	// ★ 2026-09-25：镜像地址（自己的服务器 ✓ 比第三方页稳 ✓ 由服务器定时同步）
	verURLMirror = "https://your-domain.example/dl/ver.txt"
	msgNewVer    = "发现新版本，请下载最新版后使用"
	msgTooLow    = "版本过低，此版本已停止服务，请更新后使用"
	msgCurVer    = "本模块当前版本："
)

var verCachePath = "/data/adb/locamcp-mcp/version.json"

type verConfig struct {
	Min       string `json:"min"`
	Latest    string `json:"latest"`
	Force     bool   `json:"force"`
	URL       string `json:"url"`
	Notice    string `json:"notice"`
	SHA256    string `json:"sha256"`
	FetchedAt int64  `json:"fetchedAt"`
}

var verState struct {
	sync.Mutex
	cfg     verConfig
	loaded  bool
	blocked bool
	source  string
	lastTry int64
}

func init() {
	reg(&Tool{Name: "version_check", Description: "查看版本状态与更新信息（作者QQ<YOUR_QQ>）", InputSchema: obj(), Handler: toolVersionCheck})
	reg(&Tool{Name: "update_notice", Description: "查看是否有新版本（温和提示，不锁功能）+ 下载地址（作者QQ<YOUR_QQ>）", InputSchema: obj(), Handler: toolUpdateNotice})
	reg(&Tool{Name: "update_fetch", Description: "下载更新包并校验 sha256（取 ver.txt 里的 sha256= ✓）不一致直接删掉 ✗ —— 防「下载地址被改成恶意包」这类供应链攻击 ✓ 参数留空就按 ver.txt 自动下 ✓", InputSchema: obj(
		prop("url", "下载地址（留空=用 ver.txt 里的 ✓）", false),
		prop("path", "保存到哪（默认 Download/原文件名 ✓）", false),
		prop("sha256", "期望哈希（留空=用 ver.txt 里的 ✓）", false),
	), Handler: toolUpdateFetch})
	loadVerCache()
	go func() {
		refreshVerConfig()
		t := time.NewTicker(10 * time.Minute)
		for range t.C {
			refreshVerConfig()
		}
	}()
}

func compareVer(a, b string) int {
	pa := strings.Split(strings.TrimSpace(a), ".")
	pb := strings.Split(strings.TrimSpace(b), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscanf(pa[i], "%d", &x)
		}
		if i < len(pb) {
			fmt.Sscanf(pb[i], "%d", &y)
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

var verHTMLRe = regexp.MustCompile("\"html_content\"\\s*:\\s*(\"(?:\\\\.|[^\"\\\\])*\")")
var verKeyRe = regexp.MustCompile("\"share_key\"\\s*:\\s*\"([^\"]+)\"")
var urlRe = regexp.MustCompile("https?://[^\\s\"'<>（）()]+")
var hrefRe = regexp.MustCompile("href=\"(https?://[^\"]+)\"")

func stripTags(s string) string {
	for _, r := range [][2]string{{"</div>", "\n"}, {"<br/>", "\n"}, {"<br>", "\n"}, {"</p>", "\n"}, {"</span>", ""}, {"<span>", ""}} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	return regexp.MustCompile("<[^>]+>").ReplaceAllString(s, "")
}

func betweenMarkers(s string) string {
	i := strings.Index(s, "【")
	if i < 0 {
		return s
	}
	rest := s[i+len("【"):]
	j := strings.Index(rest, "】")
	if j < 0 {
		return rest
	}
	return rest[:j]
}

// 只在第一个分隔符处切分（保护 URL 里的 :// 和 ?pwd=）
func splitKV(line string) (string, string, bool) {
	for _, sep := range []string{"=", "：", ":"} {
		if i := strings.Index(line, sep); i > 0 {
			// 若本行看起来是 URL 行且分隔符是 ':'，跳过（避免切在 https:// 上）
			if sep == ":" {
				prefix := strings.ToLower(strings.TrimSpace(line[:i]))
				if strings.HasSuffix(prefix, "http") || strings.HasSuffix(prefix, "https") {
					continue
				}
			}
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+len(sep):]), true
		}
	}
	return "", "", false
}

func parseVerText(txt string) *verConfig {
	c := &verConfig{}
	for _, line := range strings.Split(txt, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "【") || strings.HasPrefix(line, "】") {
			continue
		}
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		lk := strings.ToLower(k)
		switch lk {
		case "min", "minversion", "最低版本":
			c.Min = v
		case "latest", "latestversion", "最新版本", "version":
			c.Latest = v
		case "force", "强制":
			c.Force = v == "1" || strings.EqualFold(v, "true") || v == "是" || v == "开"
		case "url", "下载", "download", "下载地址":
			if m := urlRe.FindString(v); m != "" {
				c.URL = m
			} else {
				c.URL = v
			}
		case "sha256", "sha-256", "哈希", "sha256值":
			c.SHA256 = strings.ToLower(strings.TrimSpace(v))
		case "notice", "提示", "公告":
			c.Notice = v
		}
	}
	if strings.TrimSpace(c.Min) == "" {
		c.Min = c.Latest
	}
	return c
}

func fetchVerConfig(timeoutSec int) (*verConfig, error) {
	if timeoutSec <= 0 { timeoutSec = 20 }
	client := newHTTPClient(time.Duration(timeoutSec) * time.Second)
	var body []byte
	var lastErr error
	for i := 0; i < 3; i++ {
		// ★ 2026-09-25：第 1 次先读自己服务器的镜像（稳 ✓ 服务器定时同步 QQ 页）
		u := verUpdateURL
		if i == 0 {
			u = verURLMirror
		}
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 12)")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(400 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		// ★ 2026-09-25：两种格式都认 ✓
		//   ① 自己服务器上的纯文本（min= / 最低版本= … 直接就能解析 ✓ 最可靠 ✓）
		//   ② QQ 分享页那种 html 包裹（share_key + html_content ✓ 兜底）
		st := string(b)
		plain := strings.Contains(st, "min=") || strings.Contains(st, "latest=") || strings.Contains(st, "最低版本") || strings.Contains(st, "最新版本")
		wrapped := strings.Contains(st, verShareKey) && strings.Contains(st, "html_content")
		if resp.StatusCode == 200 && len(b) > 0 && (plain || wrapped) {
			body = b
			lastErr = nil
			break
		}
		lastErr = fmt.Errorf("内容不完整(HTTP %d, %d 字节)", resp.StatusCode, len(b))
	}
	if lastErr != nil {
		return nil, lastErr
	}
	s := string(body)
	// ★ 2026-09-25：纯文本配置（自己服务器上手写的那种 ✓）直接解析 ✓
	if strings.Contains(s, "min=") || strings.Contains(s, "latest=") || strings.Contains(s, "最低版本") || strings.Contains(s, "最新版本") {
		pc := parseVerText(s)
		if strings.TrimSpace(pc.Latest) != "" || strings.TrimSpace(pc.Min) != "" {
			if pc.URL == "" {
				pc.URL = verDlURL
			}
			return pc, nil
		}
	}
	if mk := verKeyRe.FindStringSubmatch(s); len(mk) >= 2 {
		if mk[1] != verShareKey {
			return nil, fmt.Errorf("%s", "授权校验失败")
		}
	}
	mc := verHTMLRe.FindStringSubmatch(s)
	if len(mc) < 2 {
		return nil, fmt.Errorf("%s", "未找到配置内容")
	}
	var html string
	if err := json.Unmarshal([]byte(mc[1]), &html); err != nil {
		return nil, err
	}
	c := parseVerText(betweenMarkers(stripTags(html)))
	// URL 优先从原始 href 里取（防止被 HTML 转义/换行破坏）
	if m := hrefRe.FindStringSubmatch(html); len(m) > 1 {
		c.URL = m[1]
	} else if c.URL == "" {
		if m := urlRe.FindString(html); m != "" {
			c.URL = m
		}
	}
	return c, nil
}

func applyVerConfig(c *verConfig, source string) {
	if c.URL == "" {
		c.URL = verDlURL
	}
	if c.Notice == "" {
		c.Notice = msgNewVer
	}
	blocked := false
	minV := strings.TrimSpace(c.Min)
	latestV := strings.TrimSpace(c.Latest)
	// ★ 防呆：min > latest 明显是写错了 → 忽略 min，别把人全锁死 ✗
	if minV != "" && latestV != "" && compareVer(minV, latestV) > 0 {
		eventsAdd("version", "版本配置疑似写错（min "+minV+" > latest "+latestV+"）→ 已忽略 min")
		minV = ""
	}
	if minV != "" {
		blocked = compareVer(ServerVersion, minV) < 0
	}
	// ★ force=true 且 latest 比当前高 → 也锁 ✓（作者只改 latest 就能强制 ✓）
	if !blocked && c.Force && latestV != "" && compareVer(ServerVersion, latestV) < 0 {
		blocked = true
		eventsAdd("version", "配置要求强制更新到 "+latestV+"，功能已锁定")
	}
	verState.Lock()
	oldLatest := verState.cfg.Latest
	oldMin := verState.cfg.Min
	verState.cfg = *c
	verState.loaded = true
	verState.blocked = blocked
	verState.source = source
	verState.Unlock()
	if oldLatest != c.Latest || oldMin != c.Min {
		eventsAdd("version", "版本配置更新：当前 "+ServerVersion+"，最新 "+c.Latest+"，最低要求 "+c.Min)
	}
	if blocked {
		eventsAdd("version", "当前版本低于最低要求，功能已锁定，请更新模块")
	}
	os.MkdirAll("/data/adb/locamcp-mcp", 0o700)
	if b, err := json.Marshal(c); err == nil {
		os.WriteFile(verCachePath, b, 0o600)
	}
}

func refreshVerConfig() {
	c, err := fetchVerConfig(20)
	if err != nil || c == nil {
		return
	}
	c.FetchedAt = time.Now().Unix()
	applyVerConfig(c, "远程")
}

func loadVerCache() {
	b, err := os.ReadFile(verCachePath)
	if err != nil {
		return
	}
	var c verConfig
	if json.Unmarshal(b, &c) != nil {
		return
	}
	applyVerConfig(&c, "缓存")
}

func versionGate() (string, bool) {
	verState.Lock()
	defer verState.Unlock()
	if !verState.blocked {
		return "", false
	}
	c := verState.cfg
	return msgTooLow + "\n" +
		msgCurVer + ServerVersion + "\n" +
		"最低要求：" + c.Min + "\n" +
		"最新版本：" + c.Latest + "\n" +
		c.Notice + "\n" +
		"下载地址：" + c.URL + "\n" +
		"作者QQ：<YOUR_QQ>", true
}

func softUpdateAvailable() (bool, verConfig) {
	verState.Lock()
	defer verState.Unlock()
	c := verState.cfg
	if verState.blocked || strings.TrimSpace(c.Latest) == "" {
		return false, c
	}
	return compareVer(ServerVersion, c.Latest) < 0, c
}

func serverInstructions() string {
	base := "这是一个运行在 Android 上的 MCP 服务，用于让 AI 管理你的手机。请先调用 tools/list 查看可用能力。作者QQ：<YOUR_QQ>"
	if !tcReady() {
		base += "\n【首次使用·重要】工具链还没装好：先调用 toolchain_init 一键安装（约 2~5 分钟 163MB），并告诉用户「正在自动安装，你不用操作」。装完用 toolchain_status 汇报结果。"
	} else {
		base += "\n【环境】工具链已就绪，apktool/jadx/aapt2/apk_build 等高级工具可直接用。"
	}
	base += "\n【重要】当用户调用的功能需要会员且未激活/等级不足时，请务必把会员方案与购买方式明确告知用户（可用 membership_info 获取方案）；用户给出卡密后调用 card_auth 激活。"
	if ok, c := softUpdateAvailable(); ok {
		base += "\n【版本提示】发现新版本 " + c.Latest + "（当前 " + ServerVersion + "），建议更新后使用。下载地址：" + c.URL + "\u3000作者QQ：<YOUR_QQ>"
	}
	return base
}

func verSummary() string {
	verState.Lock()
	defer verState.Unlock()
	c := verState.cfg
	latest := c.Latest
	if latest == "" {
		latest = "未设置"
	}
	minV := c.Min
	if minV == "" {
		minV = "无（不强制）"
	}
	notice := c.Notice
	if notice == "" {
		notice = "无"
	}
	status := "正常"
	if verState.blocked {
		status = "已锁死（需更新）"
	} else if c.Latest != "" && compareVer(ServerVersion, c.Latest) < 0 {
		status = "有新版本（可正常使用）"
	}
	return fmt.Sprintf("当前版本：%s\n最新版本：%s\n最低支持版本：%s\n状态：%s\n公告：%s\n下载地址：%s\n配置来源：%s\n作者QQ：<YOUR_QQ>",
		ServerVersion, latest, minV, status, notice, c.URL, verState.source)
}

func toolVersionCheck(Args) (string, bool) {
	verState.Lock()
	c := verState.cfg
	blocked := verState.blocked
	src := verState.source
	verState.Unlock()
	return jsonString(map[string]any{
		"current":      ServerVersion,
		"min":          c.Min,
		"latest":       c.Latest,
		"blocked":      blocked,
		"url":          c.URL,
		"notice":       c.Notice,
		"configSource": src,
		"authorQQ":     "<YOUR_QQ>",
		"summary":      verSummary(),
	}), false
}

func toolUpdateNotice(Args) (string, bool) {
	ok, c := softUpdateAvailable()
	verState.Lock()
	blocked := verState.blocked
	verState.Unlock()
	return jsonString(map[string]any{
		"current":         ServerVersion,
		"latest":          c.Latest,
		"min":             c.Min,
		"updateAvailable": ok,
		"blocked":         blocked,
		"url":             c.URL,
		"notice":          c.Notice,
		"authorQQ":        "<YOUR_QQ>",
		"summary":         verSummary(),
	}), false
}

var verTTL = func() int64 {
	if v := strings.TrimSpace(os.Getenv("MYMCP_VER_TTL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 {
			return int64(n)
		}
	}
	return 20
}()

// ensureFreshVersion 每次调用前检测（超过 TTL 就同步刷新一次）
func ensureFreshVersion() {
	verState.Lock()
	stale := time.Now().Unix()-verState.lastTry > verTTL
	if stale {
		verState.lastTry = time.Now().Unix()
	}
	verState.Unlock()
	if !stale {
		return
	}
	if c, err := fetchVerConfig(6); err == nil && c != nil {
		c.FetchedAt = time.Now().Unix()
		applyVerConfig(c, "远程")
	}
}

func init() {
	reg(&Tool{Name: "update_refresh", Description: "立即刷新版本配置（作者QQ<YOUR_QQ>）", InputSchema: obj(), Handler: toolUpdateRefresh})
}

func toolUpdateRefresh(Args) (string, bool) {
	c, err := fetchVerConfig(15)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "刷新失败: " + err.Error(), "authorQQ": "<YOUR_QQ>"}), false
	}
	c.FetchedAt = time.Now().Unix()
	applyVerConfig(c, "远程")
	verState.Lock()
	verState.lastTry = time.Now().Unix()
	blocked := verState.blocked
	verState.Unlock()
	ok, cc := softUpdateAvailable()
	return jsonString(map[string]any{
		"ok": true, "blocked": blocked, "updateAvailable": ok,
		"latest": cc.Latest, "min": cc.Min, "url": cc.URL,
		"authorQQ": "<YOUR_QQ>", "summary": verSummary(),
	}), false
}

// ── 更新包完整性校验（2026-10-03 新增）────────────────────────────
// ── 更新包完整性校验（2026-10-03 新增）────────────────────────────
// update_fetch：按 ver.txt 的 url + sha256 下载更新包；哈希不一致 → 立刻删掉并报错 ✗
// 目的：把「下载地址被改成恶意 APK」这条供应链攻击堵在客户端 ✗
// ★ 注意返回的 bool 是 isError：成功=false ✓ 出错/被篡改=true（界面才会标红 ✗）
func toolUpdateFetch(args Args) (string, bool) {
	u := strings.TrimSpace(argString(args, "url"))
	exp := strings.ToLower(strings.TrimSpace(argString(args, "sha256")))
	if u == "" || exp == "" {
		ensureFreshVersion()
		verState.Lock()
		if u == "" { u = verState.cfg.URL }
		if exp == "" { exp = strings.ToLower(verState.cfg.SHA256) }
		verState.Unlock()
	}
	if u == "" { return "✗ 没有下载地址（ver.txt 里 url= 为空，也没给 url 参数）", true }
	if exp == "" { return "✗ ver.txt 里没有 sha256（老配置）→ 为安全起见不发不校验的包。让作者用 locamcp-publish 重新发布一次 ✓", true }
	dst := strings.TrimSpace(argString(args, "path"))
	if dst == "" {
		nm := u[strings.LastIndex(u, "/")+1:]
		if nm == "" { nm = "update.bin" }
		dst = "/storage/emulated/0/Download/" + nm
	}
	part := dst + ".part"
	cli := &http.Client{Timeout: 25 * time.Minute}
	resp, err := cli.Get(u)
	if err != nil { return fmt.Sprintf("✗ 下载失败：%v", err), true }
	defer resp.Body.Close()
	if resp.StatusCode != 200 { return fmt.Sprintf("✗ 下载失败：HTTP %d", resp.StatusCode), true }
	f, err := os.Create(part)
	if err != nil { return fmt.Sprintf("✗ 写文件失败：%v", err), true }
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	f.Close()
	if err != nil { os.Remove(part); return fmt.Sprintf("✗ 下载中断：%v（已删掉半截文件 ✓）", err), true }
	got := hex.EncodeToString(h.Sum(nil))
	if got != exp {
		os.Remove(part)
		return fmt.Sprintf("✗✗ 哈希不一致，已删除，别装 ✗\n  期望: %s\n  实际: %s\n  来源: %s\n  大小: %d 字节\n  说明: 这个包和 ver.txt 登记的不是同一个 ✗ 可能被人换了下载地址 ✗ 立刻联系作者 ✓", exp, got, u, n), true
	}
	os.Rename(part, dst)
	return fmt.Sprintf("✓ 更新包已下载并通过校验 ✓\n  文件: %s\n  大小: %d 字节\n  sha256: %s\n  （可以装了 ✓ 装完记得核对版本号 ✓）", dst, n, got), false
}
