package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

var reportCfgPath = "/data/adb/locamcp-mcp/report.json"

func init() {
	reg(&Tool{Name: "card_gen", Description: "批量生成卡密 + 可直接粘贴进收藏的文本（含等级/到期）", InputSchema: obj(
		prop("count", "生成数量，默认10，上限500", false),
		prop("level", "diamond|glory|bronze，默认diamond", false),
		prop("expire", "到期：永久 或 2026-12-31，默认永久", false),
		prop("length", "卡密长度，默认12", false),
		prop("prefix", "卡密前缀，可选", false),
		prop("bind", "绑定设备：auto=绑本机 / 留空=不绑 / 或填买家的设备码（如 A3K9-2F7Q）", false),
	), Handler: toolCardGen})
	reg(&Tool{Name: "card_check", Description: "校验卡密是否有效（不激活、不改变本机状态）", InputSchema: obj(
		prop("card", "卡密", true),
	), Handler: toolCardCheck})
	reg(&Tool{Name: "usage_stats", Description: "本机使用统计（调用次数、Top工具、按天分布、激活信息）", InputSchema: obj(
		prop("days", "统计最近几天，默认7", false),
	), Handler: toolUsageStats})
	reg(&Tool{Name: "report_config", Description: "配置可选上报（接你自己的服务器用，默认关闭）", InputSchema: obj(
		prop("url", "上报地址(空=关闭)", false),
		prop("token", "可选鉴权头", false),
		prop("enable", "是否启用 true/false", false),
	), Handler: toolReportConfig})
	reg(&Tool{Name: "report_send", Description: "立即上报一次（卡密/设备只上报哈希，默认不包含明文）", InputSchema: obj(), Handler: toolReportSend})
}

// ---------------- 卡密生成 ----------------
var genCharset = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // 去掉易混字符

func randCard(n int, prefix string) string {
	var sb strings.Builder
	sb.WriteString(prefix)
	for i := 0; i < n; i++ {
		idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(genCharset))))
		sb.WriteByte(genCharset[idx.Int64()])
	}
	return sb.String()
}

func toolCardGen(args Args) (string, bool) {
	count := argInt(args, "count", 10)
	if count <= 0 || count > 500 {
		count = 10
	}
	level := strings.ToLower(argString(args, "level"))
	if level == "" {
		level = "diamond"
	}
	switch level {
	case "diamond", "glory", "bronze", "荣耀", "钻石", "青铜":
	default:
		return jsonString(map[string]any{"error": "level 必须是 diamond|glory|bronze"}), true
	}
	expire := argString(args, "expire")
	if expire == "" {
		expire = "永久"
	}
	length := argInt(args, "length", 12)
	if length < 6 || length > 32 {
		length = 12
	}
	prefix := argString(args, "prefix")

	// 设备绑定：auto/本机=绑本机；填具体设备码=绑那台；留空=不绑（老卡照旧可用）
	bind := strings.TrimSpace(argString(args, "bind"))
	bindAuto := false
	if strings.EqualFold(bind, "auto") || bind == "本机" {
		bind = deviceCode()
		bindAuto = true
	}
	bindNorm := normalizeDevice(bind)

	// 生成卡密
	cards := []string{}
	seen := map[string]bool{}
	for len(cards) < count {
		c := randCard(length, prefix)
		if !seen[c] {
			seen[c] = true
			cards = append(cards, c)
		}
	}

	// 等级块名
	blockName := "【钻石卡密】"
	if level == "glory" || level == "荣耀" {
		blockName = "【荣耀卡密】"
	} else if level == "bronze" || level == "青铜" {
		blockName = "【青铜卡密】"
	}

	// 一行卡密（绑设备就写成 卡密@设备码）
	token := func(c string) string {
		if bindNorm == "" {
			return c
		}
		return c + "@" + prettyDev(bindNorm)
	}

	// 可直接粘进收藏的文本
	var paste strings.Builder
	joined := make([]string, 0, len(cards))
	for _, c := range cards {
		joined = append(joined, token(c))
	}
	paste.WriteString(blockName + strings.Join(joined, ",") + blockName + "\n")
	for _, c := range cards {
		paste.WriteString(token(c) + "=" + expire + "\n")
	}

	// 存档
	dir := filepath.Join(workDir(), "cards")
	os.MkdirAll(dir, 0o755)
	ts := time.Now().Format("2006-01-02 15:04:05")
	csvPath := filepath.Join(dir, fmt.Sprintf("cards_%s_%d.csv", level, time.Now().Unix()))
	var csv strings.Builder
	csv.WriteString("card,level,expire,boundDevice,createdAt\n")
	for _, c := range cards {
		csv.WriteString(fmt.Sprintf("%s,%s,%s,%s,%s\n", c, level, expire, prettyDev(bindNorm), ts))
	}
	os.WriteFile(csvPath, []byte(csv.String()), 0o644)

	keysPath := filepath.Join(dir, fmt.Sprintf("keys_%s_%d.txt", level, time.Now().Unix()))
	var kt strings.Builder
	for _, c := range cards {
		kt.WriteString(token(c) + "\n")
	}
	os.WriteFile(keysPath, []byte(kt.String()), 0o644)

	tip := "把 pasteText 贴进卡密收藏里即可生效（贴到【】之间）"
	if bindNorm != "" {
		tip = "已绑定设备 " + prettyDev(bindNorm) + "：这些卡只能在该设备激活（换机请重新生成）"
	}

	return jsonString(map[string]any{
		"ok": true, "count": len(cards), "level": level, "expire": expire,
		"cards": cards, "pasteText": paste.String(), "csv": csvPath,
		"keysTxt": keysPath, "bind": prettyDev(bindNorm), "bindIsThisDevice": bindAuto,
		"tip": tip,
	}), false
}

// ---------------- 卡密校验（不激活） ----------------
func toolCardCheck(args Args) (string, bool) {
	card := strings.TrimSpace(argString(args, "card"))
	if card == "" {
		return jsonString(map[string]any{"error": "缺少 card"}), true
	}
	body, err := fetchLicense()
	if err != nil {
		return jsonString(map[string]any{"error": "无法获取授权配置：" + err.Error()}), true
	}
	d, perr := parseLicense(body)
	if perr != nil {
		return jsonString(map[string]any{"error": perr.Error()}), true
	}
	res := map[string]any{"card": card, "switchOn": d.switchOn, "totalCards": len(d.keylist)}
	if !d.switchOn {
		res["valid"] = false
		res["reason"] = "脚本开关为关（已停用）"
		return jsonString(res), false
	}
	if _, okC := matchCard(d, card); !okC {
		res["valid"] = false
		res["reason"] = "卡密不存在或已被移除（= 已封禁）"
		return jsonString(res), false
	}
	res["valid"] = true
	res["level"] = d.levels[card]
	res["levelName"] = levelName(d.levels[card])
	exp := d.expire[card]
	if exp == "" {
		exp = "永久"
	}
	res["expire"] = exp
	ep := parseExpiry(exp)
	if ep > 0 && time.Now().Unix() > ep {
		res["valid"] = false
		res["reason"] = "已过期"
	}
	return jsonString(res), false
}

// ---------------- 使用统计 ----------------
func toolUsageStats(args Args) (string, bool) {
	days := argInt(args, "days", 7)
	if days <= 0 || days > 90 {
		days = 7
	}
	data, err := os.ReadFile(usageLogPath)
	if err != nil {
		return jsonString(map[string]any{"total": 0, "note": "暂无使用日志"}), false
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	total := 0
	toolCount := map[string]int{}
	dayCount := map[string]int{}
	first, last := "", ""
	cutoff := time.Now().AddDate(0, 0, -days)
	for _, ln := range lines {
		parts := strings.SplitN(ln, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		ts, tool := parts[0], parts[1]
		t, err := time.ParseInLocation("2006-01-02 15:04:05", ts, time.Local)
		if err != nil {
			continue
		}
		if first == "" {
			first = ts
		}
		last = ts
		if t.Before(cutoff) {
			continue
		}
		total++
		toolCount[tool]++
		dayCount[t.Format("2006-01-02")]++
	}
	type kv struct {
		K string
		V int
	}
	var tools []kv
	for k, v := range toolCount {
		tools = append(tools, kv{k, v})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].V > tools[j].V })
	top := []map[string]any{}
	for i, t := range tools {
		if i >= 15 {
			break
		}
		top = append(top, map[string]any{"tool": t.K, "count": t.V})
	}
	// 激活信息
	act := map[string]any{}
	if b, err := os.ReadFile(licenseCachePath); err == nil {
		var c licenseCache
		if json.Unmarshal(b, &c) == nil {
			act["card"] = c.Card
			act["level"] = levelName(c.Level)
			act["expire"] = c.ExpText
			act["activatedAt"] = time.Unix(c.Ts, 0).Format("2006-01-02 15:04:05")
		}
	}
	return jsonString(map[string]any{
		"days": days, "callsInRange": total, "totalLogLines": len(lines),
		"firstCall": first, "lastCall": last,
		"byDay": dayCount, "topTools": top,
		"activation": act,
		"deviceId":   deviceID(),
	}), false
}

// ---------------- 可选上报 ----------------
type reportCfg struct {
	URL    string `json:"url"`
	Token  string `json:"token"`
	Enable bool   `json:"enable"`
}

func loadReportCfg() reportCfg {
	var c reportCfg
	if b, err := os.ReadFile(reportCfgPath); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

func toolReportConfig(args Args) (string, bool) {
	c := loadReportCfg()
	if u, ok := args["url"]; ok {
		c.URL = argString(map[string]any{"u": u}, "u")
	}
	if t, ok := args["token"]; ok {
		c.Token = argString(map[string]any{"t": t}, "t")
	}
	if _, ok := args["enable"]; ok {
		c.Enable = argBool(args, "enable", false)
	}
	os.MkdirAll(filepath.Dir(reportCfgPath), 0o700)
	b, _ := json.MarshalIndent(c, "", "  ")
	os.WriteFile(reportCfgPath, b, 0o600)
	return jsonString(map[string]any{
		"ok": true, "url": c.URL, "enable": c.Enable,
		"hasToken": c.Token != "",
		"tip":      "填入你自己的收集地址后 enable=true 即生效；默认关闭不会上报任何数据",
	}), false
}

func toolReportSend(Args) (string, bool) {
	c := loadReportCfg()
	if !c.Enable || c.URL == "" {
		return jsonString(map[string]any{"ok": false, "reason": "未启用上报或未配置 URL"}), false
	}
	licState.Lock()
	card, level, exp := licState.card, licState.level, licState.expText
	licState.Unlock()
	h := sha256.Sum256([]byte(card + "|salt-locamcp"))
	dh := sha256.Sum256([]byte(deviceID() + "|salt-locamcp"))
	payload := map[string]any{
		"cardHash":   hex.EncodeToString(h[:])[:24],
		"deviceHash": hex.EncodeToString(dh[:])[:24],
		"version":    ServerVersion,
		"level":      level,
		"expire":     exp,
		"ts":         time.Now().Unix(),
	}
	body, _ := json.Marshal(payload)
	hdr := map[string]string{"Content-Type": "application/json"}
	if c.Token != "" {
		hdr["X-Token"] = c.Token
	}
	res := httpPostJSON(c.URL, string(body), hdr)
	return jsonString(map[string]any{"ok": res.OK, "status": res.Status, "resp": res.Body}), false
}

type httpRes struct {
	OK     bool
	Status int
	Body   string
}

func httpPostJSON(url, body string, headers map[string]string) httpRes {
	client := newHTTPClient(15 * time.Second)
	req, err := http.NewRequest("POST", url, strings.NewReader(body))
	if err != nil {
		return httpRes{false, 0, err.Error()}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return httpRes{false, 0, err.Error()}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return httpRes{resp.StatusCode >= 200 && resp.StatusCode < 300, resp.StatusCode, string(data)}
}
