package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------- 事件队列（App 可轮询获取通知） ----------------
type mcpEvent struct {
	Ts   int64  `json:"ts"`
	Type string `json:"type"`
	Msg  string `json:"msg"`
}

var (
	evMu   sync.Mutex
	evList []mcpEvent
	evSeq  int64
)

func eventsAdd(typ, msg string) {
	evMu.Lock()
	defer evMu.Unlock()
	evSeq++
	evList = append(evList, mcpEvent{Ts: time.Now().Unix(), Type: typ, Msg: msg})
	if len(evList) > 50 {
		evList = evList[len(evList)-50:]
	}
}

func init() {
	reg(&Tool{Name: "events_poll", Description: "拉取服务端事件（公告/版本变更/授权变化），返回后清空队列", InputSchema: obj(
		prop("keep", "true=不清空（调试用）", false),
	), Handler: toolEventsPoll})

	reg(&Tool{Name: "diagnostics", Description: "一键自检：服务/端口/配置/授权/版本/运行环境，售后排障用", InputSchema: obj(), Handler: toolDiagnostics})
}

func toolEventsPoll(args Args) (string, bool) {
	evMu.Lock()
	list := make([]mcpEvent, len(evList))
	copy(list, evList)
	if !argBool(args, "keep", false) {
		evList = nil
	}
	evMu.Unlock()
	if list == nil {
		list = []mcpEvent{}
	}
	return jsonString(map[string]any{
		"count":  len(list),
		"events": list,
	}), false
}

// ---------------- 自检 ----------------
func toolDiagnostics(Args) (string, bool) {
	checks := []map[string]any{}
	add := func(name string, ok bool, detail string) {
		checks = append(checks, map[string]any{"check": name, "ok": ok, "detail": detail})
	}

	// 1) 模块目录
	modDir := "/data/adb/modules/" + ModuleID
	fi, err := os.Stat(modDir)
	add("模块已安装", err == nil, func() string {
		if err != nil {
			return "未找到 " + modDir
		}
		return modDir + " (目录)"
	}())
	_ = fi

	// 2) 内部目录与配置
	cfg := "/data/adb/locamcp-mcp/config.env"
	if _, err := os.Stat(cfg); err == nil {
		b, _ := os.ReadFile(cfg)
		lines := strings.Count(string(b), "\n") + 1
		add("配置文件", true, cfg+"（"+strconv.Itoa(lines)+" 行）")
	} else {
		add("配置文件", false, "缺失 "+cfg+"（将使用默认值）")
	}

	// 3) 端口监听
	port := envGet(cfg, "PORT", "5399")
	out := runShell("ss -ltn 2>/dev/null | grep -c ':"+port+" '", 10)
	listening := strings.TrimSpace(out.Stdout)
	add("端口监听", listening != "0" && listening != "", "PORT="+port+"（监听条目 "+listening+"）")

	// 4) 授权
	licState.Lock()
	active := licState.active
	lvl := licState.level
	card := licState.card
	exp := licState.expText
	licState.Unlock()
	cardMask := ""
	if len(card) > 4 {
		cardMask = card[:2] + "****" + card[len(card)-2:]
	}
	add("卡密已激活", active, func() string {
		if !active {
			return "未激活（仅青铜功能）"
		}
		return "等级=" + levelName(lvl) + " 卡密=" + cardMask + " 到期=" + exp
	}())

	// 5) 系统时间防护
	sealOK := checkTimeSeal()
	add("系统时间正常", sealOK, func() string {
		if sealOK {
			return "未检测到时间回拨"
		}
		return "检测到系统时间被回拨（会暂停高级功能）"
	}())

	// 6) 版本 & 更新
	verLine := "当前 " + ServerVersion
	fullVerCheck := false; _ = fullVerCheck
	{
		verState.Lock()
		c := verState.cfg
		verState.Unlock()
		_ = c
		verLine += "，最新 " + c.Latest
		if c.Min != "" {
			verLine += "，最低要求 " + c.Min
		}
	}
	add("版本信息", true, verLine)

	// 7) 运行环境
	root := "否"
	if _, err := os.Stat("/data/adb/ap"); err == nil {
		root = "APatch"
	} else if _, err := os.Stat("/data/adb/magisk"); err == nil {
		root = "Magisk"
	} else if _, err := os.Stat("/data/adb/ksud"); err == nil {
		root = "KernelSU"
	}
	se := strings.TrimSpace(runShell("getenforce 2>/dev/null", 5).Stdout)
	add("运行环境", true, "Root="+root+"，SELinux="+se+"，工具数="+strconv.Itoa(registryCount()))

	// 8) 缓存文件
	cacheInfo := []string{}
	for _, p := range []string{licenseCachePath, "/data/adb/locamcp-mcp/version.json", "/data/adb/locamcp-mcp/applabels.json"} {
		if fi, err := os.Stat(p); err == nil {
			cacheInfo = append(cacheInfo, fmt.Sprintf("%s(%dKB)", baseName(p), fi.Size()/1024))
		}
	}
	add("本地缓存", len(cacheInfo) > 0, strings.Join(cacheInfo, "  "))

	bad := 0
	for _, c := range checks {
		if c["ok"] == false {
			bad++
		}
	}
	verdict := "全部正常 ✅"
	if bad > 0 {
		verdict = fmt.Sprintf("发现 %d 项异常，请查看下列明细", bad)
	}
	return jsonString(map[string]any{
		"version":  ServerVersion,
		"verdict":  verdict,
		"badCount": bad,
		"checks":   checks,
		"time":     time.Now().Format("2006-01-02 15:04:05"),
		"qrcodeQQ": "<YOUR_QQ>",
	}), false
}

func baseName(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func registryCount() int {
	return len(registry)
}

// 读 config.env 的键值
func envGet(path, key, def string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return def
	}
	for _, ln := range strings.Split(string(b), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if i := strings.Index(ln, "="); i > 0 {
			k := strings.TrimSpace(ln[:i])
			v := strings.Trim(strings.TrimSpace(ln[i+1:]), "\"'")
			if strings.EqualFold(k, key) {
				return v
			}
		}
	}
	return def
}

type verCache struct {
	Latest string `json:"latest"`
	Min    string `json:"min"`
	URL    string `json:"url"`
	Notice string `json:"notice"`
}

func readVerCacheFile() (verCache, bool) {
	var v verCache
	b, err := os.ReadFile("/data/adb/locamcp-mcp/version.json")
	if err != nil {
		return v, false
	}
	if json.Unmarshal(b, &v) != nil {
		return v, false
	}
	return v, v.Latest != ""
}
