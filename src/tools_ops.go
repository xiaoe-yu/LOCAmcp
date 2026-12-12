package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

func init() {
	reg(&Tool{Name: "tool_stats", Description: "工具调用统计：次数/平均耗时/最慢/失败次数 + 并发队列状态", InputSchema: obj(
		prop("top", "显示最慢的 N 个，默认 15", false),
	), Handler: toolStats})
	reg(&Tool{Name: "self_heal", Description: "一键修复：补权限/目录/配置/清理缓存（可选重启服务）", InputSchema: obj(
		prop("restart", "是否顺带重启服务（默认 false）", false),
	), Handler: toolSelfHeal})
}

// ---------------- E1 耗时统计 ----------------
type toolStat struct {
	Name    string `json:"name"`
	Count   int64  `json:"count"`
	Errors  int64  `json:"errors"`
	TotalMs int64  `json:"totalMs"`
	MaxMs   int64  `json:"maxMs"`
	LastMs  int64  `json:"lastMs"`
}

var (
	statMu sync.Mutex
	stats  = map[string]*toolStat{}
)

func statRecord(name string, d time.Duration, isErr bool) {
	ms := d.Milliseconds()
	if ms < 0 {
		ms = 0
	}
	statMu.Lock()
	defer statMu.Unlock()
	s := stats[name]
	if s == nil {
		s = &toolStat{Name: name}
		stats[name] = s
	}
	s.Count++
	s.TotalMs += ms
	s.LastMs = ms
	if ms > s.MaxMs {
		s.MaxMs = ms
	}
	statsDirty = true
	if isErr {
		s.Errors++
	}
}

// ---------------- E2 并发队列（重任务限流） ----------------
var (
	heavySem  = make(chan struct{}, 4)
	heavyWait int64
	heavyRun  int64
	heavyQMu  sync.Mutex
)

func heavyEnter() {
	heavyQMu.Lock()
	heavyWait++
	heavyQMu.Unlock()
	heavySem <- struct{}{}
	heavyQMu.Lock()
	heavyWait--
	heavyRun++
	heavyQMu.Unlock()
}

func heavyLeave() {
	heavyQMu.Lock()
	heavyRun--
	heavyQMu.Unlock()
	<-heavySem
}

func isHeavy(name string) bool {
	switch {
	case strings.HasPrefix(name, "mem_"):
		return true
	case strings.HasPrefix(name, "apktool_"), strings.HasPrefix(name, "jadx_"),
		strings.HasPrefix(name, "dex_"), strings.HasPrefix(name, "smali_"),
		strings.HasPrefix(name, "java_"):
		return true
	case name == "archive", name == "net_capture", name == "shell_exec",
		name == "script_run", name == "job_run", name == "toolchain_install",
		name == "apk_export", name == "file_aob", name == "bin_entropy_map":
		return true
	}
	return false
}

func toolStats(args Args) (string, bool) {
	top := argInt(args, "top", 15)
	if top <= 0 || top > 200 {
		top = 15
	}
	statMu.Lock()
	list := make([]*toolStat, 0, len(stats))
	var total int64
	var errs int64
	for _, s := range stats {
		cp := *s
		list = append(list, &cp)
		total += s.Count
		errs += s.Errors
	}
	statMu.Unlock()
	sort.Slice(list, func(i, j int) bool {
		if list[i].MaxMs != list[j].MaxMs {
			return list[i].MaxMs > list[j].MaxMs
		}
		return list[i].Count > list[j].Count
	})
	out := []map[string]any{}
	for i, s := range list {
		if i >= top {
			break
		}
		avg := int64(0)
		if s.Count > 0 {
			avg = s.TotalMs / s.Count
		}
		out = append(out, map[string]any{
			"tool": s.Name, "count": s.Count, "errors": s.Errors,
			"avgMs": avg, "maxMs": s.MaxMs, "lastMs": s.LastMs,
		})
	}
	heavyQMul.Lock()
	qw, qr := heavyWait, heavyRun
	heavyQMul.Unlock()
	return jsonString(map[string]any{
		"totalCalls": total, "totalErrors": errs, "distinctTools": len(list),
		"slowest": out,
		"queue": map[string]any{
			"running": qr, "waiting": qw, "limit": 4,
		},
		"uptimeSec": int64(time.Since(startTime).Seconds()),
	}), false
}

var (
	heavyQMul sync.Mutex
	startTime = time.Now()
)

// ---------------- E3 一键修复 ----------------
func toolSelfHeal(args Args) (string, bool) {
	fixes := []map[string]any{}
	apply := func(name string, ok bool, detail string) {
		fixes = append(fixes, map[string]any{"item": name, "fixed": ok, "detail": detail})
	}

	// 1) 内部目录
	dirs := []string{"/data/adb/locamcp-mcp", workDir()}
	for _, d := range dirs {
		err := os.MkdirAll(d, 0o700)
		apply("创建目录 "+d, err == nil || dirExists(d), errString(err))
	}

	// 2) 模块二进制权限（APatch 常见坑：被刷成 0644）
	binDir := "/data/adb/modules/" + ModuleID + "/bin"
	nFix := 0
	for _, abi := range []string{"arm64-v8a", "armeabi-v7a", "x86_64"} {
		p := binDir + "/" + abi + "/locamcp"
		if _, err := os.Stat(p); err == nil {
			if os.Chmod(p, 0o755) == nil {
				nFix++
			}
		}
	}
	apply("修复二进制执行权限", nFix > 0, fmt.Sprintf("已处理 %d 个架构", nFix))

	// 3) 配置文件补默认项
	cfg := "/data/adb/locamcp-mcp/config.env"
	created := false
	if _, err := os.Stat(cfg); err != nil {
		_ = os.WriteFile(cfg, []byte("PORT=5399\nTOKEN=\nELGG_DIR=\nVER_TTL=20\n"), 0o600)
		created = true
	}
	apply("配置文件", true, map[bool]string{true: "已重建 " + cfg, false: cfg + " 正常"}[created])

	// 4) 清理过期临时文件（>7 天）
	cleaned := 0
	for _, d := range []string{"/data/adb/locamcp-mcp", workDir()} {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			info, err2 := e.Info()
			if err2 != nil {
				continue
			}
			if time.Since(info.ModTime()) > 7*24*time.Hour &&
				(strings.HasSuffix(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), "build_") ||
					strings.HasPrefix(e.Name(), "_dex_")) {
				if os.RemoveAll(d + "/" + e.Name()) == nil {
					cleaned++
				}
			}
		}
	}
	// 日志轮转（>1MB 切分，保留 2 份）
	rotated := rotateLogs()
	apply("日志轮转", true, fmt.Sprintf("处理 %d 个日志", rotated))
	apply("清理过期临时文件", true, fmt.Sprintf("删除 %d 项", cleaned))

	// 5) 授权缓存校验
	licCount := 0
	if dirExists("/data/adb/locamcp-mcp") {
		licCount = 1
	}
	apply("授权缓存目录", licCount == 1, "/data/adb/locamcp-mcp")

	// 6) 可选重启服务（延迟 1 秒，先返回结果）
	restarted := false
	if argBool(args, "restart", false) {
		go func() {
			time.Sleep(1200 * time.Millisecond)
			runShell("sh /data/adb/modules/"+ModuleID+"/action.sh restart", 30)
		}()
		restarted = true
	}
	apply("重启服务", restarted, map[bool]string{true: "已安排 1 秒后重启", false: "未勾选"}[restarted])

	eventsAdd("heal", "执行了一键修复")
	return jsonString(map[string]any{
		"ok": true, "fixed": fixes, "restartScheduled": restarted,
		"version": ServerVersion,
		"tip":     "若问题仍在，请把 diagnostics 结果发给作者 QQ：<YOUR_QQ>",
	}), false
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func errString(err error) string {
	if err == nil {
		return "OK"
	}
	return err.Error()
}

// ---------------- E4 资源 / 提示词 ----------------
func resourceList() []any {
	return []any{
		map[string]any{
			"uri": "locamcp://guide", "name": "LOCAmcp 使用说明", "mimeType": "text/plain",
			"description": "模块功能与常用指令说明",
		},
		map[string]any{
			"uri": "locamcp://faq", "name": "常见问题 FAQ", "mimeType": "text/plain",
			"description": "激活失败/连不上/点击无效 等排查",
		},
		map[string]any{
			"uri": "locamcp://device", "name": "设备信息快照", "mimeType": "application/json",
			"description": "机型/系统/root/内存 概览",
		},
		map[string]any{
			"uri": "locamcp://diag", "name": "自检报告", "mimeType": "application/json",
			"description": "同 diagnostics 结果",
		},
	}
}

func promptList() []any {
	return []any{
		map[string]any{"name": "battery_report", "title": "看电量并报告",
			"description": "读取电池状态并用一句话汇报",
			"arguments": []any{}},
		map[string]any{"name": "screenshot_analyze", "title": "截图并分析",
			"description": "截屏后分析画面内容（报错/界面）",
			"arguments": []any{map[string]any{"name": "question", "description": "想问的问题", "required": false}}},
		map[string]any{"name": "clean_cache", "title": "清理应用缓存",
			"description": "列出占用最大的应用缓存并询问是否清理",
			"arguments": []any{}},
		map[string]any{"name": "check_update", "title": "检查更新",
			"description": "检查模块版本与公告", "arguments": []any{}},
	}
}

func resourceRead(uri string) (string, bool) {
	switch uri {
	case "locamcp://guide":
		return guideText(), false
	case "locamcp://faq":
		return faqText(), false
	case "locamcp://device":
		return deviceSnapshot(), false
	case "locamcp://diag":
		text, _ := toolDiagnostics(Args{})
		return text, false
	}
	return "", true
}

func guideText() string {
	lines := []string{
		"LOCAmcp v" + ServerVersion + " 使用说明",
		"",
		"1) 用自然语言让 AI 做事，例如：看下手机电量 / 导出微信安装包 / 把亮度调到最低",
		"2) 内存类：先 mem_scan 找值，或 mem_scan_unknown 建快照再 mem_scan_change 缩小范围",
		"3) APK 类：apk_info → apk_unzip → 改 → apk_repack → apk_sign_v1",
		"4) 逆向：dex_smali 读 smali（快），apktool_decode/build 做修改回编",
		"5) 排障：diagnostics 自检 → self_heal 一键修复",
		"6) 工具太多费 token？tools/list 传 group 只拉需要的分组（如 {\"group\":\"内存\"}）",
		"",
		"作者 QQ：<YOUR_QQ>",
	}
	return strings.Join(lines, "\n")
}

func faqText() string {
	return strings.Join([]string{
		"常见问题 FAQ（v" + ServerVersion + "）",
		"",
		"Q: 提示「卡密不存在」？",
		"A: ①卡密是否完整 ②是否已从收藏下架 ③联系卖家核对；本机可用 card_check 自查。",
		"",
		"Q: AI 连不上 MCP？",
		"A: 执行 sh /data/adb/modules/" + ModuleID + "/action.sh status 看是否 running；",
		"   或在 App 主页点「自动检测」重新选择；也可 self_heal restart=true 重启服务。",
		"",
		"Q: 点了工具没反应 / 截图黑屏？",
		"A: 游戏自绘画面 uiautomator 无效，请让 AI 用坐标点击；",
		"   黑屏多为页面设置了防截屏（FLAG_SECURE），属正常限制。",
		"",
		"Q: 提示版本过旧？",
		"A: 下载最新模块包直接刷入（升级=刷 zip，别点卸载），或 version_check 查看下载地址。",
	}, "\n")
}

func deviceSnapshot() string {
	r := runShell("getprop ro.product.model; getprop ro.build.version.release; getprop ro.product.cpu.abi", 10)
	return jsonString(map[string]any{
		"model":   strings.TrimSpace(r.Stdout),
		"version": ServerVersion,
		"root":    rootFrameworkName(),
		"time":    time.Now().Format("2006-01-02 15:04:05"),
	})
}

func rootFrameworkName() string {
	for _, p := range []struct{ path, name string }{
		{"/data/adb/ap", "APatch"}, {"/data/adb/magisk", "Magisk"}, {"/data/adb/ksud", "KernelSU"},
	} {
		if _, err := os.Stat(p.path); err == nil {
			return p.name
		}
	}
	return "未知"
}

// promptText 返回提示词正文（App/AI 可直接用）
func promptText(name string) string {
	switch name {
	case "battery_report":
		return "请调用 device_battery 读取电池状态，然后用一句话汇报电量和是否在充电。"
	case "screenshot_analyze":
		return "请调用 screen_screenshot 截图，然后用 screen_screenshot 返回的路径/内容分析画面里有什么（如有报错请指出关键信息）。"
	case "clean_cache":
		return "请检查手机上缓存占用较大的应用（可结合 shell_exec 的 du 统计），列出前 5 个并询问我是否要清理。"
	case "check_update":
		return "请调用 version_check 检查模块版本与公告，若有新版本请告诉我下载地址。"
	}
	return "请用工具帮我完成一个手机自动化任务。"
}

// ---------------- 统计持久化（#5） ----------------
var statsPath = "/data/adb/locamcp-mcp/stats.json"

var (
	statsDirty  bool
	statsSaveMu sync.Mutex
	statsLoaded bool
)

func loadStats() {
	if statsLoaded {
		return
	}
	statsLoaded = true
	b, err := os.ReadFile(statsPath)
	if err != nil {
		return
	}
	var arr []toolStat
	if json.Unmarshal(b, &arr) != nil {
		return
	}
	statMu.Lock()
	for i := range arr {
		s := arr[i]
		stats[s.Name] = &s
	}
	statMu.Unlock()
}

func saveStatsMaybe() {
	statMu.Lock()
	if !statsDirty {
		statMu.Unlock()
		return
	}
	statsDirty = false
	arr := make([]toolStat, 0, len(stats))
	for _, s := range stats {
		arr = append(arr, *s)
	}
	statMu.Unlock()
	if b, err := json.Marshal(arr); err == nil {
		_ = os.MkdirAll("/data/adb/locamcp-mcp", 0o700)
		_ = os.WriteFile(statsPath, b, 0o600)
	}
}


func startStatsSaver() {
	go func() {
		for {
			time.Sleep(20 * time.Second)
			saveStatsMaybe()
		}
	}()
}

func init() {
	loadStats()
	startStatsSaver()
}

// rotateLogs：把过大的日志切分（usage.log / logs 目录）
func rotateLogs() int {
	n := 0
	oneMB := int64(1024 * 1024)
	rotate := func(p string) {
		fi, err := os.Stat(p)
		if err != nil || fi.Size() <= oneMB {
			return
		}
		os.Remove(p + ".2")
		os.Rename(p+".1", p+".2")
		os.Rename(p, p+".1")
		n++
	}
	rotate(usageLogPath)
	rotate("/data/adb/locamcp-mcp/logs/boot.log")
	rotate("/data/adb/locamcp-mcp/logs/service.log")
	return n
}
