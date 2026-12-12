package main

import (
	"fmt"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "apk_export", Description: "导出已安装应用的 APK 到手机", InputSchema: obj(
		prop("package", "包名", true),
		prop("out", "输出目录(可选)", false),
	), Handler: toolApkExport})
	reg(&Tool{Name: "app_apk_path", Description: "查看已安装应用的 APK 路径", InputSchema: obj(
		prop("package", "包名", true),
	), Handler: toolAppApkPath})
	reg(&Tool{Name: "app_disable", Description: "停用应用（比卸载轻，可恢复）", InputSchema: obj(
		prop("package", "包名", true),
	), Handler: toolAppDisable})
	reg(&Tool{Name: "app_enable", Description: "重新启用被停用的应用", InputSchema: obj(
		prop("package", "包名", true),
	), Handler: toolAppEnable})
	reg(&Tool{Name: "app_disabled_list", Description: "列出被停用的应用", InputSchema: obj(), Handler: toolAppDisabledList})

	reg(&Tool{Name: "http_request", Description: "发起 HTTP 请求（GET/POST 等，返回状态/头/响应体）", InputSchema: obj(
		prop("url", "地址", true),
		prop("method", "GET/POST/PUT/DELETE，默认 GET", false),
		prop("headersJson", "请求头 JSON，如 {\"X-Token\":\"abc\"}", false),
		prop("body", "请求体", false),
		prop("timeout", "超时秒数，默认 30", false),
	), Handler: toolHTTPRequest})
	reg(&Tool{Name: "net_capture", Description: "抓包：tcpdump 抓 N 秒存 pcap", InputSchema: obj(
		prop("seconds", "抓包秒数，默认10，上限120", false),
		prop("iface", "网卡，默认 any", false),
		prop("filter", "抓包过滤表达式，如 port 443", false),
		prop("out", "输出文件(可选)", false),
	), Handler: toolNetCapture})

	reg(&Tool{Name: "input_pinch", Description: "双指缩放（sendevent 真实多点触控）", InputSchema: obj(
		prop("centerX", "中心X", true),
		prop("centerY", "中心Y", true),
		prop("fromRadius", "起始半径px", true),
		prop("toRadius", "结束半径px", true),
		prop("durationMs", "时长毫秒，默认400", false),
		prop("vertical", "是否竖向捏合(true/false)", false),
		prop("dry", "只生成命令不执行", false),
	), Handler: toolInputPinch})
	reg(&Tool{Name: "input_tap_jitter", Description: "带随机抖动的点击（降低被检测）", InputSchema: obj(
		prop("x", "X", true), prop("y", "Y", true),
		prop("radius", "抖动半径px，默认8", false),
		prop("count", "次数，默认1", false),
		prop("intervalMs", "间隔毫秒，默认120", false),
	), Handler: toolInputTapJitter})
}

// ---------------- 应用 ----------------
func toolAppApkPath(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	r := runShell("pm path "+shq(pkg)+" 2>&1", 30)
	paths := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "package:") {
			paths = append(paths, strings.TrimPrefix(line, "package:"))
		}
	}
	if len(paths) == 0 {
		return jsonString(map[string]any{"error": "未找到该应用", "raw": strings.TrimSpace(r.Stdout)}), true
	}
	return jsonString(map[string]any{"package": pkg, "count": len(paths), "paths": paths}), false
}

func toolApkExport(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	r := runShell("pm path "+shq(pkg)+" 2>&1", 30)
	paths := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package:") {
			paths = append(paths, strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		}
	}
	if len(paths) == 0 {
		return jsonString(map[string]any{"error": "未找到该应用"}), true
	}
	dir := argString(args, "out")
	if dir == "" {
		dir = filepath.Join(workDir(), "apks")
	}
	os.MkdirAll(dir, 0o755)
	exported := []map[string]any{}
	for i, p := range paths {
		name := pkg
		if len(paths) > 1 {
			name = fmt.Sprintf("%s_%d", pkg, i)
		}
		dst := filepath.Join(dir, name+".apk")
		data, err := os.ReadFile(p)
		if err != nil {
			exported = append(exported, map[string]any{"src": p, "error": err.Error()})
			continue
		}
		if err := os.WriteFile(dst, data, 0o644); err != nil {
			exported = append(exported, map[string]any{"src": p, "error": err.Error()})
			continue
		}
		exported = append(exported, map[string]any{"src": p, "out": dst, "bytes": len(data)})
	}
	return jsonString(map[string]any{"ok": true, "package": pkg, "files": exported}), false
}

func toolAppDisable(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	r := runShell("pm disable-user --user 0 "+shq(pkg)+" 2>&1", 40)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	ok := strings.Contains(out, "new state: disabled")
	return jsonString(map[string]any{"ok": ok, "package": pkg, "output": out,
		"tip": "可用 app_enable 恢复"}), !ok
}

func toolAppEnable(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	r := runShell("pm enable "+shq(pkg)+" 2>&1", 40)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	ok := strings.Contains(out, "new state: enabled")
	return jsonString(map[string]any{"ok": ok, "package": pkg, "output": out}), !ok
}

func toolAppDisabledList(Args) (string, bool) {
	r := runShell("pm list packages -d 2>&1", 30)
	pkgs := []string{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "package:") {
			pkgs = append(pkgs, strings.TrimPrefix(strings.TrimSpace(line), "package:"))
		}
	}
	return jsonString(map[string]any{"count": len(pkgs), "packages": pkgs}), false
}

// ---------------- 网络 ----------------
func toolHTTPRequest(args Args) (string, bool) {
	url := argString(args, "url")
	if url == "" {
		return jsonString(map[string]any{"error": "缺少 url"}), true
	}
	method := strings.ToUpper(argString(args, "method"))
	if method == "" {
		method = "GET"
	}
	timeout := argInt(args, "timeout", 30)
	client := newHTTPClient(time.Duration(timeout) * time.Second)
	body := argString(args, "body")
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if hj := argString(args, "headersJson"); hj != "" {
		var hm map[string]string
		if jsonUnmarshalString(hj, &hm) == nil {
			for k, v := range hm {
				req.Header.Set(k, v)
			}
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 12)")
	}
	resp, err := client.Do(req)
	if err != nil {
		return jsonString(map[string]any{"error": "请求失败: " + err.Error()}), true
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	hdrs := map[string]string{}
	for k := range resp.Header {
		hdrs[k] = resp.Header.Get(k)
	}
	text := string(data)
	truncated := false
	if len(text) > 60000 {
		text = text[:60000]
		truncated = true
	}
	return jsonString(map[string]any{
		"status": resp.StatusCode, "headers": hdrs,
		"body": text, "bytes": len(data), "truncated": truncated,
	}), false
}

func toolNetCapture(args Args) (string, bool) {
	sec := argInt(args, "seconds", 10)
	if sec <= 0 {
		sec = 10
	}
	if sec > 120 {
		sec = 120
	}
	iface := argString(args, "iface")
	if iface == "" {
		iface = "any"
	}
	out := argString(args, "out")
	if out == "" {
		dir := filepath.Join(workDir(), "captures")
		os.MkdirAll(dir, 0o755)
		out = filepath.Join(dir, fmt.Sprintf("cap_%d.pcap", time.Now().Unix()))
	} else {
		os.MkdirAll(filepath.Dir(out), 0o755)
	}
	filter := argString(args, "filter")
	cmd := "/system/bin/tcpdump -i " + shq(iface) + " -s 0 -w " + shq(out)
	if filter != "" {
		cmd += " " + shq(filter)
	}
	full := cmd + " >/dev/null 2>&1 & pid=$!; sleep " + itoa(sec) + "; kill $pid 2>/dev/null; wait $pid 2>/dev/null; echo DONE"
	r := runShell(full, sec+20)
	fi, err := os.Stat(out)
	var size int64
	if err == nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{
		"ok": size > 0, "path": out, "bytes": size, "seconds": sec, "iface": iface,
		"filter": filter, "output": strings.TrimSpace(r.Stderr),
		"tip": "用 bin_hex / fs_read 分析，或导到电脑用 Wireshark 打开",
	}), false
}

// ---------------- 多指手势 ----------------
type touchDev struct {
	path       string
	maxX, maxY int
}

func findTouchDevice() (touchDev, bool) {
	r := runShell("getevent -pl 2>/dev/null", 15)
	cur := ""
	var td touchDev
	for _, ln := range strings.Split(r.Stdout, "\n") {
		if strings.Contains(ln, "add device") {
			if i := strings.Index(ln, "/dev/input/event"); i >= 0 {
				cur = strings.TrimSpace(ln[i:])
			}
			continue
		}
		if cur == "" {
			continue
		}
		if strings.Contains(ln, "ABS_MT_POSITION_X") {
			td.path = cur
			td.maxX = parseAxisMax(ln)
		} else if strings.Contains(ln, "ABS_MT_POSITION_Y") && td.path == cur {
			td.maxY = parseAxisMax(ln)
		}
	}
	return td, td.path != "" && td.maxX > 0 && td.maxY > 0
}

func parseAxisMax(line string) int {
	i := strings.Index(line, "max ")
	if i < 0 {
		return 0
	}
	rest := line[i+4:]
	j := strings.IndexAny(rest, ",")
	if j >= 0 {
		rest = rest[:j]
	}
	n, _ := strconv.Atoi(strings.TrimSpace(rest))
	return n
}

func screenSize() (int, int) {
	r := runShell("wm size 2>/dev/null", 10)
	for _, ln := range strings.Split(r.Stdout, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "Physical size:") {
			wh := strings.TrimSpace(strings.TrimPrefix(ln, "Physical size:"))
			p := strings.Split(wh, "x")
			if len(p) == 2 {
				w, _ := strconv.Atoi(strings.TrimSpace(p[0]))
				h, _ := strconv.Atoi(strings.TrimSpace(p[1]))
				return w, h
			}
		}
	}
	return 0, 0
}

func toolInputPinch(args Args) (string, bool) {
	cx := argInt(args, "centerX", -1)
	cy := argInt(args, "centerY", -1)
	fromR := argInt(args, "fromRadius", -1)
	toR := argInt(args, "toRadius", -1)
	if cx < 0 || cy < 0 || fromR < 0 || toR < 0 {
		return jsonString(map[string]any{"error": "需要 centerX/centerY/fromRadius/toRadius"}), true
	}
	dur := argInt(args, "durationMs", 400)
	if dur < 100 {
		dur = 100
	}
	vertical := argBool(args, "vertical", false)

	td, ok := findTouchDevice()
	if !ok {
		return jsonString(map[string]any{"error": "未找到支持多点触控的设备"}), true
	}
	sw, sh := screenSize()
	sx, sy := 1.0, 1.0
	if sw > 0 && sh > 0 {
		sx = float64(td.maxX) / float64(sw)
		sy = float64(td.maxY) / float64(sh)
	}

	steps := 12
	var sb strings.Builder
	emit := func(v ...int) {
		fmt.Fprintf(&sb, "sendevent %s", td.path)
		for _, x := range v {
			fmt.Fprintf(&sb, " %d", x)
		}
		sb.WriteString(";")
	}
	// 按下两指
	ids := [2]int{1001, 1002}
	for slot := 0; slot < 2; slot++ {
		emit(3, 47, slot)  // ABS_MT_SLOT
		emit(3, 57, ids[slot]) // ABS_MT_TRACKING_ID
	}
	for i := 0; i <= steps; i++ {
		r := float64(fromR) + (float64(toR)-float64(fromR))*float64(i)/float64(steps)
		var p1x, p1y, p2x, p2y float64
		if vertical {
			p1x, p1y = float64(cx), float64(cy)-r
			p2x, p2y = float64(cx), float64(cy)+r
		} else {
			p1x, p1y = float64(cx)-r, float64(cy)
			p2x, p2y = float64(cx)+r, float64(cy)
		}
		ax := int(p1x*sx); ay := int(p1y*sy)
		bx := int(p2x*sx); by := int(p2y*sy)
		emit(3, 47, 0); emit(3, 53, ax); emit(3, 54, ay)
		emit(3, 47, 1); emit(3, 53, bx); emit(3, 54, by)
		emit(0, 0, 0) // SYN_REPORT
		stepMs := dur / steps
		if stepMs < 1 { stepMs = 1 }
		fmt.Fprintf(&sb, "sleep %d.%03d;", stepMs/1000, stepMs%1000)
	}
	// 抬起
	emit(3, 47, 0); emit(3, 57, -1)
	emit(3, 47, 1); emit(3, 57, -1)
	emit(0, 0, 0)

	script := sb.String()
	if argBool(args, "dry", false) {
		return jsonString(map[string]any{"dry": true, "device": td.path,
			"axis": fmt.Sprintf("%dx%d", td.maxX, td.maxY), "scale": fmt.Sprintf("%.3f,%.3f", sx, sy),
			"cmd": script}), false
	}
	runShell(script, dur/1000+10)
	return jsonString(map[string]any{"ok": true, "device": td.path,
		"axis": fmt.Sprintf("%dx%d", td.maxX, td.maxY),
		"from": fromR, "to": toR, "center": fmt.Sprintf("%d,%d", cx, cy)}), false
}

func toolInputTapJitter(args Args) (string, bool) {
	x := argInt(args, "x", -1)
	y := argInt(args, "y", -1)
	if x < 0 || y < 0 {
		return jsonString(map[string]any{"error": "需要 x,y"}), true
	}
	radius := argInt(args, "radius", 8)
	if radius < 0 {
		radius = 0
	}
	count := argInt(args, "count", 1)
	if count <= 0 || count > 500 {
		count = 1
	}
	interval := argInt(args, "intervalMs", 120)
	for i := 0; i < count; i++ {
		dx := randInt(-radius, radius)
		dy := randInt(-radius, radius)
		runShell(fmt.Sprintf("input tap %d %d", x+dx, y+dy), 10)
		if i < count-1 {
			time.Sleep(time.Duration(interval) * time.Millisecond)
		}
	}
	return jsonString(map[string]any{"ok": true, "taps": count, "x": x, "y": y, "radius": radius}), false
}

func jsonUnmarshalString(s string, v any) error { return json.Unmarshal([]byte(s), v) }

func randInt(mn, mx int) int {
	if mx <= mn {
		return mn
	}
	return mn + int(rand.Int63n(int64(mx-mn+1)))
}
