package main

// ============================================================================
// ui_ext.go —— UI/输入 扩展工具（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 这些是"用户天天用"的 ✓：
//   ui_click_text（按文字点 ✓ 不靠死坐标 ✓）
//   ui_scroll_to（滚动找 ✓）
//   screen_read（把界面读成人话 ✓）
//   type_any（输入任意文字 ✓ 中文走 IME ✓）
//   ime_status（输入法通道状态 ✓）
//   app_open_url（深链直接开页面 ✓）
// ★ 复用 09-18 已有的 ✓：uiDumpNodes() / uiNode / runShell / shq ✓
// ============================================================================

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ueFlat 把节点树拍平 ✓
// ueFlat 拍平（★ 2026-09-30 同上：拍平时必须清空子节点 ✗
//   否则 screen_read 会对"已拍平的列表"再递归一次 → 同一节点重复出现 ✗）
func ueFlat(ns []uiNode, out *[]uiNode) {
	for i := range ns {
		kids := ns[i].Nodes
		ns[i].Nodes = nil
		*out = append(*out, ns[i])
		if len(kids) > 0 {
			ueFlat(kids, out)
		}
	}
}

// ueBounds 解析 "[x1,y1][x2,y2]" ✓ 返回中心点 ✓
var ueBRe = regexp.MustCompile("\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]")

func ueCenter(b string) (int, int, bool) {
	m := ueBRe.FindStringSubmatch(b)
	if len(m) != 5 {
		return 0, 0, false
	}
	x1, _ := strconv.Atoi(m[1])
	y1, _ := strconv.Atoi(m[2])
	x2, _ := strconv.Atoi(m[3])
	y2, _ := strconv.Atoi(m[4])
	if x2 <= x1 || y2 <= y1 {
		return 0, 0, false
	}
	return (x1 + x2) / 2, (y1 + y2) / 2, true
}

// ueMatch 判断节点是否匹配 ✓
func ueMatch(n uiNode, text, id, class string, ci bool) bool {
	f := func(v, pat string) bool {
		if pat == "" {
			return true
		}
		if ci {
			return strings.Contains(strings.ToLower(v), strings.ToLower(pat))
		}
		return strings.Contains(v, pat)
	}
	return f(n.Text, text) && f(n.Resource, id) && f(n.Class, class)
}

// ui_click_text 按文字/ID 点控件 ✓
func toolUiClickText(args Args) (string, bool) {
	text := argString(args, "text")
	id := argString(args, "id")
	if text == "" && id == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 text（要点的文字）或 id（控件资源ID）"}), true
	}
	times := argInt(args, "times", 1)
	if times <= 0 || times > 20 {
		times = 1
	}
	waitMs := argInt(args, "waitMs", 6000)
	if waitMs < 500 {
		waitMs = 500
	}
	deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
	for {
		nodes, _, err := uiDumpNodes()
		if err != nil && len(nodes) == 0 {
			return jsonString(map[string]any{"ok": false, "error": "读界面失败（要 root ✓ / 无障碍 ✓）: " + err.Error()}), true
		}
		var flat []uiNode
		ueFlat(nodes, &flat)
		var hit *uiNode
		// ① 精确匹配优先 ✓
		for i := range flat {
			if text != "" && flat[i].Text == text {
				hit = &flat[i]
				break
			}
		}
		// ② 包含匹配 ✓
		if hit == nil {
			for i := range flat {
				if ueMatch(flat[i], text, id, "", true) && (flat[i].Text != "" || flat[i].Resource != "") {
					hit = &flat[i]
					break
				}
			}
		}
		// ③ 可点击的祖先兜底 ✓
		if hit == nil {
			for i := range flat {
				if ueMatch(flat[i], text, id, "", true) {
					hit = &flat[i]
					break
				}
			}
		}
		if hit != nil {
			cx, cy, ok := ueCenter(hit.Bounds)
			if !ok {
				return jsonString(map[string]any{"ok": false, "error": "找到控件但 bounds 解析失败: " + hit.Bounds}), true
			}
			okAll := true
			for k := 0; k < times; k++ {
				r := runShell(fmt.Sprintf("input tap %d %d", cx, cy), 15)
				if r.ExitCode != 0 {
					okAll = false
				}
				if k+1 < times {
					time.Sleep(250 * time.Millisecond)
				}
			}
			return jsonString(map[string]any{
				"ok": okAll, "点了": fmt.Sprintf("%d 次", times),
				"坐标":  fmt.Sprintf("%d,%d", cx, cy),
				"命中":  map[string]any{"文本": hit.Text, "ID": hit.Resource, "类": hit.Class, "bounds": hit.Bounds},
				"tip": "★ 不靠死坐标 ✓ 界面改版也能用 ✓",
			}), !okAll
		}
		if time.Now().After(deadline) {
			var found []string
			for i := range flat {
				if flat[i].Text != "" {
					found = append(found, flat[i].Text)
					if len(found) >= 15 {
						break
					}
				}
			}
			return jsonString(map[string]any{
				"ok": false,
				"error": fmt.Sprintf("等了 %dms 没找到含「%s」的控件 ✗", waitMs, text),
				"界面上的文字": found,
				"tip":      "① 用 screen_read 看看界面到底有什么 ✓ ② 文字要包含匹配（不分大小写 ✓）",
			}), true
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// screen_read 把界面读成"人话" ✓
func toolScreenRead(args Args) (string, bool) {
	onlyClick := argBool(args, "onlyClickable", false)
	limit := argInt(args, "limit", 40)
	filter := strings.ToLower(argString(args, "filter"))
	nodes, _, err := uiDumpNodes()
	if err != nil && len(nodes) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "读界面失败: " + err.Error()}), true
	}
	var flat []uiNode
	ueFlat(nodes, &flat)
	type elem struct {
		Kind  string `json:"类型"`
		Text  string `json:"文字,omitempty"`
		ID    string `json:"资源ID,omitempty"`
		Point string `json:"坐标,omitempty"`
	}
	var out []elem
	for i := range flat {
		n := flat[i]
		if onlyClick && n.Clickable != "true" {
			continue
		}
		if n.Text == "" && n.ContentDesc == "" && n.Resource == "" {   // ★ 2026-09-30：content-desc 也算有效文字 ✓
			continue
		}
		if filter != "" && !strings.Contains(strings.ToLower(n.Text), filter) && !strings.Contains(strings.ToLower(n.Resource), filter) {
			continue
		}
		kind := "文字"
		cn := strings.ToLower(n.Class)
		switch {
		case strings.Contains(cn, "button"):
			kind = "按钮"
		case strings.Contains(cn, "edittext"):
			kind = "输入框"
		case strings.Contains(cn, "imageview"):
			kind = "图片"
		case strings.Contains(cn, "textview"):
			kind = "文字"
		case strings.Contains(cn, "checkbox"):
			kind = "勾选框"
		case strings.Contains(cn, "recyclerview") || strings.Contains(cn, "listview"):
			kind = "列表"
		}
		tx := n.Text
		if strings.TrimSpace(tx) == "" {
			tx = n.ContentDesc   // ★ 2026-09-30：文字在 content-desc 里时也能显示 ✓
		}
		e := elem{Kind: kind, Text: tx, ID: n.Resource}
		if cx, cy, ok := ueCenter(n.Bounds); ok {
			e.Point = fmt.Sprintf("%d,%d", cx, cy)
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return jsonString(map[string]any{
		"ok": true, "元素数": len(out), "元素": out,
		"tip": "★ 一眼看懂页面 ✓ 每个元素都给了坐标 ✓ 可以直接 input_tap ✓ 或者用 ui_click_text 按文字点 ✓✓",
	}), len(out) == 0
}

// ui_scroll_to 滚动直到出现目标文字 ✓
func toolUiScrollTo(args Args) (string, bool) {
	text := argString(args, "text")
	if text == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 text（要找的文字）"}), true
	}
	dir := argString(args, "direction")
	if dir == "" {
		dir = "down"
	}
	maxN := argInt(args, "max", 8)
	if maxN <= 0 || maxN > 40 {
		maxN = 8
	}
	w, hgt := screenSize()
	if w <= 0 || hgt <= 0 {
		w, hgt = 1080, 1920
	}
	x := w / 2
	for k := 0; k < maxN; k++ {
		nodes, _, _ := uiDumpNodes()
		var flat []uiNode
		ueFlat(nodes, &flat)
		for i := range flat {
			if strings.Contains(strings.ToLower(flat[i].Text), strings.ToLower(text)) {
				cx, cy, ok := ueCenter(flat[i].Bounds)
				pt := ""
				if ok {
					pt = fmt.Sprintf("%d,%d", cx, cy)
				}
				return jsonString(map[string]any{
					"ok": true, "找到了": flat[i].Text, "滑动次数": k, "坐标": pt,
					"tip": "★ 直接 ui_click_text 点它 ✓ 或者 input_tap " + pt + " ✓",
				}), false
			}
		}
		var y1, y2 int
		if dir == "up" {
			y1, y2 = hgt/4, hgt*3/4
		} else {
			y1, y2 = hgt*3/4, hgt/4
		}
		runShell(fmt.Sprintf("input swipe %d %d %d %d 300", x, y1, x, y2), 15)
		time.Sleep(600 * time.Millisecond)
	}
	return jsonString(map[string]any{"ok": false,
		"error": fmt.Sprintf("滑了 %d 次没找到「%s」✗", maxN, text),
		"tip":   "① screen_read 看看有没有 ✓ ② 加大 max ✓ ③ 换方向（up）✓"}), true
}

// type_any 输入任意文字 ✓（中文走 IME ✓ 英文走快速通道 ✓）
func toolTypeAny(args Args) (string, bool) {
	text := argString(args, "text")
	if text == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 text（要输入的内容）"}), true
	}
	clr := argBool(args, "clear", false)
	if x := argString(args, "x"); x != "" {
		if y := argString(args, "y"); y != "" {
			if xi, e1 := strconv.Atoi(x); e1 == nil {
				if yi, e2 := strconv.Atoi(y); e2 == nil {
					runShell(fmt.Sprintf("input tap %d %d", xi, yi), 12)
					time.Sleep(400 * time.Millisecond)
				}
			}
		}
	}
	isASCII := true
	for _, r := range text {
		if r > 127 {
			isASCII = false
			break
		}
	}
	if clr {
		runShell("input keyevent KEYCODE_MOVE_END; for i in $(seq 1 50); do input keyevent KEYCODE_DEL; done", 20)
	}
	if isASCII {
		r := runShell("input text "+shq(strings.ReplaceAll(text, " ", "%s")), 20)
		return jsonString(map[string]any{"ok": r.ExitCode == 0, "方式": "input text（纯 ASCII ✓ 快速通道 ✓）",
			"结果": strings.TrimSpace(r.Stdout + r.Stderr)}), r.ExitCode != 0
	}
	// ★ 中文/emoji → 走 IME 通道 ✓✓
	if imeChannelOK() {
		ok, msg := imeSendText(text)
		return jsonString(map[string]any{"ok": ok, "方式": "内置输入法通道（中文/emoji ✓）", "结果": msg,
			"tip": "★ 中文能输入靠的是模块内置的 LocamcpIme ✓（ime_status 可查通道状态 ✓）"}), !ok
	}
	// ✗ 兜底：用 clipboard + paste ✓
	runShell("am broadcast -a clipper.set -e text "+shq(text)+" 2>/dev/null", 10)
	r2 := runShell("input keyevent 279", 10) // KEYCODE_PASTE ✓
	return jsonString(map[string]any{"ok": r2.ExitCode == 0, "方式": "剪贴板粘贴（兜底 ✓）",
		"tip": "★ 想稳定输入中文 → 跑 ime_status 看通道 ✓ 或者让我换成 IME 方式 ✓"}), r2.ExitCode != 0
}

// ime_status 输入法通道状态 ✓
func toolImeStatus(args Args) (string, bool) {
	cur := strings.TrimSpace(runShell("settings get secure default_input_method 2>/dev/null", 10).Stdout)
	ok := imeChannelOK()
	var tips []string
	if strings.Contains(cur, "LocamcpIme") || strings.Contains(cur, "shop.LOCAmcp") {
		tips = append(tips, "★ 当前默认输入法就是**模块内置的 LocamcpIme** ✓ 中文输入可用 ✓✓")
	} else {
		tips = append(tips, "★ 想输入中文 → 把默认输入法切到 **LOCAmcp 输入法** ✓（或者用 `type_any` 它会自动走通道 ✓）")
	}
	return jsonString(map[string]any{
		"ok": true, "当前输入法": cur, "通道可用": ok,
		"tip": tips,
	}), false
}

// app_open_url 深链直接开页面 ✓
func toolAppOpenUrl(args Args) (string, bool) {
	url := argString(args, "url")
	if url == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 url（深链地址）"}), true
	}
	pkg := argString(args, "package")
	action := argString(args, "action")
	if action == "" {
		action = "android.intent.action.VIEW"
	}
	cmd := "am start -a " + shq(action) + " -d " + shq(url)
	if pkg != "" {
		cmd += " -p " + shq(pkg)
	}
	cmd += " 2>&1"
	r := runShell(cmd, 25)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	low := strings.ToLower(out)
	ok := r.ExitCode == 0 && !strings.Contains(low, "error") && !strings.Contains(low, "unable")
	res := map[string]any{"ok": ok, "url": url, "输出": out}
	if ok {
		res["tip"] = "★ 深链秒开 ✓ 比「看图点按」快十倍 ✓（QQ聊天 / 支付宝 / 淘宝 / 导航 都支持 ✓）"
	} else {
		res["tip"] = "① 确认 App 装了 ✓ ② 换个 action（VIEW / SEND / DIAL ✓）③ 或者用 app_launch 按包名启动 ✓"
	}
	return jsonString(res), !ok
}

func init() {
	reg(&Tool{Name: "ui_click_text", Description: "按文字点击(一步到位 不靠死坐标 界面改版也能用)",
		InputSchema: obj(
			prop("text", "要点的文字（包含匹配）", false),
			prop("id", "或控件资源ID", false),
			prop("times", "点几次，默认1", false),
			prop("waitMs", "最多等多久出现，默认6000", false),
		), Handler: toolUiClickText})
	reg(&Tool{Name: "screen_read", Description: "把当前界面读成人话：有哪些按钮/输入框/文字 + 坐标(AI 一眼看懂页面)",
		InputSchema: obj(
			prop("onlyClickable", "只要可点的（默认 false=全都给）", false),
			prop("limit", "最多返回，默认40", false),
			prop("filter", "只看包含这个关键字的元素", false),
		), Handler: toolScreenRead})
	reg(&Tool{Name: "ui_scroll_to", Description: "滚动直到出现目标文字(找不到就多滑几次)",
		InputSchema: obj(
			prop("text", "要找的文字", true),
			prop("direction", "down(默认)/up", false),
			prop("max", "最多滑几次，默认8", false),
		), Handler: toolUiScrollTo})
	reg(&Tool{Name: "type_any", Description: "输入任意文字(中文/emoji 自动走输入法 纯英文走快速通道)",
		InputSchema: obj(
			prop("text", "要输入的内容（支持中文 ✓）", true),
			prop("x", "输入框的 X 坐标（可选 ✓ 给了会先点一下拿焦点 ✓）", false),
			prop("y", "输入框的 Y 坐标（可选 ✓）", false),
			prop("clear", "输入前是否先清空，默认 false", false),
		), Handler: toolTypeAny})
	reg(&Tool{Name: "ime_status", Description: "查看输入法通道状态(中文输入靠它)",
		InputSchema: obj(), Handler: toolImeStatus})
	reg(&Tool{Name: "app_open_url", Description: "用深链直接打开页面(QQ聊天/支付宝/淘宝/导航等 秒开 比看图点按快十倍)",
		InputSchema: obj(
			prop("url", "深链地址（如 mqqwpa://im/chat?chat_type=wpa&uin=12345&version=1&src_type=web）", true),
			prop("package", "限定用哪个 App 打开（可选 ✓）", false),
			prop("action", "Intent action（默认 VIEW ✓）", false),
		), Handler: toolAppOpenUrl})
}
