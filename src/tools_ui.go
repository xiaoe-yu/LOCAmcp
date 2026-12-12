package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func init() {
	reg(&Tool{Name: "ui_dump", Description: "获取当前界面的控件树（uiautomator）", InputSchema: obj(
		prop("raw", "是否返回原始 XML，默认 false", false),
	), Handler: toolUIDump})
	reg(&Tool{Name: "ui_find", Description: "在当前界面查找控件并返回坐标中心", InputSchema: obj(
		prop("text", "控件文本（包含匹配）", false),
		prop("resourceId", "控件资源ID（包含匹配）", false),
		prop("className", "控件类名（包含匹配）", false),
		prop("limit", "最多返回，默认20", false),
	), Handler: toolUIFind})
	reg(&Tool{Name: "ui_click", Description: "按文本/ID/类名查找控件并点击其中心", InputSchema: obj(
		prop("text", "控件文本", false),
		prop("resourceId", "控件资源ID", false),
		prop("className", "控件类名", false),
	), Handler: toolUIClick})
}

type uiNode struct {
	Text        string   `xml:"text,attr"`
	ContentDesc string   `xml:"content-desc,attr"`
	Hint        string   `xml:"hint,attr"`
	Resource    string   `xml:"resource-id,attr"`
	Class       string   `xml:"class,attr"`
	Package     string   `xml:"package,attr"`
	Clickable   string   `xml:"clickable,attr"`
	Bounds      string   `xml:"bounds,attr"`
	Nodes       []uiNode `xml:"node"`
}

// uiBrief 取前 n 个字符（按字符，不按字节 ✓ 中文不会截半）
func uiBrief(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

// uiFindResult ★ 2026-09-30 新增：ui_find 的返回包装
// 找不到时不再只回一个空的 found:0 ✗（那等于让 AI 抓瞎）
// → 顺手把「当前屏幕上真实存在的文字」列 8 条出来 ✓ AI 可以直接拿它重试 ✓
func uiFindResult(out []map[string]any, nodes []uiNode) map[string]any {
	m := map[string]any{"found": len(out), "nodes": out}
	if len(out) == 0 {
		m["tip"] = "没匹配到 ✗ 下面是当前屏幕上真实存在的文字，可直接拿来重试"
		sug := []string{}
		for i := range nodes {
			t := nodes[i].Text
			if strings.TrimSpace(t) == "" {
				t = nodes[i].ContentDesc
			}
			t = uiBrief(t, 24)
			if t != "" {
				sug = append(sug, t)
			}
			if len(sug) >= 8 {
				break
			}
		}
		m["候选文字"] = sug
	}
	return m
}

type uiXML struct {
	Nodes []uiNode `xml:"node"`
}

// flattenUI 把树拍平（★ 2026-09-30 修 bug：拍平时**必须清空子节点** ✗）
//   旧代码把带子树的节点直接塞进扁平列表 → 后面 uiWalk / ueFlat 又递归一次 ✗
//   → 同一个节点会被它的每一层祖先各带一遍 ✗✗
//   实测：ui_find(resourceId="chat_input") 返回 12 条一模一样的节点（= 12 层祖先）
//         把 limit 吃满 → 真正的目标反而被挤掉 → 表现为「找不到控件」✗
func flattenUI(nodes []uiNode, out *[]uiNode) {
	for _, n := range nodes {
		kids := n.Nodes
		n.Nodes = nil
		*out = append(*out, n)
		if len(kids) > 0 {
			flattenUI(kids, out)
		}
	}
}

func parseBounds(s string) (int, int, int, int, bool) {
	re := regexp.MustCompile("\\[(\\d+),(\\d+)\\]\\[(\\d+),(\\d+)\\]")
	m := re.FindStringSubmatch(s)
	if len(m) != 5 {
		return 0, 0, 0, 0, false
	}
	x1, _ := strconv.Atoi(m[1])
	y1, _ := strconv.Atoi(m[2])
	x2, _ := strconv.Atoi(m[3])
	y2, _ := strconv.Atoi(m[4])
	return x1, y1, x2, y2, true
}

func uiDumpOnce() ([]uiNode, string, error) {
	// ★ 2026-11-28：优先走常驻守护（约 190ms；`uiautomator dump` 要 2170ms ✗）
	//   守护不可用（没装 APK / 被 ROM 限制）就自动走下面的老路 ✓ 功能不降级
	if data, derr := uidDumpOnce(); derr == nil && len(data) > 0 {
		var doc uiXML
		if xml.Unmarshal(data, &doc) == nil {
			var all []uiNode
			flattenUI(doc.Nodes, &all)
			if len(all) > 0 {
				return all, string(data), nil
			}
		}
	}
	p := fmt.Sprintf("/data/local/tmp/ui_%d.xml", time.Now().UnixNano())
	r := runShell("uiautomator dump "+shq(p)+" 2>&1", 40)
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, strings.TrimSpace(r.Stdout + r.Stderr), err
	}
	var doc uiXML
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, string(data), err
	}
	var all []uiNode
	flattenUI(doc.Nodes, &all)
	os.Remove(p)
	return all, string(data), nil
}

// matchUI 文本匹配（★ 2026-09-30：content-desc / hint 也要参与 ✓）
//   很多 App（Jetpack Compose、自绘 UI、无障碍做得好）**根本不填 text** ✗
//   文字全在 content-desc 里 → 旧版 matchUI 只比 text/resource-id/class → 永远找不到 ✗
func matchUI(n uiNode, text, rid, cls string) bool {
	if text != "" {
		if strings.Contains(n.Text, text) ||
			strings.Contains(n.ContentDesc, text) ||
			strings.Contains(n.Hint, text) {
			return true
		}
	}
	if rid != "" && strings.Contains(n.Resource, rid) {
		return true
	}
	if cls != "" && strings.Contains(n.Class, cls) {
		return true
	}
	return false
}

// ============================================================================
// 2026-09-25 修（反馈 #6：ui_click 老说「找不到控件」）
//   原因 ①：只 dump 一次就下结论 ✗ 页面还没加载完就报找不到 ✗
//          → 改成带等待重试（默认等 5 秒，每 600ms 重读一次 ✓）
//   原因 ②：命中文字的那个控件往往**本身不可点**（TextView 在列表行里面 ✓）
//          → 改成优先点「可点的祖先控件」✓ 找不到祖先才点自己 ✓
//   原因 ③：坐标解析失败被 `continue` 悄悄吞掉 ✗ 最后还报「未找到」✗ 骗人 ✗
//          → 改成逐个候选试 ✓ 真找不到就把「找到了但坐标无效」说清楚 ✓
// ============================================================================

type uiPick struct {
	node  *uiNode
	click *uiNode // 可点的祖先（含自己）；nil = 这整条链上都不可点
}

// uiWalk 深度优先收集命中节点，同时把「最近的客点祖先」一起记下来
func uiWalk(nodes []uiNode, match func(uiNode) bool, clickAncestor *uiNode, out *[]uiPick) {
	for i := range nodes {
		anc := clickAncestor
		if nodes[i].Clickable == "true" {
			anc = &nodes[i]
		}
		if match(nodes[i]) {
			*out = append(*out, uiPick{node: &nodes[i], click: anc})
		}
		if len(nodes[i].Nodes) > 0 {
			uiWalk(nodes[i].Nodes, match, anc, out)
		}
	}
}

func uiBestPick(nodes []uiNode, text, rid, cls string) (*uiPick, int, int, bool) {
	var picks []uiPick
	uiWalk(nodes, func(n uiNode) bool { return matchUI(n, text, rid, cls) }, nil, &picks)
	if len(picks) == 0 {
		return nil, 0, 0, false
	}
	// ① 优先：链上有可点控件的 ✓（按命中顺序取第一个）
	for i := range picks {
		if picks[i].click == nil {
			continue
		}
		if cx, cy, ok := ueCenter(picks[i].click.Bounds); ok {
			return &picks[i], cx, cy, true
		}
	}
	// ② 退而求其次：命中控件自己有坐标 ✓
	for i := range picks {
		if cx, cy, ok := ueCenter(picks[i].node.Bounds); ok {
			return &picks[i], cx, cy, true
		}
	}
	// ③ 命中了但坐标都无效 ✓
	return &picks[0], 0, 0, false
}

func toolUIDump(args Args) (string, bool) {
	nodes, raw, err := uiDumpNodes()
	if err != nil && len(nodes) == 0 {
		return jsonString(map[string]any{"error": "uiautomator dump 失败: " + err.Error(), "output": raw}), true
	}
	res := map[string]any{"nodes": len(nodes)}
	if argBool(args, "raw", false) {
		if len(raw) > 20000 {
			raw = raw[:20000] + "...(截断)"
		}
		res["xml"] = raw
	}
	return jsonString(res), false
}

func toolUIFind(args Args) (string, bool) {
	text := argString(args, "text")
	rid := argString(args, "resourceId")
	cls := argString(args, "className")
	if text == "" && rid == "" && cls == "" {
		return jsonString(map[string]any{"error": "至少提供 text/resourceId/className"}), true
	}
	limit := argInt(args, "limit", 20)
	nodes, _, err := uiDumpNodes()
	if err != nil && len(nodes) == 0 {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	var picks []uiPick
	// ★ 2026-09-30 修复：加等待重试（最多等 5 秒，每 600ms 重 dump 一次 ✓）
	//   页面还在动（列表滚动 / 动画 / 内容流式刷新）时，一次 dump 就下结论会误报「找不到」✗
	deadline := time.Now().Add(5 * time.Second)
	for {
		uiWalk(nodes, func(n uiNode) bool { return matchUI(n, text, rid, cls) }, nil, &picks)
		if len(picks) > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(600 * time.Millisecond)
		if n2, _, e2 := uiDumpNodes(); e2 == nil || len(n2) > 0 {
			nodes = n2
		}
	}
	out := []map[string]any{}
	for i := range picks {
		n := picks[i].node
		item := map[string]any{
			"text": n.Text, "resourceId": n.Resource, "class": n.Class,
			"clickable": n.Clickable, "bounds": n.Bounds,
		}
		if cx, cy, ok := ueCenter(n.Bounds); ok {
			item["centerX"] = cx
			item["centerY"] = cy
		}
		// ★ 命中的是不可点控件时，把「该点哪」一起给出来 ✓（AI 直接 input_tap 用得上）
		if n.Clickable != "true" && picks[i].click != nil {
			if cx, cy, ok := ueCenter(picks[i].click.Bounds); ok {
				item["可按这里"] = map[string]any{
					"class": picks[i].click.Class, "resourceId": picks[i].click.Resource,
					"text": picks[i].click.Text, "centerX": cx, "centerY": cy,
				}
			}
		}
		out = append(out, item)
		if len(out) >= limit {
			break
		}
	}
	return jsonString(uiFindResult(out, nodes)), false
}

func toolUIClick(args Args) (string, bool) {
	text := argString(args, "text")
	rid := argString(args, "resourceId")
	cls := argString(args, "className")
	if text == "" && rid == "" && cls == "" {
		return jsonString(map[string]any{"error": "至少提供 text/resourceId/className"}), true
	}
	deadline := time.Now().Add(5 * time.Second)
	var (
		sawMatch  bool
		lastBad   string
	)
	for {
		nodes, _, err := uiDumpNodes()
		if err != nil && len(nodes) == 0 {
			if time.Now().After(deadline) {
				return jsonString(map[string]any{"error": "读界面失败（要 root ✓）: " + err.Error()}), true
			}
			time.Sleep(600 * time.Millisecond)
			continue
		}
		pick, cx, cy, ok := uiBestPick(nodes, text, rid, cls)
		if pick != nil {
			sawMatch = true
			if ok {
				target := pick.node
				usedAncestor := false
				if pick.click != nil {
					target = pick.click
					usedAncestor = target != pick.node
				}
				r := runShell(fmt.Sprintf("input tap %d %d", cx, cy), 15)
				return jsonString(map[string]any{
					"ok":     r.ExitCode == 0,
					"text":   target.Text,
					"resourceId": target.Resource,
					"class":  target.Class,
					"tapped": fmt.Sprintf("%d,%d", cx, cy),
					"说明":     map[bool]string{true: "命中的控件本身不可点 → 点了它外面可点的控件 ✓", false: "命中的控件本身可点 ✓"}[usedAncestor],
				}), false
			}
			lastBad = pick.node.Bounds
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(600 * time.Millisecond)
	}
	if sawMatch {
		return jsonString(map[string]any{
			"error": "找到了控件但坐标无效（bounds=" + lastBad + "）→ 可以先用 screen_read 看看页面 ✓ 或者用 input_tap 直接给坐标 ✓",
		}), true
	}
	return jsonString(map[string]any{
		"error": "等了 5 秒也没等到这个控件",
		"找过":    map[string]string{"text": text, "resourceId": rid, "className": cls},
		"提示":    "先用 screen_read 看看当前页面上到底有什么 ✓（可能页面还没到 / 文字不一样 / 是游戏画布类界面 ✓）",
	}), true
}

// ============================================================================
// 界面树缓存（2026-11-28 新增 ✓ 性能优化）
// ------------------------------------------------------------
// 实测（LG G820N / Android 15）：uiautomator dump 单次约 2.2 秒 ✗
//   而「ui_find 找到 → ui_click 去点」这种再正常不过的搭配会 dump 两次 = 4.4 秒 ✗
//   AI 一次界面操作里调用 screen_read / ui_find / ui_click 各一次 → 6.6 秒全是重复活 ✗
//
// ★ 做法：dump 结果缓存 700ms，任何输入/启动命令执行后立刻让缓存失效 ✓
//   · 失效点挂在 runShell 里（input … / am … 一律失效）✓ 单点覆盖所有动作路径 ✓
//   · 700ms 内没有输入也没有 am 命令 → 界面不可能被我们改动 ✓
//   · 只是读屏/找控件的工具（screen_read / ui_find / ui_dump）因此几乎零开销 ✓
//   · dump 失败【不缓存】✗ 下次照常重试 ✓
// ★ 风险边界：App 自己在 700ms 内跳页（推送/自动跳转）时，拿到的是旧树 ✓
//   但点击仍走 uiBestPick 的坐标校验 + 失败重试 ✓ 不会点错到完全不同位置 ✗
// ============================================================================
const uiCacheTTL = 700 * time.Millisecond

var (
	uiCacheMu    sync.Mutex
	uiCacheAt    time.Time
	uiCacheGen   uint64
	uiCacheNodes []uiNode
	uiCacheRaw   string
	uiGen        atomic.Uint64
)

// uiInvalidateCache 让界面树缓存立刻失效（任何会改变界面的动作后都必须调）
func uiInvalidateCache() { uiGen.Add(1) }

// uiDumpNodes 带重试（部分设备息屏/动画时会报 could not get idle state）
// ★ 带 700ms 缓存 ✓ 命中时直接返回上次的树（0 毫秒）
func uiDumpNodes() ([]uiNode, string, error) {
	uiCacheMu.Lock()
	if !uiCacheAt.IsZero() && uiCacheGen == uiGen.Load() && time.Since(uiCacheAt) < uiCacheTTL {
		n, r := uiCacheNodes, uiCacheRaw
		uiCacheMu.Unlock()
		return n, r, nil
	}
	uiCacheMu.Unlock()

	var nodes []uiNode
	var raw string
	var err error
	for i := 0; i < 3; i++ {
		nodes, raw, err = uiDumpOnce()
		if err == nil && len(nodes) > 0 {
			uiCacheMu.Lock()
			uiCacheAt, uiCacheGen, uiCacheNodes, uiCacheRaw = time.Now(), uiGen.Load(), nodes, raw
			uiCacheMu.Unlock()
			return nodes, raw, nil
		}
		time.Sleep(700 * time.Millisecond)
	}
	return nodes, raw, err
}
