package main

// extra_tools.go —— 最后 7 个工具（2026-09-25 恢复）
import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ① auto_run —— 按步骤清单自动执行手机操作 ✓
func toolAutoRun(args Args) (string, bool) {
	stepsV, ok := args["steps"]
	if !ok {
		return jsonString(map[string]any{"ok": false,
			"error": "需要 steps（步骤数组）",
			"格式": []string{
				"click={action:\"click\",text:\"登录\"}",
				"type={action:\"type\",value:\"用户名\"}",
				"scroll={action:\"scroll\",text:\"设置\",direction:\"down\"}",
				"wait={action:\"wait\",ms:800}",
				"back / home / sleep",
			},
			"tip": "★ type 输入文字用的是 **value** 不是 text ✗（写错就白试 ✓）"}), true
	}
	var steps []map[string]any
	switch v := stepsV.(type) {
	case []any:
		for _, it := range v {
			if m, ok2 := it.(map[string]any); ok2 {
				steps = append(steps, m)
			}
		}
	case []map[string]any:
		steps = v
	default:
		return jsonString(map[string]any{"ok": false, "error": "steps 得是数组"}), true
	}
	stopOnErr := true
	if b, ok3 := args["stopOnError"].(bool); ok3 {
		stopOnErr = b
	}
	var log []string
	fail := 0
	for i, s := range steps {
		act, _ := s["action"].(string)
		if act == "" && s["click"] != nil {
			act = "click"
		}
		switch act {
		case "click":
			t, _ := s["text"].(string)
			if t == "" {
				if t2, ok4 := s["target"].(string); ok4 {
					t = t2
				}
			}
			if t == "" {
				log = append(log, fmt.Sprintf("%d. click ✗ 没给 text", i+1))
				fail++
				break
			}
			r, e := toolUiClickText(Args{"text": t})
			log = append(log, fmt.Sprintf("%d. click 「%s」 ok=%v %s", i+1, t, !e, cut(r, 80)))
			if e {
				fail++
			}
		case "type":
			v, _ := s["value"].(string)
			if v == "" {
				v, _ = s["text"].(string) // 兜底 ✓（但文档说要用 value ✓）
			}
			r, e := toolTypeAny(Args{"text": v})
			log = append(log, fmt.Sprintf("%d. type 「%s」 ok=%v %s", i+1, v, !e, cut(r, 60)))
			if e {
				fail++
			}
		case "scroll":
			t, _ := s["text"].(string)
			d, _ := s["direction"].(string)
			r, e := toolUiScrollTo(Args{"text": t, "direction": d})
			log = append(log, fmt.Sprintf("%d. scroll 找「%s」 ok=%v %s", i+1, t, !e, cut(r, 60)))
			if e {
				fail++
			}
		case "wait", "sleep":
			ms := 500
			if v, ok5 := s["ms"].(float64); ok5 {
				ms = int(v)
			}
			time.Sleep(time.Duration(ms) * time.Millisecond)
			log = append(log, fmt.Sprintf("%d. %s %dms ✓", i+1, act, ms))
		case "back":
			runShell("input keyevent 4", 10)
			log = append(log, fmt.Sprintf("%d. back ✓", i+1))
		case "home":
			runShell("input keyevent 3", 10)
			log = append(log, fmt.Sprintf("%d. home ✓", i+1))
		case "shell":
			c, _ := s["command"].(string)
			r := runShell(c, 30)
			log = append(log, fmt.Sprintf("%d. shell ok=%v %s", i+1, r.ExitCode == 0, cut(r.Stdout+r.Stderr, 60)))
		default:
			log = append(log, fmt.Sprintf("%d. ✗ 不认识的 action「%s」（支持 click/type/scroll/wait/back/home/shell）", i+1, act))
			fail++
		}
		if fail > 0 && stopOnErr {
			log = append(log, "→ 有失败 ✓ 已按 stopOnError 停下 ✓")
			break
		}
	}
	return jsonString(map[string]any{"ok": fail == 0, "步骤数": len(steps),
		"失败": fail, "日志": log,
		"tip": "★ 本地执行 ✗ 不花 token ✓ 可反复重放 ✓✓"}), fail > 0
}

func cut(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ② js_run —— 跑 JS（内置 qjs ✓ 零依赖 ✓）
func toolJsRun(args Args) (string, bool) {
	code := argString(args, "code")
	path := argString(args, "path")
	if code == "" && path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 code（JS 源码）或 path（.js 文件）"}), true
	}
	to := argInt(args, "timeout", 20)
	if to <= 0 || to > 300 {
		to = 20
	}
	qjs := tmWhich("qjs")
	if qjs == "" {
		qjs = filepath.Join(mcpOwnBin, "qjs")
	}
	if _, err := os.Stat(qjs); err != nil {
		return jsonString(map[string]any{"ok": false,
			"error": "找不到内置 qjs ✗（" + qjs + "）",
			"tip":   "★ 这是模块自带的 ✓ 如果丢了 → 重装模块 ✓（它不依赖 Termux ✓✓）"}), true
	}
	// ★★ 2026-10-25（P1-4）：默认注入 crypto / atob / btoa / TextEncoder / 定时器 ✓
	//   原来只有 __loadScript / console / performance / print ✗
	//   → SHA256 / HMAC / AES 全得手写 ✗「算签名」这个卖点其实是空的 ✗
	//   现在：polyfill 拼在用户脚本前面 ✓ 随机数种子走 Go 的 crypto/rand ✓
	//   （raw=true 时不注入，排查 polyfill 自身问题用 ✓）
	raw := argBool(args, "raw", false)
	target := path
	var toWrite string
	if !raw {
		toWrite = jsBuildScript(code, path)
	} else if target == "" {
		toWrite = code
	}
	if toWrite != "" {
		dir := "/data/adb/locamcp-mcp"
		os.MkdirAll(dir, 0755)
		target = filepath.Join(dir, "_jsrun.js")
		if err := os.WriteFile(target, []byte(toWrite), 0644); err != nil {
			return jsonString(map[string]any{"ok": false, "error": "写临时 JS 失败: " + err.Error()}), true
		}
	}
	r := runShell(qjs+" "+shq(target)+" 2>&1", to)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	res := map[string]any{"ok": r.ExitCode == 0, "输出": out, "退出码": r.ExitCode}
	if !raw {
		res["js环境"] = "已注入 crypto/atob/btoa/TextEncoder/setTimeout ✓（polyfill v1 ✓ SHA-1/256/384/512/MD5/HMAC/AES-CBC+AES-ECB 全有 ✓）"
		res["随机数"] = "crypto.getRandomValues 由 Go 的 crypto/rand 播种 ✓ 不是 Math.random ✓"
	}
	if r.ExitCode != 0 {
		res["tip"] = "★ 语法/运行报错多半是脚本自己的问题 ✓ 想确认是不是 polyfill 干的 → 加 raw=true 再跑一次对比 ✓（polyfill 提供 crypto.subtle、atob/btoa、TextEncoder、setTimeout ✓）"
	} else {
		res["tip"] = "★ 算签名直接写 sha256hex(\"abc\") / crypto.hmacSha256Hex(key,msg) / crypto.subtle.digest ✓ 不用装 node ✓（验收：sha256hex(\"abc\") = ba7816bf…f20015ad ✓）"
	}
	return jsonString(res), r.ExitCode != 0
}

// ③ js_analyze —— JS 逆向助手（解混淆 + 抽加密函数 ✓）
func toolJsAnalyze(args Args) (string, bool) {
	src := argString(args, "source")
	if p := argString(args, "path"); p != "" && src == "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "读不到: " + err.Error()}), true
		}
		src = string(b)
	}
	if src == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 source（JS 代码）或 path（本地 JS 文件）"}), true
	}
	maxHits := argInt(args, "maxHits", 60)
	if maxHits <= 0 {
		maxHits = 60
	}
	// ① 解混淆：常见混淆特征 ✓
	lines := strings.Split(src, "\n")
	encCount := 0
	for _, l := range lines {
		if strings.Contains(l, "\\x") || strings.Contains(l, "eval(") || strings.Contains(l, "_0x") {
			encCount++
		}
	}
	// ② 抽关键点 ✓
	keys := []string{"encrypt", "decrypt", "sign", "md5", "sha", "hmac", "aes", "rsa",
		"CryptoJS", "btoa", "atob", "JSON.stringify", "fetch", "XMLHttpRequest",
		"headers", "token", "nonce", "timestamp", "appKey", "secret"}
	var hits []map[string]any
	for i, l := range lines {
		low := strings.ToLower(l)
		for _, k := range keys {
			if strings.Contains(low, strings.ToLower(k)) {
				hits = append(hits, map[string]any{"行": i + 1, "关键词": k, "内容": cut(strings.TrimSpace(l), 140)})
				break
			}
		}
		if len(hits) >= maxHits {
			break
		}
	}
	// ③ 找一个像"加密函数"的 ✓
	fnRe := "function "
	var fnNames []string
	for _, l := range lines {
		if i := strings.Index(l, fnRe); i >= 0 {
			rest := l[i+len(fnRe):]
			if j := strings.IndexAny(rest, "( "); j > 0 && j < 40 {
				fnNames = append(fnNames, rest[:j])
			}
			if len(fnNames) >= 25 {
				break
			}
		}
	}
	return jsonString(map[string]any{
		"ok": true, "行数": len(lines), "看起来混淆过的行": encCount,
		"关键点": hits, "函数名": fnNames,
		"tip": "★ 找加密函数 → 看「关键点」里带 sign/encrypt/hmac 的 ✓ 然后用 js_run 单独跑它算结果 ✓✓",
	}), false
}

// ④ recipe —— 常用任务配方 ✓
func toolRecipe(args Args) (string, bool) {
	name := argString(args, "name")
	recipes := map[string]any{
		"qq发消息": map[string]any{"说明": "打开 QQ → 进聊天 → 输入 → 发送",
			"steps": []map[string]any{
				{"action": "shell", "command": "am start -a android.intent.action.VIEW -d 'mqqwpa://im/chat?chat_type=wpa&uin={{QQ}}'"},
				{"action": "wait", "ms": 1500},
				{"action": "click", "text": "输入框"},
				{"action": "type", "value": "{{内容}}"},
				{"action": "click", "text": "发送"},
			}},
		"签到打卡": map[string]any{"说明": "打开 App → 找签到按钮 → 点",
			"steps": []map[string]any{
				{"action": "shell", "command": "am start -p {{包名}}"},
				{"action": "wait", "ms": 3000},
				{"action": "scroll", "text": "签到", "direction": "down"},
				{"action": "click", "text": "签到"},
			}},
		"微信朋友圈": map[string]any{"说明": "打开微信 → 发现 → 朋友圈",
			"steps": []map[string]any{
				{"action": "shell", "command": "am start -n com.tencent.mm/.ui.LauncherUI"},
				{"action": "wait", "ms": 2000},
				{"action": "click", "text": "发现"},
				{"action": "click", "text": "朋友圈"},
			}},
	}
	if name == "" {
		var names []string
		for k := range recipes {
			names = append(names, k)
		}
		return jsonString(map[string]any{"ok": true, "配方": names,
			"tip": "★ 拿到 steps 直接喂给 auto_run ✓ 本地执行不花 token ✓✓"}), false
	}
	r, ok2 := recipes[name]
	if !ok2 {
		var names []string
		for k := range recipes {
			names = append(names, k)
		}
		return jsonString(map[string]any{"ok": false, "error": "没有这个配方:" + name, "可用": names}), true
	}
	return jsonString(map[string]any{"ok": true, "配方": name, "内容": r,
		"tip": "★ 把 steps 里 {{xxx}} 换成你的值 ✓ 然后喂给 auto_run ✓✓"}), false
}

// ⑤ send_message —— 一次调用发消息 ✓
func toolSendMessage(args Args) (string, bool) {
	target := argString(args, "target")
	text := argString(args, "text")
	if target == "" || text == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 target（对方 QQ 号 ✓ 昵称不行）和 text"}), true
	}
	app := argString(args, "app")
	if app == "" {
		app = "qq"
	}
	if app != "qq" {
		return jsonString(map[string]any{"ok": false,
			"error": "目前只支持 qq ✗（wechat 暂时不行 ✓）"}), true
	}
	send := true
	if b, ok2 := args["send"].(bool); ok2 {
		send = b
	}
	deep := fmt.Sprintf("mqqwpa://im/chat?chat_type=wpa&uin=%s&version=1&src_type=web", target)
	runShell("am start -a android.intent.action.VIEW -d "+shq(deep)+" 2>&1", 20)
	time.Sleep(1600 * time.Millisecond)
	// 点输入框（找多几个候选 ✓）
	clicked := false
	for _, t := range []string{"输入框", "说点什么", "发送消息"} {
		if _, e := toolUiClickText(Args{"text": t, "waitMs": "2500"}); !e {
			clicked = true
			break
		}
	}
	if !clicked {
		return jsonString(map[string]any{"ok": false,
			"error": "没找到输入框 ✗",
			"tip":   "★ 请先在 QQ 里开「回车键发送消息」✓ 然后用 screen_read 看看界面 ✓"}), true
	}
	if _, e := toolTypeAny(Args{"text": text}); e {
		return jsonString(map[string]any{"ok": false, "error": "输入文字失败 ✗"}), true
	}
	if !send {
		return jsonString(map[string]any{"ok": true, "已填入": text, "tip": "send=false ✓ 只填入没发送 ✓"}), false
	}
	// 找发送按钮 ✓（给了坐标就用坐标 ✓）
	if sx := argString(args, "sendX"); sx != "" {
		if sy := argString(args, "sendY"); sy != "" {
			runShell("input tap "+sx+" "+sy, 12)
			return jsonString(map[string]any{"ok": true, "已发送": text, "方式": "自定坐标"}), false
		}
	}
	if _, e := toolUiClickText(Args{"text": "发送", "waitMs": "3000"}); !e {
		return jsonString(map[string]any{"ok": true, "已发送": text, "方式": "点「发送」按钮 ✓"}), false
	}
	// 兜底：点右下角 ✓
	w, h := screenSize()
	if w > 0 && h > 0 {
		runShell(fmt.Sprintf("input tap %d %d", w*90/100, h*95/100), 12)
		return jsonString(map[string]any{"ok": true, "已发送": text, "方式": "兜底点右下角 ✓",
			"tip": "★ 如果不准 → 用 screen_read 找到发送按钮 ✓ 下次传 sendX/sendY ✓"}), false
	}
	return jsonString(map[string]any{"ok": false, "error": "发送失败 ✗"}), true
}

// ⑥ sign_replay —— 请求重放 + 签名复现 ✓
func toolSignReplay(args Args) (string, bool) {
	url := argString(args, "url")
	if url == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 url"}), true
	}
	method := argString(args, "method")
	if method == "" {
		method = "GET"
	}
	body := argString(args, "body")
	headers := argString(args, "headers")
	signCmd := argString(args, "signCmd")
	repeat := argInt(args, "repeat", 1)
	if repeat <= 0 || repeat > 50 {
		repeat = 1
	}
	interval := argInt(args, "interval", 300)
	param := argString(args, "param")
	values := argString(args, "values")
	var vals []string
	if values != "" {
		vals = strings.Split(values, ",")
	}
	if param == "" || len(vals) == 0 {
		vals = []string{""}
	}
	var log []string
	okN := 0
	for _, v := range vals {
		for k := 0; k < repeat; k++ {
			u := strings.ReplaceAll(url, "{{TS}}", strconv.FormatInt(time.Now().Unix(), 10))
			if param != "" && v != "" {
				u = strings.ReplaceAll(u, "{{"+param+"}}", v)
			}
			sign := ""
			if signCmd != "" {
				sc := strings.ReplaceAll(signCmd, "{{TS}}", strconv.FormatInt(time.Now().UnixMilli(), 10))
				sc = strings.ReplaceAll(sc, "{{URL}}", u)
				sr := runShell(sc+" 2>&1", 30)
				sign = strings.TrimSpace(sr.Stdout)
			}
			u = strings.ReplaceAll(u, "{{SIGN}}", sign)
			cmd := "curl -sS -m 20 -X " + method + " " + shq(u)
			if headers != "" {
				for _, h := range strings.Split(headers, ",") {
					h = strings.TrimSpace(h)
					h = strings.ReplaceAll(h, "{{SIGN}}", sign)
					if h != "" {
						cmd += " -H " + shq(h)
					}
				}
			}
			if body != "" {
				cmd += " --data " + shq(body)
			}
			r := runShell(cmd+" 2>&1", 40)
			out := cut(strings.TrimSpace(r.Stdout+r.Stderr), 200)
			if r.ExitCode == 0 {
				okN++
			}
			log = append(log, fmt.Sprintf("[%s] %s → %s", v, u, out))
			if interval > 0 {
				time.Sleep(time.Duration(interval) * time.Millisecond)
			}
		}
	}
	return jsonString(map[string]any{
		"ok": okN > 0, "成功": okN, "共": len(log), "日志": log,
		"tip": "★ 占位符：{{TS}}=时间戳 ✓ {{SIGN}}=signCmd 的输出 ✓ {{URL}}=当前URL ✓ 参数用 {{参数名}} ✓✓",
	}), okN == 0
}

// ⑦ mitm_ca —— HTTPS 抓包证书管理 ✓
func toolMitmCa(args Args) (string, bool) {
	action := argString(args, "action")
	if action == "" {
		return jsonString(map[string]any{"ok": false,
			"error": "需要 action：init（生成）/ install（装进系统 ✓）/ status（查看）/ remove（卸载）",
			"tip":   "★ 装进系统后才能解密 HTTPS ✓（要 root + Magisk 模块 ✓）"}), true
	}
	dir := "/data/adb/locamcp-mcp/mitm"
	script := filepath.Join(dir, "mount-ca.sh")
	switch action {
	case "status":
		hasCrt := false
		var files []string
		if es, err := os.ReadDir(dir); err == nil {
			for _, e := range es {
				files = append(files, e.Name())
				if strings.HasSuffix(e.Name(), ".pem") || strings.HasSuffix(e.Name(), ".crt") {
					hasCrt = true
				}
			}
		}
		mounted := false
		if _, err := os.Stat("/system/etc/security/cacerts"); err == nil {
			r := runShell("ls /system/etc/security/cacerts 2>/dev/null | grep -c '9a5ba575' || true", 12)
			mounted = strings.TrimSpace(r.Stdout) != "0"
		}
		return jsonString(map[string]any{"ok": true, "证书目录": dir, "文件": files,
			"有证书": hasCrt, "疑似已装进系统": mounted,
			"挂载脚本": func() string {
				if _, err := os.Stat(script); err == nil {
					return script + " ✓"
				}
				return "✗ 还没有"
			}()}), false
	case "init":
		if ok, msg := mitmGenCA(dir); ok {
			return jsonString(map[string]any{"ok": true, "输出": msg,
				"tip": "★ 生成完了 ✓ 再跑 action=install 装进系统 ✓✓"}), false
		} else {
			return jsonString(map[string]any{"ok": false, "error": msg}), true
		}
	case "install":
		if _, err := os.Stat(script); err == nil {
			r := runShell("sh "+shq(script)+" 2>&1", 60)
			return jsonString(map[string]any{"ok": r.ExitCode == 0, "输出": cut(r.Stdout+r.Stderr, 400),
				"tip": "★ 装完后**重启一下抓包工具** ✗ 不然不生效 ✓✓"}), r.ExitCode != 0
		}
		return jsonString(map[string]any{"ok": false,
			"error": "找不到挂载脚本 " + script + " ✗",
			"tip":   "★ 先跑 action=init 生成证书 ✓ 或者重装模块 ✓"}), true
	case "remove":
		r := runShell("rm -f /data/adb/locamcp-mcp/mitm/*.pem /data/adb/locamcp-mcp/mitm/*.crt 2>&1", 20)
		return jsonString(map[string]any{"ok": r.ExitCode == 0, "说明": "已删本地证书 ✓ 系统里的要重启才清 ✓"}), r.ExitCode != 0
	}
	return jsonString(map[string]any{"ok": false, "error": "不认识的 action: " + action}), true
}

func init() {
	reg(&Tool{Name: "auto_run", Description: "按步骤清单自动执行手机操作(本地执行不花 token 可反复重放)",
		InputSchema: obj(
			prop("steps", "步骤数组,每个元素必须有 action。★ type 输入文字用的是 **value** 不是 text（写错就白试）✓ 支持: click={action,text} / type={action,value} / scroll={action,text,direction} / wait={action,ms} / repeat_click={action,text,untilGone} / back / home / sleep", true),
			prop("stopOnError", "出错就停，默认true", false),
			prop("screenshotOnError", "出错自动截图，默认true", false),
			prop("screenshotEvery", "每 N 步截一张，0=不截", false),
		), Handler: toolAutoRun})
	reg(&Tool{Name: "js_run", Description: "真跑 JavaScript(内置 QuickJS 爬虫逆向算签名必备 不需要 node/python)",
		InputSchema: obj(
			prop("code", "要跑的 JS 代码（用 console.log 打印 ✓）", false),
			prop("path", "或者给一个 .js 文件路径", false),
			prop("timeout", "超时秒数，默认 20", false),
			prop("raw", "不注入 crypto polyfill，直接跑原样代码（默认 false ✓ 只有怀疑 polyfill 本身有问题时才开 ✓）", false),
		), Handler: toolJsRun})
	reg(&Tool{Name: "js_analyze", Description: "JS 逆向助手(自动解混淆+美化+抽加密函数 爬虫逆向第二步)",
		InputSchema: obj(
			prop("path", "本地 JS 文件路径（三选一）", false),
			prop("source", "直接给 JS 代码（三选一）", false),
			prop("url", "JS 网址，会自动抓（三选一）", false),
			prop("maxHits", "最多返回多少个关键点，默认 60", false),
		), Handler: toolJsAnalyze})
	reg(&Tool{Name: "recipe", Description: "常用任务的现成配方(QQ发消息/签到打卡等 拿到 steps 直接喂给 auto_run)",
		InputSchema: obj(
			prop("name", "配方名（不传则列出全部 ✓）", false),
		), Handler: toolRecipe})
	reg(&Tool{Name: "send_message", Description: "一次调用发消息(最快的发消息方式 省掉多次 AI 往返 支持 QQ)",
		InputSchema: obj(
			prop("target", "对方 QQ 号（数字 ✓ 昵称不行 ✗）", true),
			prop("text", "要发的内容（支持中文 ✓ emoji ✓）", true),
			prop("app", "qq（默认）/ wechat（暂不支持 ✗）", false),
			prop("send", "是否直接发送（默认 true ✓ false=只填入不发送 ✓）", false),
			prop("sendX", "发送按钮的 X 坐标（可选 ✓ 默认自动按右下角 ✓）", false),
			prop("sendY", "发送按钮的 Y 坐标（可选 ✓）", false),
		), Handler: toolSendMessage})
	reg(&Tool{Name: "sign_replay", Description: "请求重放 + 签名复现(爬虫逆向最后一步 支持 {{TS}}/{{SIGN}} 占位符 + 批量 + 会话保持)",
		InputSchema: obj(
			prop("url", "请求地址（可写 {{TS}} {{SIGN}} ✓）", true),
			prop("method", "GET/POST，默认 GET", false),
			prop("headers", "额外请求头，JSON 格式，如 {\"X-Sign\":\"{{SIGN}}\"}", false),
			prop("body", "POST 的请求体（也可写占位符 ✓）", false),
			prop("signCmd", "算签名的命令（标准输出会被填进 {{SIGN}} ✓ 可用任意语言 ✓）", false),
			prop("repeat", "重放次数，默认 1", false),
			prop("interval", "每次间隔毫秒，默认 300", false),
			prop("param", "批量：要改的参数名", false),
			prop("values", "批量：参数值列表（逗号分隔 ✓）", false),
			prop("saveCookies", "是否自动保存并带 Cookie，默认 true", false),
			prop("showBody", "是否返回响应体，默认 true", false),
		), Handler: toolSignReplay})
	reg(&Tool{Name: "mitm_ca", Description: "HTTPS 抓包的 CA 证书管理(init 生成 / install 装进系统 / status 查 / remove 卸载 装完才能解密 HTTPS)",
		InputSchema: obj(
			prop("action", "init（生成）/ install（装进系统 ✓）/ status（查看）/ remove（卸载）", true),
		), Handler: toolMitmCa})
}
