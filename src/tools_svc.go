package main

// ============================================================================
// tools_svc.go —— 后端进程托管（把 Node/Python/Go 等后端程序跑在买家服务器上）
// ------------------------------------------------------------
// 前置：先用 site_add 登记服务器（要 root 登录或免密 sudo ✓）
// 流程（AI 照这个来 ✓）：
//   ① svc_add    把本地代码目录传上去 + 写 systemd 服务 + 启动 + 健康检查
//                （cmd 例: "node app.js" / "python3 -m http.server 8080" ✓）
//   ② svc_list   列出这台（或所有）服务器上托管的进程服务
//   ③ svc_status 看单个服务状态（active/端口/最近日志）
//   ④ svc_ctl    start / stop / restart
//   ⑤ svc_logs   看日志（journalctl）
//   ⑥ svc_del    卸载服务（默认保留代码目录，purge=true 连代码一起删 ✓）
// 设计：
//   · 每个服务 = systemd 单元 locamcp-svc-<名> ✓ 开机自启 + 崩溃自动拉起 ✓
//   · 启动命令写进 <svcDir>/start.sh（exec 拉起，信号能正确送达 ✓）
//   · 非 root 登录时自动走 sudo -n（免密）；要密码的 sudo 不支持 → 明确报错 ✓
//   · 上传复用 siteUpload（tar.gz 流式 ✓ 自动跳过 .git ✓）
//   · 健康检查默认 curl/wget 探 127.0.0.1:<port>，最多 10 次；非 HTTP 服务传 check=false ✓
// ============================================================================

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "svc_add", Description: "★ 把本地代码目录部署成买家服务器上的常驻后端服务（上传代码 → 写 systemd → 启动 → 健康检查 → 崩溃自动拉起 ✓）。前置：先 site_add 登记服务器；服务器要 root 登录或免密 sudo ✓", InputSchema: obj(
		prop("name", "服务器登记名（site_add 时的名字或 IP ✓）", true),
		prop("dir", "本地代码目录（整个目录会上传到服务器 ✓）", true),
		prop("cmd", "启动命令（在代码目录里执行，例: node app.js / python3 main.py / ./server ✓）", true),
		prop("port", "服务监听端口（健康检查用 ✓ 非 HTTP 服务传 check=false）", true),
		prop("svc", "服务名（默认 app ✓ 只允许小写字母数字连字符）", false),
		prop("user", "运行服务的系统用户（默认 root ✓）", false),
		prop("env", "环境变量（格式 K=V,K2=V2 ✓ 可选）", false),
		prop("setup", "启动前的一次性命令（例: npm install --production ✓ 可选）", false),
		prop("check", "要不要做 HTTP 健康检查（默认 true ✓ 非 HTTP 服务传 false）", false),
	), Handler: toolSvcAdd})

	reg(&Tool{Name: "svc_list", Description: "列出服务器上托管的进程服务（locamcp-svc-* 单元 + 监听端口 ✓）", InputSchema: obj(
		prop("name", "服务器登记名（不传=查所有已登记的服务器 ✓）", false),
	), Handler: toolSvcList})

	reg(&Tool{Name: "svc_status", Description: "看单个后端服务的状态（active/详细状态/监听端口 ✓）", InputSchema: obj(
		prop("name", "服务器登记名", true),
		prop("svc", "服务名（svc_add 时的服务名，默认 app ✓）", true),
	), Handler: toolSvcStatus})

	reg(&Tool{Name: "svc_ctl", Description: "控制后端服务：start / stop / restart ✓", InputSchema: obj(
		prop("name", "服务器登记名", true),
		prop("svc", "服务名", true),
		prop("action", "start / stop / restart ✓", true),
	), Handler: toolSvcCtl})

	reg(&Tool{Name: "svc_logs", Description: "看后端服务日志（journalctl 最近 N 行 ✓）", InputSchema: obj(
		prop("name", "服务器登记名", true),
		prop("svc", "服务名", true),
		prop("lines", "行数（默认 50，最多 200 ✓）", false),
	), Handler: toolSvcLogs})

	reg(&Tool{Name: "svc_del", Description: "卸载后端服务（停掉+删 systemd 单元；默认保留代码目录 ✓ purge=true 连代码一起删）", InputSchema: obj(
		prop("name", "服务器登记名", true),
		prop("svc", "服务名", true),
		prop("purge", "true=连服务器上的代码目录一起删（默认 false 只卸服务 ✓）", false),
	), Handler: toolSvcDel})
}

// ---------------------------------------------------------------- helpers

// svcSan 服务名只留小写字母/数字/连字符（防路径注入 ✓ 防 systemd 单元名注入 ✓）
func svcSan(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "app"
	}
	return out
}

func svcUnitName(svc string) string {
	return "locamcp-svc-" + svc
}

// svcSudoPre 脚本开头：root 直跑，非 root 用免密 sudo；要密码的 sudo → 明确报错 ✓
var svcSudoPre = "SU=\"\"\nif [ \"$(id -u)\" != \"0\" ]; then\n  if sudo -n -l >/dev/null 2>&1; then SU=\"sudo -n\"; else echo SVC_ERR_NEED_ROOT; exit 9; fi\nfi"

// svcSite 找服务器登记（找不到时返回标准错误 JSON）✓
func svcSite(name string) (*siteRec, string) {
	f := siteLoad()
	s, _ := siteFind(f, name)
	if s == nil {
		return nil, jsonString(map[string]any{"ok": false, "error": "找不到服务器「" + name + "」——先用 site_add 登记一下（只需要 IP + 密码 ✓）"})
	}
	return s, ""
}

// svcUnitContent 生成 systemd 单元内容 ✓
func svcUnitContent(svc, runUser, svcDir string, port int, env map[string]string) string {
	var sb strings.Builder
	sb.WriteString("[Unit]\n")
	sb.WriteString("Description=LOCAmcp svc " + svc + "\n")
	sb.WriteString("After=network.target\n\n[Service]\n")
	sb.WriteString("Type=simple\n")
	sb.WriteString("WorkingDirectory=" + svcDir + "\n")
	sb.WriteString("ExecStart=/bin/sh " + svcDir + "/start.sh\n")
	sb.WriteString("Environment=PORT=" + strconv.Itoa(port) + "\n")
	for k, v := range env {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(strings.ReplaceAll(v, "\n", " "))
		if k == "" || strings.ContainsAny(k, " \t\"'") {
			continue
		}
		sb.WriteString("Environment=" + k + "=" + v + "\n")
	}
	sb.WriteString("User=" + runUser + "\n")
	sb.WriteString("Restart=always\n")
	sb.WriteString("RestartSec=3\n\n[Install]\n")
	sb.WriteString("WantedBy=multi-user.target\n")
	return sb.String()
}

// svcParseEnv "K=V,K2=V2" → map ✓
func svcParseEnv(s string) map[string]string {
	m := map[string]string{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if i := strings.Index(p, "="); i > 0 {
			m[p[:i]] = p[i+1:]
		}
	}
	return m
}

// svcHealthBlock 健康检查循环（curl 优先，没有就 wget ✓）✓
func svcHealthBlock(port int) string {
	u := fmt.Sprintf("http://127.0.0.1:%d/", port)
	return "HEALTH=\"FAIL\"\nfor i in 1 2 3 4 5 6 7 8 9 10; do\n  if command -v curl >/dev/null 2>&1; then\n    curl -sf -o /dev/null \"" + u + "\" && HEALTH=\"OK\" && break\n  elif command -v wget >/dev/null 2>&1; then\n    wget -q -O /dev/null \"" + u + "\" && HEALTH=\"OK\" && break\n  else\n    HEALTH=\"SKIP\"; break\n  fi\n  sleep 1\ndone\necho \"SVC_HEALTH_$HEALTH\""
}

// ---------------------------------------------------------------- svc_add

func toolSvcAdd(args Args) (string, bool) {
	s, errJSON := svcSite(argString(args, "name"))
	if s == nil {
		return errJSON, true
	}
	dir := strings.TrimSpace(argString(args, "dir"))
	if fi, e := os.Stat(dir); e != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "本地目录不存在: " + dir}), true
	}
	cmd := strings.TrimSpace(argString(args, "cmd"))
	if cmd == "" {
		return jsonString(map[string]any{"ok": false, "error": "缺启动命令 cmd（例: node app.js ✓）"}), true
	}
	port := siteInt(args, "port", 0)
	if port < 1 || port > 65535 {
		return jsonString(map[string]any{"ok": false, "error": "端口不对（1-65535 ✓）: " + strconv.Itoa(port)}), true
	}
	svc := svcSan(argString(args, "svc"))
	runUser := strings.TrimSpace(argString(args, "user"))
	if runUser == "" {
		runUser = "root"
	}
	runUser = strings.ReplaceAll(runUser, "\n", "")
	setup := strings.TrimSpace(argString(args, "setup"))
	env := svcParseEnv(argString(args, "env"))
	check := argBool(args, "check", true)

	svcDir := siteRemotePath(s.RemoteDir, "svc/"+svc)
	unit := svcUnitName(svc)

	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()

	// ① 上传代码（tar.gz 流式 ✓）
	if _, _, uerr := siteUpload(c, dir, svcDir); uerr != nil {
		return jsonString(map[string]any{"ok": false, "error": "上传失败: " + uerr.Error()}), true
	}

	// ② 写 start.sh + systemd 单元 + 启动 + 健康检查（一条脚本 ✓）
	unitFile := svcDir + "/" + unit
	script := strings.Join([]string{
		"mkdir -p " + shq(svcDir),
		"cat > " + shq(svcDir+"/start.sh") + " <<'SVEOF'",
		"#!/bin/sh",
		"cd " + svcDir + " || exit 1",
		"exec " + cmd,
		"SVEOF",
		"chmod +x " + shq(svcDir + "/start.sh"),
		svcSudoPre,
		"cat > " + shq(unitFile) + " <<'SVEOF'",
		svcUnitContent(svc, runUser, svcDir, port, env) + "SVEOF",
		"$SU cp " + shq(unitFile) + " /etc/systemd/system/" + unit + ".service",
		"$SU systemctl daemon-reload",
		"$SU systemctl enable --now " + unit + " >/dev/null 2>&1",
		"sleep 1",
		"ACTIVE=$(systemctl is-active " + unit + " 2>/dev/null)",
		"echo \"SVC_ACTIVE_$ACTIVE\"",
		"if [ -n " + shq(setup) + " ]; then",
		"  echo SVC_SETUP_START",
		"  cd " + shq(svcDir) + " && sh -c " + shq(setup) + " 2>&1 | tail -20",
		"  echo SVC_SETUP_DONE",
		"  $SU systemctl restart " + unit,
		"  sleep 1",
		"  ACTIVE=$(systemctl is-active " + unit + " 2>/dev/null)",
		"  echo \"SVC_ACTIVE_$ACTIVE\"",
		"fi",
	}, "\n")
	if check {
		script += "\n" + svcHealthBlock(port)
	} else {
		script += "\necho SVC_HEALTH_SKIP"
	}
	out, rc, _ := siteRun(c, script, 10*time.Minute)

	activeOK := strings.Contains(out, "SVC_ACTIVE_active")
	healthOK := !check || strings.Contains(out, "SVC_HEALTH_OK") || strings.Contains(out, "SVC_HEALTH_SKIP")
	ok := activeOK && healthOK
	res := map[string]any{
		"ok":     ok,
		"svc":    svc,
		"unit":   unit,
		"port":   port,
		"dir":    svcDir,
		"server": siteBrief(s),
		"output": strings.TrimRight(out, "\n"),
		"rc":     rc,
	}
	if ok {
		res["hint"] = "服务已常驻（开机自启 + 崩溃自动拉起 ✓）。让本机 127.0.0.1 访问即可；要公网/域名访问就在服务器上配 nginx 反代到这个端口 ✓"
	} else if strings.Contains(out, "SVC_ERR_NEED_ROOT") {
		res["error"] = "服务器不是 root 且 sudo 需要密码 ✗（用 root 登录重新 site_add，或给这个用户配免密 sudo ✓）"
	} else {
		res["error"] = "启动或健康检查没过 ✗ 看 output 里的 SVC_ACTIVE/SVC_HEALTH 行和日志（可用 svc_logs 查 ✓）"
	}
	return jsonString(res), !ok
}

// ---------------------------------------------------------------- svc_list

func toolSvcList(args Args) (string, bool) {
	f := siteLoad()
	target := strings.TrimSpace(argString(args, "name"))
	out := []map[string]any{}
	checked := 0
	for i := range f.Sites {
		s := &f.Sites[i]
		if target != "" && !strings.EqualFold(s.Name, target) && s.Host != target {
			continue
		}
		checked++
		entry := map[string]any{"server": s.Name, "host": s.Host}
		c, err := siteDial(s)
		if err != nil {
			entry["error"] = err.Error()
			out = append(out, entry)
			continue
		}
		script := svcSudoPre + "\n$SU systemctl list-units --type=service --all --no-pager 'locamcp-svc-*' 2>/dev/null\necho SVC_PORTS_BEGIN\n$SU ss -tlnp 2>/dev/null | grep locamcp-svc || true\necho SVC_PORTS_END"
		o, _, _ := siteRun(c, script, 40*time.Second)
		c.Close()
		entry["services"] = strings.TrimRight(o, "\n")
		out = append(out, entry)
	}
	if target != "" && checked == 0 {
		return jsonString(map[string]any{"ok": false, "error": "找不到服务器「" + target + "」——先用 site_add 登记一下 ✓"}), true
	}
	return jsonString(map[string]any{"ok": true, "count": len(out), "servers": out}), false
}

// ---------------------------------------------------------------- svc_status

func toolSvcStatus(args Args) (string, bool) {
	s, errJSON := svcSite(argString(args, "name"))
	if s == nil {
		return errJSON, true
	}
	svc := svcSan(argString(args, "svc"))
	unit := svcUnitName(svc)
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()
	script := svcSudoPre + "\nACTIVE=$(systemctl is-active " + unit + " 2>/dev/null)\necho \"SVC_ACTIVE_$ACTIVE\"\nif [ \"$ACTIVE\" != \"unknown\" ] && systemctl list-unit-files | grep -q \"^" + unit + "\"; then\n  $SU systemctl status " + unit + " --no-pager -l 2>&1 | head -18\n  echo SVC_PORTS_BEGIN\n  $SU ss -tlnp 2>/dev/null | grep " + unit + " || echo \"(没抓到监听端口 —— 可能服务没起来或不是 TCP 监听 ✓)\"\n  echo SVC_PORTS_END\nelse\n  echo \"SVC_MISSING：服务器上没有 " + unit + " 这个单元 —— 先 svc_add 部署 ✓\"\nfi"
	out, _, _ := siteRun(c, script, 40*time.Second)
	active := strings.Contains(out, "SVC_ACTIVE_active")
	res := map[string]any{"ok": active, "svc": svc, "unit": unit, "server": siteBrief(s), "output": strings.TrimRight(out, "\n")}
	if !active {
		res["error"] = "服务不在 active 状态 ✗（svc_logs 看日志 ✓）"
	}
	return jsonString(res), !active
}

// ---------------------------------------------------------------- svc_ctl

func toolSvcCtl(args Args) (string, bool) {
	s, errJSON := svcSite(argString(args, "name"))
	if s == nil {
		return errJSON, true
	}
	svc := svcSan(argString(args, "svc"))
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	if action != "start" && action != "stop" && action != "restart" {
		return jsonString(map[string]any{"ok": false, "error": "action 只支持 start / stop / restart ✓ 收到: " + action}), true
	}
	unit := svcUnitName(svc)
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()
	script := svcSudoPre + "\n$SU systemctl " + action + " " + unit + " 2>&1\nsleep 1\necho \"SVC_ACTIVE_$(systemctl is-active " + unit + " 2>/dev/null)\""
	out, _, _ := siteRun(c, script, 60*time.Second)
	active := strings.Contains(out, "SVC_ACTIVE_active")
	wantActive := action != "stop"
	ok := active == wantActive
	res := map[string]any{"ok": ok, "svc": svc, "unit": unit, "action": action, "active": active, "output": strings.TrimRight(out, "\n")}
	if !ok {
		res["error"] = "操作后状态和预期不一致 ✗（svc_logs 查日志 ✓）"
	}
	return jsonString(res), !ok
}

// ---------------------------------------------------------------- svc_logs

func toolSvcLogs(args Args) (string, bool) {
	s, errJSON := svcSite(argString(args, "name"))
	if s == nil {
		return errJSON, true
	}
	svc := svcSan(argString(args, "svc"))
	lines := siteInt(args, "lines", 50)
	if lines < 1 {
		lines = 50
	}
	if lines > 200 {
		lines = 200
	}
	unit := svcUnitName(svc)
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()
	script := svcSudoPre + "\n$SU journalctl -u " + unit + " -n " + strconv.Itoa(lines) + " --no-pager -o cat 2>&1"
	out, _, _ := siteRun(c, script, 40*time.Second)
	return jsonString(map[string]any{"ok": true, "svc": svc, "unit": unit, "lines": lines, "logs": strings.TrimRight(out, "\n")}), false
}

// ---------------------------------------------------------------- svc_del

func toolSvcDel(args Args) (string, bool) {
	s, errJSON := svcSite(argString(args, "name"))
	if s == nil {
		return errJSON, true
	}
	svc := svcSan(argString(args, "svc"))
	unit := svcUnitName(svc)
	purge := argBool(args, "purge", false)
	svcDir := siteRemotePath(s.RemoteDir, "svc/"+svc)
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()
	script := svcSudoPre + "\n$SU systemctl disable --now " + unit + " >/dev/null 2>&1 || true\n$SU rm -f /etc/systemd/system/" + unit + ".service\n$SU systemctl daemon-reload\n$SU systemctl reset-failed " + unit + ".service 2>/dev/null || true\necho SVC_REMOVED\nif [ \"" + boolShell(purge) + "\" = \"1\" ]; then\n  rm -rf " + shq(svcDir) + "\n  echo SVC_DIR_PURGED\nfi\necho \"SVC_DIR_KEPT=" + svcDir + "\""
	out, _, _ := siteRun(c, script, 60*time.Second)
	ok := strings.Contains(out, "SVC_REMOVED")
	res := map[string]any{"ok": ok, "svc": svc, "unit": unit, "purge": purge, "output": strings.TrimRight(out, "\n")}
	if ok && !purge {
		res["dir"] = svcDir
		res["hint"] = "服务已卸载，代码目录还在服务器上（要连代码一起删再跑一次 purge=true ✓）"
	}
	return jsonString(res), !ok
}

func boolShell(b bool) string {
	if b {
		return "1"
	}
	return ""
}
