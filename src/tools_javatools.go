package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)


// tmEnv 基础环境（**不再**全局导出 LD_LIBRARY_PATH ✗ 见 tools_core.go 的 sanitizedEnv 说明）

// usesTermuxTool 判断命令里是否用到了 Termux 里的程序（llvm-objdump/apktool/java…）
func usesTermuxTool(cmd string) bool {
	if strings.Contains(cmd, tmPrefixNow()+"/bin/") || strings.Contains(cmd, "$PREFIX/bin/") {
		return true
	}
	fields := strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\n' || r == '|' || r == ';' || r == '&' || r == '(' || r == ')'
	})
	for _, w := range fields {
		w = strings.Trim(w, "\"'`")
		if w == "" || strings.HasPrefix(w, "-") || strings.Contains(w, "=") {
			continue
		}
		if tmHas(filepath.Base(w)) {
			return true
		}
	}
	return false
}

// tmEnvFor 按命令决定要不要带 Termux 库路径：
//   · 用到 Termux 工具 → 需要 $PREFIX/lib ✓（否则那些工具自己加载不了库 ✓）
//   · 纯系统命令（screencap/curl/pm/am…）→ 绝对不能带 ✗
//     否则 Termux 的 libandroid.so / libcrypto.so 会遮蔽系统同名库 ✗
//     导致 screencap 报 cannot find "libandroid.so"、curl 报 cannot locate symbol … ✗
func tmEnvFor(cmd string) string {
	e := tmEnv()
	if usesTermuxTool(cmd) {
		e += "export LD_LIBRARY_PATH=$PREFIX/lib; "
	} else {
		e += "unset LD_LIBRARY_PATH; "
	}
	return e
}

func tmRun(cmd string, timeout int) cmdResult { return runShell(tmEnvFor(cmd)+cmd, timeout) }


func init() {
	reg(&Tool{Name: "toolchain_status", Description: "检查 APK/Java 工具链是否就绪（apktool/jadx/jdk/dx/aapt2）", InputSchema: obj(), Handler: toolToolchainStatus})
	reg(&Tool{Name: "apktool_decode", Description: "反编译 APK：解出 smali + 资源（apktool d）", InputSchema: obj(
		prop("apk", "APK 路径", true),
		prop("out", "输出目录(可选)", false),
		prop("noRes", "只反编译 dex 不处理资源(true/false)", false),
	), Handler: toolApktoolDecode})
	reg(&Tool{Name: "apktool_build", Description: "重新打包目录为 APK（apktool b，未签名）", InputSchema: obj(
		prop("dir", "已反编译的目录", true),
		prop("out", "输出 APK 路径", true),
	), Handler: toolApktoolBuild})
	reg(&Tool{Name: "jadx_decompile", Description: "把 APK/DEX 反编译成 Java 源码（jadx）", InputSchema: obj(
		prop("path", "APK 或 DEX 路径", true),
		prop("out", "输出目录(可选)", false),
	), Handler: toolJadx})
	reg(&Tool{Name: "java_to_dex", Description: "把 Java 源码编译成 dex（javac + dx）", InputSchema: obj(
		prop("src", "Java 文件或目录", true),
		prop("out", "输出 dex 路径", true),
	), Handler: toolJavaToDex})
	reg(&Tool{Name: "javac_compile", Description: "用 javac 编译 Java 源码为 .class", InputSchema: obj(
		prop("src", "Java 文件或目录", true),
		prop("out", "输出 class 目录", true),
	), Handler: toolJavacCompile})
}

func toolToolchainStatus(Args) (string, bool) {
	type item struct {
		Name string `json:"name"`
		OK   bool   `json:"ok"`
		Ver  string `json:"version,omitempty"`
	}
	items := []item{}
	check := func(bin, cmd string) {
		it := item{Name: bin, OK: tmHas(bin)}
		if it.OK {
			r := tmRun(cmd, 25)
			v := strings.TrimSpace(r.Stdout + r.Stderr)
			if len(v) > 120 {
				v = v[:120]
			}
			it.Ver = strings.SplitN(v, "\n", 2)[0]
		}
		items = append(items, it)
	}
	check("java", "java -version 2>&1")
	check("javac", "javac -version 2>&1")
	check("apktool", "apktool --version 2>&1")
	check("jadx", "jadx --version 2>&1")
	check("dx", "dx --version 2>&1")
	check("aapt2", "aapt2 version 2>&1")
	ready := true
	for _, it := range items {
		if !it.OK {
			ready = false
		}
	}
	// ★ 2026-09-25：把「初始化/进度」一起返回 ✓（App 首页那一行要用 ✓ 全是读文件 ✓ 很便宜 ✓）
	res := map[string]any{"ready": ready, "items": items, "running": tcRunning()}
	if p := tcProgress(); len(p) > 0 {
		// ★ 2026-10-24：工具链已就绪时不再回放上次安装留下的"失败"进度
		//   （用户反馈：ready:true 却挂着 stage=失败、pct=0 的旧信息，自相矛盾 ✗）
		staleFail := false
		if st, ok := p["stage"].(string); ok && st == "失败" {
			staleFail = true
		}
		if ready && staleFail {
			res["progressNote"] = "上次安装留下的失败进度已忽略（工具链现在是就绪的 ✓）"
		} else {
			res["progress"] = p
		}
	}
	// ★ 2026-10-24：加"真能干活吗"的功能自检（用户实测 aapt2 报 ok、一编 PNG 就崩 ✗）
	//   只影响对外报告的结论 ✓ 不动 tcReady()（避免坏了触发反复自动重装 ✗）
	funcOK, funcWhy := tcFunctionalCheck()
	res["functional"] = map[string]any{"ok": funcOK, "detail": funcWhy}
	if ready && !funcOK {
		res["warning"] = "工具都在、但实测跑不通 → " + funcWhy
	}
	if !ready {
		if tcRunning() {
			res["tip"] = "工具链正在自动安装中（不用操作 ✓ 再查一次看进度 ✓）"
		} else {
			res["tip"] = "工具链没装好 → 调用 toolchain_init 一键安装 ✓（App 首页那行也会显示状态 ✓）"
		}
	}
	return jsonString(res), false
}

func toolApktoolDecode(args Args) (string, bool) {
	apk := argString(args, "apk")
	if apk == "" {
		return jsonString(map[string]any{"error": "缺少 apk"}), true
	}
	if !tmHas("apktool") {
		return jsonString(map[string]any{"error": "apktool 未安装（请先装工具链）"}), true
	}
	out := argString(args, "out")
	if out == "" {
		out = filepath.Join(workDir(), "apk_out", strings.TrimSuffix(filepath.Base(apk), ".apk"))
	}
	os.MkdirAll(filepath.Dir(out), 0o755)
	cmd := "apktool d -f"
	if argBool(args, "noRes", false) {
		cmd += " -r"
	}
	cmd += " -o " + shq(out) + " " + shq(apk) + " 2>&1"
	r := tmRun(cmd, 900)
	return jsonString(map[string]any{
		"ok": r.ExitCode == 0, "out": out,
		"output": strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 25)),
	}), r.ExitCode != 0
}

func toolApktoolBuild(args Args) (string, bool) {
	dir := argString(args, "dir")
	out := argString(args, "out")
	if dir == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 dir 与 out"}), true
	}
	if !tmHas("apktool") {
		return jsonString(map[string]any{"error": "apktool 未安装"}), true
	}
	r := tmRun("apktool b -f -o "+shq(out)+" "+shq(dir)+" 2>&1", 900)
	fi, _ := os.Stat(out)
	var size int64
	if fi != nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{
		"ok": r.ExitCode == 0, "out": out, "bytes": size,
		"output": strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 25)),
		"note":   "未签名，安装前需重新签名",
	}), r.ExitCode != 0
}

func toolJadx(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	if !tmHas("jadx") {
		return jsonString(map[string]any{"error": "jadx 未安装"}), true
	}
	out := argString(args, "out")
	if out == "" {
		out = filepath.Join(workDir(), "java_out", strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)))
	}
	os.MkdirAll(out, 0o755)
	r := tmRun("jadx -d "+shq(out)+" --show-bad-code -f "+shq(p)+" 2>&1", 1200)
	return jsonString(map[string]any{
		"ok": r.ExitCode == 0, "out": out,
		"output": strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 20)),
	}), r.ExitCode != 0
}

func toolJavacCompile(args Args) (string, bool) {
	src := argString(args, "src")
	out := argString(args, "out")
	if src == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 src 与 out"}), true
	}
	if !tmHas("javac") {
		return jsonString(map[string]any{"error": "javac 未安装"}), true
	}
	os.MkdirAll(out, 0o755)
	files := src
	if fi, err := os.Stat(src); err == nil && fi.IsDir() {
		files = findJavaFiles(src)
	}
	if strings.TrimSpace(files) == "" {
		return jsonString(map[string]any{"error": "未找到 .java 文件"}), true
	}
	r := tmRun("javac --release 8 -d "+shq(out)+" "+files+" 2>&1", 600)
	return jsonString(map[string]any{
		"ok": r.ExitCode == 0, "out": out,
		"output": strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 25)),
	}), r.ExitCode != 0
}

func toolJavaToDex(args Args) (string, bool) {
	src := argString(args, "src")
	out := argString(args, "out")
	if src == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 src 与 out"}), true
	}
	if !tmHas("javac") || !tmHas("dx") {
		return jsonString(map[string]any{"error": "javac 或 dx 未安装"}), true
	}
	tmp := filepath.Join(os.TempDir(), "javacls_"+itoa(int(os.Getpid())))
	os.RemoveAll(tmp)
	os.MkdirAll(tmp, 0o755)
	files := src
	if fi, err := os.Stat(src); err == nil && fi.IsDir() {
		files = findJavaFiles(src)
	}
	r1 := tmRun("javac --release 8 -d "+shq(tmp)+" "+files+" 2>&1", 600)
	if r1.ExitCode != 0 {
		return jsonString(map[string]any{"ok": false, "stage": "javac", "output": strings.TrimSpace(r1.Stdout + r1.Stderr)}), true
	}
	os.MkdirAll(filepath.Dir(out), 0o755)
	r2 := tmRun("dx --dex --output="+shq(out)+" "+shq(tmp)+" 2>&1", 600)
	return jsonString(map[string]any{
		"ok": r2.ExitCode == 0, "out": out, "stage": "dx",
		"output": strings.TrimSpace(lastLines(r2.Stdout+r2.Stderr, 25)),
	}), r2.ExitCode != 0
}

func findJavaFiles(dir string) string {
	out := []string{}
	filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && strings.HasSuffix(p, ".java") {
			out = append(out, shq(p))
		}
		return nil
	})
	return strings.Join(out, " ")
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

var _ = fmt.Sprintf

// ---------------- 后台任务（避免长任务被客户端超时掐断） ----------------
func jobDir() string {
	d := filepath.Join(workDir(), "jobs")
	os.MkdirAll(d, 0o755)
	// 顺手清理：只保留最近 80 个文件 ✓（以前会无限增长 ✗）
	if ents, err := os.ReadDir(d); err == nil && len(ents) > 80 {
		files := []os.DirEntry{}
		for _, e := range ents {
			if !e.IsDir() { files = append(files, e) }
		}
		sort.Slice(files, func(i, j int) bool {
			a, _ := files[i].Info(); b, _ := files[j].Info()
			if a == nil || b == nil { return false }
			return a.ModTime().After(b.ModTime())
		})
		for i := 80; i < len(files); i++ { os.Remove(filepath.Join(d, files[i].Name())) }
	}
	return d
}

func toolJobRun(args Args) (string, bool) {
	cmd := argString(args, "cmd")
	if cmd == "" {
		return jsonString(map[string]any{"error": "缺少 cmd"}), true
	}
	name := argString(args, "name")
	if name == "" {
		name = "job"
	}
	useTm := argBool(args, "termuxEnv", true)
	ts := time.Now().Unix()
	script := filepath.Join(jobDir(), fmt.Sprintf("%s_%d.sh", name, ts))
	log := filepath.Join(jobDir(), fmt.Sprintf("%s_%d.log", name, ts))
	head := "#!/system/bin/sh\n"
	if useTm {
		head += tmEnv() + "\n"
	}
	content := head + cmd + "\necho \"__EXIT__$?\"\n"
	if err := os.WriteFile(script, []byte(content), 0o755); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	runShell("nohup sh "+shq(script)+" > "+shq(log)+" 2>&1 & echo $!", 10)
	return jsonString(map[string]any{
		"ok": true, "log": log, "script": script,
		"tip": "用 job_status 查看进度（log 末尾出现 __EXIT__n 表示结束）",
	}), false
}

func toolJobStatus(args Args) (string, bool) {
	log := argString(args, "log")
	name := argString(args, "name")
	// log 可选 ✓：没给就用 name 找最新的，name 也没给就用最新的任务 ✓
	// （以前必须传精确路径 ✗ AI 几轮后就把路径忘了 ✗ 于是报 no such file ✗）
	if log == "" {
		ents, err := os.ReadDir(jobDir())
		if err != nil {
			return jsonString(map[string]any{"error": "读任务目录失败: " + err.Error()}), true
		}
		type cand struct {
			path string
			mod  int64
		}
		var best cand
		for _, e := range ents {
			nm := e.Name()
			if !strings.HasSuffix(nm, ".log") {
				continue
			}
			if name != "" && !strings.Contains(nm, name) {
				continue
			}
			fi, err := e.Info()
			if err != nil || fi == nil {
				continue
			}
			p := filepath.Join(jobDir(), nm)
			if fi.ModTime().Unix() > best.mod {
				best = cand{path: p, mod: fi.ModTime().Unix()}
			}
		}
		if best.path == "" {
			msg := "没找到任何任务日志"
			if name != "" {
				msg = "没找到名字含「" + name + "」的任务日志"
			}
			return jsonString(map[string]any{
				"error": msg,
				"tip":   "可以先用 job_list 看有哪些任务 ✓ 然后传 log=完整路径 或 name=任务名的一部分 ✓",
			}), true
		}
		log = best.path
	}
	data, err := os.ReadFile(log)
	if err != nil {
		return jsonString(map[string]any{
			"error": err.Error(),
			"tip":   "路径不对 ✗ 可以只传 name=任务名 ✗ 或先 job_list 看看 ✓",
		}), true
	}
	s := string(data)
	done := false
	exit := ""
	if idx := strings.LastIndex(s, "__EXIT__"); idx >= 0 {
		done = true
		exit = strings.TrimSpace(s[idx+len("__EXIT__"):])
		if i := strings.IndexAny(exit, "\r\n"); i >= 0 {
			exit = strings.TrimSpace(exit[:i])
		}
	}
	res := map[string]any{
		"log": log, "done": done, "exit": exit,
		"tail": lastLines(s, 30),
	}
	if !done {
		res["tip"] = "任务还在跑 ✓（末尾出现 __EXIT__n 就表示结束了 ✓）"
	}
	return jsonString(res), false
}

func toolJobList(Args) (string, bool) {
	ents, err := os.ReadDir(jobDir())
	if err != nil {
		return jsonString(map[string]any{"jobs": []string{}}), false
	}
	out := []string{}
	for _, e := range ents {
		fi, _ := e.Info()
		if fi == nil {
			continue
		}
		out = append(out, fmt.Sprintf("%s  %dB  %s", e.Name(), fi.Size(), fi.ModTime().Format("15:04:05")))
	}
	return jsonString(map[string]any{"count": len(out), "jobs": out}), false
}

func init() {
	reg(&Tool{Name: "job_run", Description: "后台执行命令（慢任务用，返回日志路径）", InputSchema: obj(
		prop("cmd", "要执行的命令", true),
		prop("name", "任务名(用于文件命名)", false),
		prop("termuxEnv", "是否带 Termux 环境(默认 true)", false),
	), Handler: toolJobRun})
	reg(&Tool{Name: "job_status", Description: "查看后台任务进度", InputSchema: obj(
		prop("log", "job_run 返回的日志路径", true),
	), Handler: toolJobStatus})
	reg(&Tool{Name: "job_list", Description: "列出后台任务", InputSchema: obj(), Handler: toolJobList})
}
