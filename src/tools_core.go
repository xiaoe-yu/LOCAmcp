package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// cmdResult captures a shell command run.
type cmdResult struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exitCode"`
	TimedOut bool   `json:"timedOut,omitempty"`
}

// runShell runs a command through sh and returns captured output.
// sanitizedEnv 返回一份"干净"的环境变量：剔除 LD_LIBRARY_PATH / LD_PRELOAD
//
// 为什么必须剔：
//   模块的 service.sh 为让 Termux 工具（llvm-objdump/apktool/java…）能跑，
//   导出了 LD_LIBRARY_PATH=/data/data/com.termux/files/usr/lib
//   这个变量会**被子进程继承** ✗ 于是系统命令也去 Termux 目录找库 ✗
//   Termux 的 libandroid.so / libcrypto.so 把系统同名库遮蔽了 ✗ 结果：
//     screencap  → cannot find "libandroid.so"
//     curl       → cannot locate symbol "EVP_MD_CTX_create"
//     screenrecord / settings 等同理
//   需要 Termux 库的命令，由 tmEnvFor() 在命令内部显式 export ✓ 互不影响 ✓
func sanitizedEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "LD_LIBRARY_PATH=") || strings.HasPrefix(kv, "LD_PRELOAD=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func runShell(cmd string, timeoutSec int) cmdResult {
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	// ★ 2026-11-28：界面可能被改动的命令 → 立刻让界面树缓存失效 ✓
	//   只认前缀，开销是两次字符串比较（纳秒级）✓ 不影响调用方
	if strings.HasPrefix(cmd, "input ") || strings.HasPrefix(cmd, "am ") {
		uiInvalidateCache()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()

	c := exec.Command("/system/bin/sh", "-c", cmd)
	c.Env = sanitizedEnv()   // 关键：默认不带 LD_LIBRARY_PATH ✗ 防污染系统命令 ✓
	// ★ 2026-11-28 修：超时原来只杀得掉 sh ✗ 杀不掉它的子进程 ✗
	//   实测 `sleep 5` + timeout=1 会真的卡 5 秒才返回（管道被子进程握着）✗
	//   → 给子进程单独开一个进程组，超时时整组 SIGKILL ✓ 立刻返回 ✓
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var so, se strings.Builder
	c.Stdout = &so
	c.Stderr = &se
	if err := c.Start(); err != nil {
		return cmdResult{Stdout: so.String(), Stderr: err.Error(), ExitCode: -1}
	}
	done := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if c.Process != nil {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL) // 负号 = 整组
		}
		<-done
	}

	res := cmdResult{Stdout: so.String(), Stderr: se.String()}
	if c.ProcessState != nil {
		res.ExitCode = c.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.Stderr = strings.TrimSpace(res.Stderr) + " (命令超时)"
	}
	return res
}

func property(key string) string {
	r := runShell("getprop "+shq(key), 10)
	return strings.TrimSpace(r.Stdout)
}

var (
	propMu  sync.Mutex
	propAt  time.Time
	propAll map[string]string
)

// propSnapshot 一次 getprop 取回全部属性（真机实测：全量约 20ms）
// ★ 2026-11-28 性能优化：
//   property() 每次都要起一个 sh + getprop（真机单项约 26ms）
//   system_info 要 5 个 → 约 130~150ms ✗
//   改成「一次 getprop（1477 条全量，约 20ms）+ 本地查表」→ 约 20ms ✓
//   再叠 3 秒缓存 → 连续调用几乎 0 开销 ✓
func propSnapshot(ttl time.Duration) map[string]string {
	propMu.Lock()
	if propAll != nil && time.Since(propAt) < ttl {
		m := propAll
		propMu.Unlock()
		return m
	}
	propMu.Unlock()

	r := runShell("getprop", 10)
	m := make(map[string]string, 1600)
	for _, line := range strings.Split(r.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 5 || line[0] != '[' {
			continue
		}
		i := strings.Index(line, "]: [")
		if i <= 0 {
			continue
		}
		k := line[1:i]
		v := line[i+4:]
		if strings.HasSuffix(v, "]") {
			v = v[:len(v)-1]
		}
		m[k] = v
	}
	if len(m) > 0 {
		propMu.Lock()
		propAll, propAt = m, time.Now()
		propMu.Unlock()
	}
	return m
}

func shq(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// ---- tools ----

func toolSystemInfo(Args) (string, bool) {
	// ★ 2026-11-28：一次 getprop 全量取回再查表（150ms → 约 20ms ✓）
	pm := propSnapshot(3 * time.Second)
	out := map[string]any{
		"name":        ServerName,
		"version":     ServerVersion,
		"android":     pm["ro.build.version.release"],
		"apiLevel":    pm["ro.build.version.sdk"],
		"manufacturer": pm["ro.product.manufacturer"],
		"model":       pm["ro.product.model"],
		"fingerprint": pm["ro.build.fingerprint"],
		"root":        os.Geteuid() == 0,
		"workDir":     os.Getenv("MYMCP_WORK_DIR"),
		"now":         time.Now().Format(time.RFC3339),
	}
	return jsonString(out), false
}

func toolShellExec(args Args) (string, bool) {
	cmd := argString(args, "command")
	if cmd == "" {
		return jsonString(map[string]any{"error": "缺少 command"}), true
	}
	// ★ 2026-11-28：长任务（gradle / aapt2 / 打包 / 编译）别卡在调用里 ✗
	//   真机 stats 里有一次 shell_exec 卡了 180 秒 ✗ 期间整轮对话都动不了 ✗
	//   detach=true → 丢后台跑，立刻返回 pid + 日志路径 ✓
	if argBool(args, "detach", false) {
		dir := filepath.Join(internalDir(), "jobs")
		_ = os.MkdirAll(dir, 0o700)
		stamp := time.Now().UnixNano()
		logf := filepath.Join(dir, fmt.Sprintf("sh_%d.log", stamp))
		pidf := fmt.Sprintf("%s.pid", logf)
		sh := fmt.Sprintf("nohup /system/bin/sh -c %s > %s 2>&1 & echo $! > %s; cat %s",
			shq(cmd), shq(logf), shq(pidf), shq(pidf))
		r := runShell(sh, 20)
		return jsonString(map[string]any{
			"ok":   r.ExitCode == 0,
			"pid":  strings.TrimSpace(r.Stdout),
			"日志":   logf,
			"提示":   "已在后台执行。用 fs_read 看进度（日志会一直长），或 fs_stat 看它还在不在写。",
			"结束判断": "进程结束前日志仍在追加；要判断是否跑完，可 fs_stat 日志路径比较大小两次。",
		}), r.ExitCode != 0
	}
	to := argInt(args, "timeout", 30)
	if to <= 0 || to > 3600 {
		to = 30
	}
	// ★ 2026-11-28 新增「流式」：wait = 最多等多少秒
	//   默认 = timeout（跟以前完全一样：阻塞到结束或被超时杀掉）
	//   设小一点 = 先拿回"已经跑出来的部分输出 + 它还在不在跑"✓
	//   典型用法：编译/安装这种要 30 秒的活，wait=5 先看前 5 秒有没有报错 ✓
	wait := argInt(args, "wait", to)
	if wait <= 0 || wait > to {
		wait = to
	}
	streaming := wait < to

	t0 := time.Now()
	dir := filepath.Join(internalDir(), "jobs")
	_ = os.MkdirAll(dir, 0o700)
	stamp := time.Now().UnixNano()
	outF := filepath.Join(dir, fmt.Sprintf("sh_%d.out", stamp))
	errF := filepath.Join(dir, fmt.Sprintf("sh_%d.err", stamp))
	exitF := filepath.Join(dir, fmt.Sprintf("sh_%d.exit", stamp))

	// 跑法：{ cmd ; } > out 2> err ; echo $? > exit
	//   ★ 用 setsid 让子进程自成一组 ✓ 超时才能整组杀掉（不然只杀掉 sh，孙子进程还活着 ✗）
	//   ★ tmEnvFor 带上 Termux 的 PATH/LD_LIBRARY_PATH（aapt2/d8 等要用）✓
	full := tmEnvFor(cmd) + "{ " + cmd + " ; } > " + shq(outF) + " 2> " + shq(errF) + "; echo $? > " + shq(exitF)
	launch := "nohup setsid /system/bin/sh -c " + shq(full) + " >/dev/null 2>&1 & echo $!"
	lr := runShell(launch, 20)
	pid := 0
	if v := strings.TrimSpace(lr.Stdout); v != "" {
		pid, _ = strconv.Atoi(v)
	}
	if pid <= 0 {
		return jsonString(map[string]any{"error": "启动失败：" + strings.TrimSpace(lr.Stdout+lr.Stderr)}), true
	}

	// 有界等待
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	exitCode := 0
	finished := false
	for {
		if b, err := os.ReadFile(exitF); err == nil {
			exitCode, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			finished = true
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}

	readAll := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return ""
		}
		return string(b)
	}

	m := map[string]any{"用时": time.Since(t0).Round(time.Millisecond).String()}
	if finished {
		m["running"] = false
		m["exitCode"] = exitCode
		m["ok"] = exitCode == 0
		m["stdout"] = readAll(outF)
		m["stderr"] = readAll(errF)
		if exitCode != 0 {
			m["提示"] = "命令返回非 0。看 stderr 第一行通常是真原因；如果是 aapt2/d8 找不到，说明工具链还没装，用 toolchain_init。"
		}
		return jsonString(m), false
	}

	// 还在跑
	m["running"] = true
	m["pid"] = pid
	m["stdout"] = readAll(outF)
	m["stderr"] = readAll(errF)
	m["日志"] = outF
	if streaming {
		n := 0
		if b, err := os.ReadFile(outF); err == nil {
			n = len(b)
		}
		m["提示"] = fmt.Sprintf("只等了 %d 秒，它还在跑 ✓ 已给你到目前的输出。接着看：fs_read(path=%q, offset=%d)；想直接等它结束就再调一次并调大 wait。", wait, outF, n)
	} else {
		// 老语义：等满 timeout 还没结束 → 整组杀掉
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		m["running"] = false
		m["timedOut"] = true
		m["exitCode"] = -1
		m["提示"] = fmt.Sprintf("超过 %d 秒被终止。长任务请用 detach=true 放后台跑，或把 wait 设小一点先看部分输出。", to)
	}
	return jsonString(m), false
}

func toolScriptRun(args Args) (string, bool) {
	script := argString(args, "script")
	if script == "" {
		return jsonString(map[string]any{"error": "缺少 script"}), true
	}
	tmp := "/data/local/tmp/locamcp_script_$$.sh"
	tmp = "/data/local/tmp/locamcp_script.sh"
	if err := os.WriteFile(tmp, []byte(script), 0o700); err != nil {
		return jsonString(map[string]any{"error": "写临时脚本失败: " + err.Error()}), true
	}
	defer os.Remove(tmp)
	// ★ 2026-10-24：脚本也要带上 Termux 环境（和 shell_exec 保持一致）✓
	res := tmRun("/system/bin/sh "+tmp, 120)
	return jsonString(res), false
}

func toolProcessList(Args) (string, bool) {
	res := runShell("ps -A -o PID,USER,PPID,NAME 2>/dev/null || ps -A", 15)
	return jsonString(map[string]any{"processes": splitLines(res.Stdout)}), false
}

func toolBattery(Args) (string, bool) {
	res := runShell("dumpsys battery 2>/dev/null | grep -E 'level|status|health|temperature|voltage|AC powered|USB powered' ", 15)
	fields := map[string]string{}
	for _, line := range splitLines(res.Stdout) {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, ":"); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			fields[k] = v
		}
	}
	// direct fallback
	if len(fields) == 0 {
		lv := strings.TrimSpace(runShell("cat /sys/class/power_supply/battery/capacity 2>/dev/null", 5).Stdout)
		st := strings.TrimSpace(runShell("cat /sys/class/power_supply/battery/status 2>/dev/null", 5).Stdout)
		fields["level"] = lv
		fields["status"] = st
	}
	return jsonString(fields), false
}

func toolStorage(Args) (string, bool) {
	res := runShell("df -h /data /sdcard /system 2>/dev/null", 15)
	return jsonString(map[string]any{"df": splitLines(res.Stdout)}), false
}

func toolPropertyGet(args Args) (string, bool) {
	key := argString(args, "key")
	if key == "" {
		return jsonString(map[string]any{"error": "缺少 key"}), true
	}
	return jsonString(map[string]any{"key": key, "value": property(key)}), false
}

func toolPropertyList(args Args) (string, bool) {
	kw := argString(args, "keyword")
	var res cmdResult
	if kw == "" {
		res = runShell("getprop", 15)
	} else {
		res = runShell("getprop 2>/dev/null | grep " + shq(kw), 15)
	}
	return jsonString(map[string]any{"properties": splitLines(res.Stdout)}), false
}

func toolSettingGet(args Args) (string, bool) {
	ns := argString(args, "namespace")
	key := argString(args, "key")
	if ns == "" || key == "" {
		return jsonString(map[string]any{"error": "需要 namespace 与 key"}), true
	}
	res := runShell("settings get "+shq(ns)+" "+shq(key), 15)
	return jsonString(map[string]any{"namespace": ns, "key": key, "value": strings.TrimSpace(res.Stdout)}), false
}

func toolSettingPut(args Args) (string, bool) {
	ns := argString(args, "namespace")
	key := argString(args, "key")
	val := argString(args, "value")
	if ns == "" || key == "" {
		return jsonString(map[string]any{"error": "需要 namespace 与 key"}), true
	}
	switch ns {
	case "system", "secure", "global":
	default:
		return jsonString(map[string]any{"error": "namespace 必须为 system|secure|global"}), true
	}
	res := runShell("settings put "+shq(ns)+" "+shq(key)+" "+shq(val), 20)
	if res.ExitCode == 0 {
		return jsonString(map[string]any{"ok": true, "namespace": ns, "key": key, "value": val}), false
	}
	return jsonString(map[string]any{"error": res.Stderr + res.Stdout}), true
}

func toolLogcat(args Args) (string, bool) {
	lines := argInt(args, "lines", 100)
	res := runShell("logcat -d -t "+itoa(lines)+" 2>/dev/null", 20)
	return jsonString(map[string]any{"lines": splitLines(res.Stdout)}), false
}

func splitLines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "\n")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
