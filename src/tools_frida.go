package main

// ============================================================================
// tools_frida.go —— Frida 集成（2026-10-01）
// ------------------------------------------------------------
// 用途（手机动态分析 ✓）：
//   · frida_ps        列出可注入的进程
//   · frida_run       注入任意 JS 脚本（最灵活：hook / 打印参数 / 改行为 ✓）
//   · frida_dump_so   ★ 把某个 so 从内存里 dump 出来（脱壳的正解 ✓ 加密 so 只有运行时才有明文 ✓）
// 依赖：bin/frida-server（已随模块放好 ✓）+ Termux 的 frida CLI（pip install frida-tools ✓）
// 设计：frida-server 没跑就自动拉起 ✓；dump 出来的文件再用 elf_fixdump 修一下就能分析 ✓
// ============================================================================

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "frida_ps", Description: "列出可注入的进程（Frida ✓ 需 frida-server 在跑，会自动拉起 ✓）", InputSchema: obj(), Handler: toolFridaPs})

	reg(&Tool{Name: "frida_run", Description: "★ 注入 JS 脚本到目标进程（hook/打印参数/改逻辑 ✓ 也可显式 spawn 挂起启动 ✓ 绕启动期检测）", InputSchema: obj(
		prop("target", "包名（一个进程 ✓）或 PID ✓", true),
		prop("script", "Frida JS 代码，或 .js 文件路径 ✓", true),
		prop("seconds", "跑多少秒后自动退出（默认 20 ✓）", false),
		prop("spawn", "true=先启动再注入（更早 ✓ 默认 false=注入到已运行的进程 ✓）", false),
	), Handler: toolFridaRun})

	reg(&Tool{Name: "frida_dump_so", Description: "★★ 把某个 so 从内存里 dump 出来（脱壳正解 ✓ 得到明文后再 elf_fixdump → r2_cmd 分析 ✓）", InputSchema: obj(
		prop("target", "包名或 PID（要正在运行 ✓）", true),
		prop("module", "模块名，如 libfoo.so（要完整名 ✓ 可先用 frida_ps/或 modules 列表查 ✓）", true),
		prop("out", "保存路径（默认工作目录/dumps/<模块名>.frida.so ✓）", false),
		prop("spawn", "true=先启动再注入（反调试严的目标建议 true ✓ 默认 false）", false),
	), Handler: toolFridaDumpSo})
}

func fridaCLI() string {
	for _, p := range []string{
		"/data/adb/locamcp-mcp/bin/frida-inject",
		"/data/data/com.termux/files/usr/bin/frida-inject",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p := tmWhich("frida"); p != "" {
		return p
	}
	return ""
}

func fridaServer() string {
	for _, p := range []string{
		"/data/adb/modules/locamcp.android/bin/frida-server",
		"/data/data/com.termux/files/usr/bin/frida-server",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// ensureFridaServer 没在跑就拉起来（后台 ✓）
func ensureFridaServer() (string, error) {
	fs := fridaServer()
	if fs == "" {
		return "", fmt.Errorf("没有 frida-server ✗ 先下载：frida/frida releases 里的 frida-server-<版本>-android-arm64.xz ✓ 解压后放到 " +
			"/data/adb/modules/locamcp.android/bin/frida-server ✓ chmod 755 ✓")
	}
	if r := runShell("pgrep -f frida-server >/dev/null 2>&1 && echo RUN", 6); strings.Contains(r.Stdout, "RUN") {
		return "已在运行 ✓", nil
	}
	runShell("nohup "+shq(fs)+" >/dev/null 2>&1 &", 6)
	time.Sleep(2 * time.Second)
	if r := runShell("pgrep -f frida-server >/dev/null 2>&1 && echo RUN", 6); strings.Contains(r.Stdout, "RUN") {
		return "已自动拉起 ✓", nil
	}
	return "启动失败 ✗（看 /data/adb/locamcp-mcp/logs 或手动跑一次看报错 ✓）", nil
}

func toolFridaPs(args Args) (string, bool) {
	st, _ := ensureFridaServer()
	f := fridaCLI()
	if f == "" {
		return jsonString(map[string]any{"ok": false, "error": "没有 frida CLI ✗ 在 Termux 里装：pkg install -y python && pip install -U frida-tools ✓", "server": st}), true
	}
    r := runShell("ps -A -o pid,args 2>/dev/null | head -40", 20)   // frida-inject 不能列进程 ✗ 用 ps ✓
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	if out == "" {
		out = "（没输出 ✗ 检查 frida-server 是否在跑 ✓ 以及 App 是否开了反调试 ✗）"
	}
	return jsonString(map[string]any{"ok": true, "server": st, "进程": out}), false
}

func toolFridaRun(args Args) (string, bool) {
	target := strings.TrimSpace(argString(args, "target"))
	script := argString(args, "script")
	if target == "" || strings.TrimSpace(script) == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 target 和 script ✓"}), true
	}
	secs := siteInt(args, "seconds", 20)
	spawn := argBool(args, "spawn", false)
	st, _ := ensureFridaServer()
	f := fridaCLI()
	if f == "" {
		return jsonString(map[string]any{"ok": false, "error": "没有 frida CLI ✗ 装：pkg install -y python && pip install -U frida-tools ✓"}), true
	}
	// script 可以是文件路径，也可以是代码 ✓
	sf := script
	if !strings.HasSuffix(strings.TrimSpace(script), ".js") || strings.Contains(script, "\n") {
		sf = filepath.Join(workDir(), "frida", fmt.Sprintf("script_%d.js", time.Now().Unix()))
		os.MkdirAll(filepath.Dir(sf), 0o755)
		if err := os.WriteFile(sf, []byte(script), 0o644); err != nil {
			return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
		}
	}
	attach := "-n " + shq(target)
	if len(target) > 0 && target[0] >= 48 && target[0] <= 57 { attach = "-p " + shq(target) }   // ★ 纯数字=按 PID 注入 ✓
	if spawn {
		attach = "-n " + shq(target)
	}
    cmd := fmt.Sprintf("timeout %d %s %s -s %s 2>&1 | tail -40", secs+8, shq(f), attach, shq(sf))
	r := runShell(cmd, secs+20)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	return jsonString(map[string]any{"ok": true, "target": target, "spawn": spawn, "server": st,
		"输出": out, "脚本": sf, "秒数": secs}), false
}

// frida_dump_so 用一段标准 JS 把整个模块镜像读出来 ✓
func toolFridaDumpSo(args Args) (string, bool) {
	target := strings.TrimSpace(argString(args, "target"))
	mod := strings.TrimSpace(argString(args, "module"))
	if target == "" || mod == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 target（包名/PID）和 module（完整模块名 ✓）"}), true
	}
	out := strings.TrimSpace(argString(args, "out"))
	if out == "" {
		out = filepath.Join(workDir(), "dumps", strings.TrimSuffix(mod, ".so")+".frida.so")
	}
	os.MkdirAll(filepath.Dir(out), 0o755)
	spawn := argBool(args, "spawn", false)
	js := fmt.Sprintf("\nvar MOD = %q, OUT = %q;\ntry {\n  var m = Process.getModuleByName(MOD);\n  var base = m.base, size = m.size;\n  console.log(\"MODULE \" + m.name + \" base=\" + base + \" size=\" + size);\n  var f = new File(OUT, \"wb\");\n  var CH = 0x10000, done = 0;\n  for (var off = 0; off < size; off += CH) {\n    var n = Math.min(CH, size - off);\n    var buf;\n    try { buf = Memory.readByteArray(base.add(off), n); }\n    catch (e) { buf = new ArrayBuffer(n); }\n    f.write(buf); done += n;\n  }\n  f.flush(); f.close();\n  console.log(\"DUMPED \" + done + \" bytes -> \" + OUT);\n} catch (e) { console.log(\"ERR \" + e); }\n", mod, out)
	sf := filepath.Join(workDir(), "frida", "dumpso.js")
	os.MkdirAll(filepath.Dir(sf), 0o755)
	if err := os.WriteFile(sf, []byte(js), 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	st, _ := ensureFridaServer()
	f := fridaCLI()
	if f == "" {
		return jsonString(map[string]any{"ok": false, "error": "没有 frida CLI ✗ 装：pkg install -y python && pip install -U frida-tools ✓", "server": st}), true
	}
	attach := "-n " + shq(target)
	if len(target) > 0 && target[0] >= 48 && target[0] <= 57 { attach = "-p " + shq(target) }   // ★ 纯数字=按 PID 注入 ✓
	if spawn {
		attach = "-n " + shq(target)
	}
    cmd := fmt.Sprintf("timeout 60 %s %s -s %s 2>&1 | tail -25", shq(f), attach, shq(sf))
	r := runShell(cmd, 120)
	log := strings.TrimSpace(r.Stdout + r.Stderr)
	fi, err := os.Stat(out)
	size := int64(0)
	if err == nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{
		"ok": size > 0, "target": target, "module": mod, "output": out, "导出字节": size,
		"server": st, "frida输出": log,
		"下一步": "elf_fixdump(path=\"" + out + "\") → 补节表 → r2_decompile / r2_funcs / elf_disasm 分析 ✓",
		"若失败": "① 模块名要完整（先用 frida_run 跑 `console.log(JSON.stringify(Process.enumerateModules().map(m=>m.name)))` 列表 ✓）" +
			"② 目标有反调试 ✗ 试 spawn=true ③ 还没解密完 ✗ 换时机再 dump ✓",
	}), size == 0
}
