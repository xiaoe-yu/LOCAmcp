package main

// ============================================================================
// tools_r2.go —— radare2 集成（2026-10-01）
// ------------------------------------------------------------
// 为什么：llvm-objdump 依赖节表 ✗ → 加固 so / 内存 dump 反汇编不了 ✗
//         r2（radare2）按程序头工作 ✓ 无节表也能反汇编 ✓ 还能出伪代码(pdc) / 交叉引用 ✓
// 依赖：Termux 里的 r2（pkg install radare2 ✓）
// 三个工具：
//   r2_cmd      跑任意 r2 命令（最灵活 ✓）
//   r2_decompile 出某个函数的伪代码（pdc ✓）
//   r2_funcs    列函数（afl ✓ 自动分析）
// ============================================================================

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "r2_cmd", Description: "★ 用 radare2 分析文件（无节表的 so / 内存 dump 也能反汇编 ✓）：跑任意 r2 命令，如 aaa; afl; pdf @ main; izz; axt @ 0x1234 ✓", InputSchema: obj(
		prop("path", "目标文件（ELF/so/bin ✓）", true),
		prop("cmds", "r2 命令（分号分隔 ✓ 默认 aaa;afl ~20）", false),
		prop("addr", "可选：分析基址（内存 dump 用 ✓ 如 0x7e8fa62000）", false),
	), Handler: toolR2Cmd})

	reg(&Tool{Name: "r2_decompile", Description: "★ 出伪代码（r2 的 pdc）：给函数名或地址 ✓ 比反汇编好读 ✓", InputSchema: obj(
		prop("path", "目标文件 ✓", true),
		prop("func", "函数名或地址（如 sym.imp.malloc / 0x44000 ✓ 留空=entry0 ✓）", false),
	), Handler: toolR2Decompile})

	reg(&Tool{Name: "r2_funcs", Description: "列函数（r2 自动分析 afl ✓ 带地址/大小/名字 ✓ 无符号时也能按调用图推出来 ✓）", InputSchema: obj(
		prop("path", "目标文件 ✓", true),
		prop("limit", "最多列几个（默认 60 ✓）", false),
	), Handler: toolR2Funcs})
}

// r2Path 找 r2 可执行文件（Termux 或模块 bin ✓）
func r2Path() string {
	for _, p := range []string{
		"/data/data/com.termux/files/usr/bin/r2",
		"/data/adb/modules/locamcp.android/bin/r2",
		"/data/data/com.termux/files/usr/bin/radare2",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p := tmWhich("r2"); p != "" {
		return p
	}
	return ""
}

func r2Run(path, cmds, addr string, timeout time.Duration) (string, error) {
	r2, ensErr := r2Ensure()
	if ensErr != nil {
		return "", ensErr
	}
	args := []string{"-q", "-e", "scr.color=0", "-e", "bin.cache=true"}
	if addr != "" {
		args = append(args, "-B", addr) // 让 r2 把这段内存当"基址 addr 的镜像"看 ✓
	}
	// 命令走 -c（用分号分隔 ✓）
	if cmds == "" {
		cmds = "aaa; afl"
	}
	args = append(args, "-c", cmds, "-c", "q", path)
	cmd := shq(r2) + " " + strings.Join(quoteEach(args), " ")
	r := runShell(cmd, int(timeout.Seconds()))
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	if out == "" {
		return "", fmt.Errorf("r2 没输出 ✗（文件可能不是 ELF ✗ 或 r2 装得不对 ✗）")
	}
	return out, nil
}

func quoteEach(a []string) []string {
	out := make([]string, 0, len(a))
	for _, s := range a {
		out = append(out, shq(s))
	}
	return out
}

func toolR2Cmd(args Args) (string, bool) {
	path := strings.TrimSpace(argString(args, "path"))
	if _, err := os.Stat(path); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "文件不存在：" + path}), true
	}
	cmds := argString(args, "cmds")
	addr := strings.TrimSpace(argString(args, "addr"))
	out, err := r2Run(path, cmds, addr, 180*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": path, "命令": cmds, "输出": out}), false
}

func toolR2Decompile(args Args) (string, bool) {
	path := strings.TrimSpace(argString(args, "path"))
	funcName := strings.TrimSpace(argString(args, "func"))
	if funcName == "" {
		funcName = "entry0"
	}
	out, err := r2Run(path, "aaa; s "+funcName+"; pdc", "", 240*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": path, "函数": funcName, "伪代码": out,
		"提示": "如果这个函数名不存在 ✗ 先用 r2_funcs 看有哪些函数 ✓"}), false
}

func toolR2Funcs(args Args) (string, bool) {
	path := strings.TrimSpace(argString(args, "path"))
	limit := siteInt(args, "limit", 60)
	if limit <= 0 || limit > 3000 {
		limit = 60
	}
	out, err := r2Run(path, "aaa; afl", "", 240*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	lines := strings.Split(out, "\n")
	if len(lines) > limit {
		lines = lines[:limit]
	}
	return jsonString(map[string]any{"ok": true, "path": path, "函数数(截取)": len(lines), "函数": lines}), false
}
