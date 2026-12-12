package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func workDir() string {
	if wd := os.Getenv("MYMCP_WORK_DIR"); wd != "" {
		return wd
	}
	return "/storage/emulated/0/locamcp"
}

func toolScreenShot(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		dir := filepath.Join(workDir(), "screenshots")
		os.MkdirAll(dir, 0o755)
		path = filepath.Join(dir, "shot_"+time.Now().Format("20060102_150405")+".png")
	}
	os.MkdirAll(filepath.Dir(path), 0o755)
	res := runShell("screencap -p "+shq(path)+" 2>&1", 30)
	if res.ExitCode != 0 {
		return jsonString(map[string]any{"error": strings.TrimSpace(res.Stdout + res.Stderr)}), true
	}
	fi, err := os.Stat(path)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": path, "bytes": fi.Size()}), false
}

func toolForeground(Args) (string, bool) {
	res := runShell("dumpsys window windows 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -4", 20)
	if strings.TrimSpace(res.Stdout) == "" {
		res = runShell("dumpsys activity activities 2>/dev/null | grep -E 'ResumedActivity|mFocusedApp' | head -4", 20)
	}
	return jsonString(map[string]any{"foreground": splitLines(res.Stdout)}), false
}

func toolTap(args Args) (string, bool) {
	x := argInt(args, "x", -1)
	y := argInt(args, "y", -1)
	if x < 0 || y < 0 {
		return jsonString(map[string]any{"error": "需要有效的 x,y"}), true
	}
	res := runShell(fmt.Sprintf("input tap %d %d 2>&1", x, y), 15)
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "x": x, "y": y, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
}

func toolSwipe(args Args) (string, bool) {
	x1 := argInt(args, "x1", -1)
	y1 := argInt(args, "y1", -1)
	x2 := argInt(args, "x2", -1)
	y2 := argInt(args, "y2", -1)
	dur := argInt(args, "durationMs", 300)
	if x1 < 0 || y1 < 0 || x2 < 0 || y2 < 0 {
		return jsonString(map[string]any{"error": "需要有效的坐标"}), true
	}
	res := runShell(fmt.Sprintf("input swipe %d %d %d %d %d 2>&1", x1, y1, x2, y2, dur), 15)
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
}

func toolInputText(args Args) (string, bool) {
	text := argString(args, "text")
	if text == "" {
		return jsonString(map[string]any{"error": "缺少 text"}), true
	}
	// input text 对空格等特殊字符敏感，转成 %s 空格占位处理
	safe := text
	cmd := "input text " + shellEscapeArg(safe)
	res := runShell(cmd+" 2>&1", 15)
	if res.ExitCode != 0 && strings.Contains(safe, " ") {
		// 空格无法直接输入，逐字符或告知
		return jsonString(map[string]any{"ok": false, "error": "input text 不支持空格等特殊字符，请改用其他方式", "raw": strings.TrimSpace(res.Stdout + res.Stderr)}), true
	}
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
}

func toolInputKey(args Args) (string, bool) {
	kc := argString(args, "keycode")
	if kc == "" {
		return jsonString(map[string]any{"error": "缺少 keycode"}), true
	}
	res := runShell("input keyevent "+shellEscapeArg(kc)+" 2>&1", 15)
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "keycode": kc, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
}

// shellEscapeArg quotes an argument for /system/bin/sh.
func shellEscapeArg(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
