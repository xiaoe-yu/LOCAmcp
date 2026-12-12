package main

import (
	"strings"
)

func toolAppList(args Args) (string, bool) {
	isSys := argString(args, "system")
	flag := ""
	switch isSys {
	case "true":
		flag = "-s"
	case "false":
		flag = "-3"
	}
	res := runShell("pm list packages "+flag+" 2>/dev/null", 30)
	pkgs := []string{}
	for _, line := range splitLines(res.Stdout) {
		if strings.HasPrefix(line, "package:") {
			pkgs = append(pkgs, strings.TrimPrefix(line, "package:"))
		}
	}
	return jsonString(map[string]any{"count": len(pkgs), "packages": pkgs}), false
}

func toolAppInfo(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	res := runShell("dumpsys package "+shq(pkg)+" 2>/dev/null | grep -E 'versionName|versionCode|firstInstallTime|lastUpdateTime|pkg=|Package \\[|uid=|User 0' | head -40", 30)
	return jsonString(map[string]any{"package": pkg, "info": splitLines(res.Stdout)}), false
}

func toolAppLaunch(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	// 优先用 monkey 拉起主 Activity
	res := runShell("monkey -p "+shq(pkg)+" -c android.intent.category.LAUNCHER 1 2>&1", 30)
	if res.ExitCode != 0 {
		// 兜底：am start
		res2 := runShell("am start --user 0 -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p "+shq(pkg)+" 2>&1", 30)
		res = res2
	}
	return jsonString(map[string]any{"package": pkg, "stdout": strings.TrimSpace(res.Stdout), "stderr": strings.TrimSpace(res.Stderr), "exitCode": res.ExitCode}), res.ExitCode != 0
}

func toolAppStop(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	res := runShell("am force-stop "+shq(pkg)+" 2>&1", 20)
	return jsonString(map[string]any{"package": pkg, "ok": res.ExitCode == 0, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
}

func toolAppInstall(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	res := runShell("pm install -r -d "+shq(path)+" 2>&1", 120)
	return jsonString(map[string]any{"path": path, "output": strings.TrimSpace(res.Stdout + res.Stderr), "ok": res.ExitCode == 0}), res.ExitCode != 0
}

func toolAppUninstall(args Args) (string, bool) {
	pkg := argString(args, "package")
	keep := argBool(args, "keepData", false)
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	cmd := "pm uninstall "
	if keep {
		cmd += "-k "
	}
	cmd += shq(pkg) + " 2>&1"
	res := runShell(cmd, 60)
	return jsonString(map[string]any{"package": pkg, "keepData": keep, "output": strings.TrimSpace(res.Stdout + res.Stderr), "ok": res.ExitCode == 0}), res.ExitCode != 0
}

func toolAppClearData(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	res := runShell("pm clear "+shq(pkg)+" 2>&1", 40)
	return jsonString(map[string]any{"package": pkg, "output": strings.TrimSpace(res.Stdout + res.Stderr), "ok": res.ExitCode == 0}), res.ExitCode != 0
}
