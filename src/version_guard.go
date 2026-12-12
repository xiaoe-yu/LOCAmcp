package main

// version_guard.go —— 版本号与强制更新的护栏（2026-09-25 修）
//
// ★ 老代码的坑：ServerVersion 硬编码 "1.0.14" ✗ 而 module.prop 已经 1.0.16 ✗
//   → 一旦作者把"最低要求版本"提到 1.0.15，**连最新版自己都会被锁死** ✗✗
// ★ 现在：版本号从 module.prop 读 ✓ 发布只改一处 ✓ 再也不会错位 ✓

import (
	"os"
	"strings"
)

// ServerVersion 运行时版本号（module.prop 优先，读不到才用默认值）
var ServerVersion = serverVersionFromModuleProp()

func serverVersionFromModuleProp() string {
	for _, p := range []string{
		"/data/adb/modules/" + ModuleID + "/module.prop",
		"/data/adb/modules_update/" + ModuleID + "/module.prop",
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasPrefix(ln, "version=") {
				continue
			}
			v := strings.TrimSpace(strings.TrimPrefix(ln, "version="))
			v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
			if v != "" {
				return v
			}
		}
	}
	return ServerVersionDefault
}

// versionToolExempt：即使"版本过低"锁死了，这几个工具仍然可用 ✓
// （不然用户连「我该去哪更新」都问不到 ✗ 售后没法做 ✗）
func versionToolExempt(n string) bool {
	switch n {
	case "version_check", "update_notice", "update_refresh":
		return true
	}
	return false
}
