package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "anti_detect", Description: "反检测：检查 Frida/抓包/模拟器/多开等环境风险", InputSchema: obj(), Handler: toolAntiDetect})
	reg(&Tool{Name: "card_device", Description: "查看当前激活绑定的设备标识", InputSchema: obj(), Handler: toolCardDevice})
	reg(&Tool{Name: "usage_log", Description: "查看本地使用日志（激活/工具调用记录）", InputSchema: obj(
		prop("lines", "行数，默认 50", false),
	), Handler: toolUsageLog})
}

var usageLogPath = "/data/adb/locamcp-mcp/usage.log"

func appendUsage(name string) {
	os.MkdirAll("/data/adb/locamcp-mcp", 0o700)
	f, err := os.OpenFile(usageLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s\t%s\n", time.Now().Format("2006-01-02 15:04:05"), name)
	// 编号轮转：>1MB 切到 .1/.2（保留 2 份）
	if fi, err := f.Stat(); err == nil && fi.Size() > 1024*1024 {
		os.Remove(usageLogPath + ".2")
		os.Rename(usageLogPath+".1", usageLogPath+".2")
		os.Rename(usageLogPath, usageLogPath+".1")
	}
}

func toolUsageLog(args Args) (string, bool) {
	n := argInt(args, "lines", 50)
	if n <= 0 || n > 2000 {
		n = 50
	}
	data, err := os.ReadFile(usageLogPath)
	if err != nil {
		return jsonString(map[string]any{"count": 0, "lines": []string{}, "note": "暂无日志"}), false
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return jsonString(map[string]any{"count": len(all), "lines": all}), false
}

func toolCardDevice(Args) (string, bool) {
	licState.Lock()
	card := licState.card
	active := licState.active
	exp := licState.expText
	licState.Unlock()
	return jsonString(map[string]any{
		"deviceId":  deviceID(),
		"activated": active,
		"card":      card,
		"expire":    exp,
		"contact":   licBuy,
	}), false
}

func toolAntiDetect(Args) (string, bool) {
	findings := []string{}
	score := 0

	// Frida
	fr := runShell("ls -d /data/local/tmp/*frida* /data/local/tmp/re.frida.server 2>/dev/null; ps -A 2>/dev/null | grep -i -E 'frida|gum-js' | head -3; cat /proc/net/tcp 2>/dev/null | grep -i '69A2' ", 20)
	if strings.TrimSpace(fr.Stdout) != "" {
		findings = append(findings, "检测到 Frida（文件/进程/27042端口）")
		score += 40
	}
	// Xposed / LSPosed
	xp := runShell("ls /data/adb/modules 2>/dev/null | grep -i -E 'lsposed|xposed|zygisk'; ls -d /data/adb/lspd 2>/dev/null", 15)
	if strings.TrimSpace(xp.Stdout) != "" {
		findings = append(findings, "检测到 LSPosed/Xposed 框架")
		score += 20
	}
	// 代理/抓包
	proxy := strings.TrimSpace(runShell("settings get global http_proxy", 10).Stdout)
	if proxy != "" && proxy != "null" && proxy != ":0" {
		findings = append(findings, "系统设置了 HTTP 代理（可能抓包）: "+proxy)
		score += 25
	}
	ca := runShell("ls /data/misc/user/0/cacerts-added 2>/dev/null | wc -l", 10)
	if strings.TrimSpace(ca.Stdout) != "" && strings.TrimSpace(ca.Stdout) != "0" {
		findings = append(findings, "检测到用户安装的 CA 证书（可能抓包）: "+strings.TrimSpace(ca.Stdout)+" 个")
		score += 20
	}
	// 模拟器
	emu := runShell("getprop ro.hardware; getprop ro.product.model; getprop ro.kernel.qemu", 10)
	low := strings.ToLower(emu.Stdout)
	if strings.Contains(low, "goldfish") || strings.Contains(low, "ranchu") || strings.Contains(low, "emulator") || strings.Contains(low, "1") && strings.Contains(low, "qemu") {
		findings = append(findings, "疑似模拟器环境")
		score += 30
	}
	// 多用户/多开
	mu := runShell("ls /data/user 2>/dev/null | wc -l", 10)
	if strings.TrimSpace(mu.Stdout) != "" && strings.TrimSpace(mu.Stdout) != "1" {
		findings = append(findings, "存在多个用户空间（可能多开）: "+strings.TrimSpace(mu.Stdout))
		score += 15
	}

	level := "低"
	if score >= 60 {
		level = "高"
	} else if score >= 30 {
		level = "中"
	}
	return jsonString(map[string]any{
		"riskScore": score,
		"riskLevel": level,
		"findings":  findings,
		"clean":     len(findings) == 0,
	}), false
}

// isPremiumTool 需要卡密的高权限工具前缀
func isPremiumTool(name string) bool {
	for _, p := range []string{
		"mem_", "bin_", "elf_", "elgg_",
		"macro_", "tap_", "sched_", "trigger_", "ui_",
		"archive", "app_backup", "app_restore", "apk_", "dex_", "apktool", "jadx", "java_", "javac", "job_", "toolchain",
	} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
