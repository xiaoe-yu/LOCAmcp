package main

// tools_capture.go —— 抓包助手（2026-09-28 新加 ✓）
// 4 个工具：capture_start / capture_stop / capture_fix / capture_status
// 真正干活的是 /data/adb/locamcp-mcp/bin/capture ✓（守护 + 自愈都在那个脚本里 ✓）

import (
	"os/exec"
	"strings"
)

func captureToolPath() string { return "/data/adb/locamcp-mcp/bin/capture" }

func runCaptureTool(args ...string) (string, bool) {
	bin := captureToolPath()
	out, err := exec.Command(bin, args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if s == "" {
		s = "返回空说明工具未就绪"
		if err != nil {
			s += "（" + err.Error() + "）"
		}
	}
	return s, false
}

func toolCaptureStart(a Args) (string, bool) {
	p := strings.TrimSpace(argString(a, "port"))
	if p == "" {
		p = "8899"
	}
	return runCaptureTool("start", p)
}

func toolCaptureStop(a Args) (string, bool)   { return runCaptureTool("stop") }
func toolCaptureFix(a Args) (string, bool)    { return runCaptureTool("fix") }
func toolCaptureStatus(a Args) (string, bool) { return runCaptureTool("status") }

func init() {
	reg(&Tool{
		Name:        "capture_start",
		Description: "开始抓包：设手机全局代理到抓包工具（默认 8899）；自动带守护，代理一死自动清掉恢复网络",
		InputSchema: obj(prop("port", "端口或 ip:端口（如 8899 或 192.168.1.5:8888）", false)),
		Handler:     toolCaptureStart,
	})
	reg(&Tool{
		Name:        "capture_stop",
		Description: "结束抓包：清掉全局代理 + 杀掉抓包进程，恢复正常网络",
		InputSchema: obj(),
		Handler:     toolCaptureStop,
	})
	reg(&Tool{
		Name:        "capture_fix",
		Description: "网络不通时跑这个：强力清代理和残留进程（等于抓包恢复脚本）",
		InputSchema: obj(),
		Handler:     toolCaptureFix,
	})
	reg(&Tool{
		Name:        "capture_status",
		Description: "查看抓包状态：当前代理、端口占用、能否联网",
		InputSchema: obj(),
		Handler:     toolCaptureStatus,
	})
}
