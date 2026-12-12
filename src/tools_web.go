package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// 在 App 内置浏览器里预览本地网页
// 目的：避免 AI 用隐式意图 ACTION_VIEW 打开（会弹系统浏览器选择框）
func toolWebPreview(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return "缺少参数 path（要预览的 HTML 文件路径）", true
	}
	// /sdcard 与 /storage/emulated/0 互为别名
	alt := path
	if strings.HasPrefix(path, "/sdcard/") {
		alt = "/storage/emulated/0/" + strings.TrimPrefix(path, "/sdcard/")
	} else if strings.HasPrefix(path, "/storage/emulated/0/") {
		alt = "/sdcard/" + strings.TrimPrefix(path, "/storage/emulated/0/")
	}
	if _, err := os.Stat(path); err != nil {
		if _, err2 := os.Stat(alt); err2 == nil {
			path = alt
		} else {
			return fmt.Sprintf("文件不存在：%s", path), true
		}
	}

	title := argString(args, "title")
	if title == "" {
		title = "网页预览"
	}

	// ★ 2026-09-26 修：WebView 只认 file:// 或 http(s) ✗
	//   传裸路径（/storage/…）会触发 App 的「无法打开」+ 白屏 ✗
	u := path
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") &&
		!strings.HasPrefix(u, "file://") && !strings.HasPrefix(u, "content://") {
		u = "file://" + u
	}
	cmd := exec.Command("sh", "-c",
		"am start -n shop.LOCAmcp.xyz/ui.WebActivity -e url "+shq(u)+" -e title "+shq(title))
	out, err := cmd.CombinedOutput()
	res := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Sprintf("打开失败：%v\n%s", err, res), true
	}
	return fmt.Sprintf("已在 App 内置浏览器打开网页预览：%s", path), false
}
