package main

// ime_helper.go —— 输入法通道（2026-09-25 恢复）
// ★ 机制：把待输入文字写到约定文件 ✓ 再切到模块内置的 LocamcpIme ✓
//   IME 读到文件就把内容提交到当前输入框 ✓（中文/emoji 都能过 ✓）
import (
	"os"
	"strings"
)

var imePendFile = "/data/adb/locamcp-mcp/ime_pending.txt"
// * 商店域名不写明文 + 走加密 *
var imePkgHint = "shop.LOCAmcp.xyz"

// imeChannelOK 通道可用吗 ✓（模块的 IME 装了 ✓）
func imeChannelOK() bool {
	r := runShell("ime list -a 2>/dev/null | grep -c "+shq(imePkgHint), 12)
	return strings.TrimSpace(r.Stdout) != "0" && strings.TrimSpace(r.Stdout) != ""
}

// imeSendText 走 IME 通道发文字 ✓
func imeSendText(text string) (bool, string) {
	os.MkdirAll("/data/adb/locamcp-mcp", 0755)
	if err := os.WriteFile(imePendFile, []byte(text), 0644); err != nil {
		return false, "写待发文件失败: " + err.Error()
	}
	// 找模块 IME 的完整 ID ✓
	r := runShell("ime list -a 2>/dev/null | grep "+shq(imePkgHint)+" | head -1 | tr -d '\\r'", 12)
	id := strings.TrimSpace(r.Stdout)
	if id == "" {
		return false, "没找到模块输入法（是不是没启用 ✓ 去 设置→语言和输入法 打开 LOCAmcp 输入法 ✓）"
	}
	// 切过去 ✓（切完 IME 会读文件并提交 ✓）
	r2 := runShell("ime set "+shq(id)+" 2>&1", 20)
	out := strings.TrimSpace(r2.Stdout + r2.Stderr)
	ok := !strings.Contains(strings.ToLower(out), "error") && !strings.Contains(out, "Unknown")
	if ok {
		return true, "已切到模块输入法 ✓ 文字会由它提交到输入框 ✓（" + id + "）"
	}
	return false, "切换输入法失败: " + out
}
