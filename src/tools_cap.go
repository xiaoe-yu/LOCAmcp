package main

// ============================================================================
// tools_cap.go —— 统一的「截断必须有标记」辅助（2026-10-25 新增）
// ------------------------------------------------------------
// 起因（用户实测）：
//   axml_decode 出来 5.6 万字符、dex_strings 几千条，
//   客户端的展示窗口只有前 2000 字符左右，而返回里【一个字的提示都没有】✗
//   → AI 会把"前一段"当成"全部"✗ 结论直接错 ✗
// 规则（照抄 bin_strings / elf_symbols 那套已经验证过的样板 ✓）：
//   ① 工具自己先截到安全长度 ✓（不要把几十万字符硬塞给客户端 ✗）
//   ② 返回 truncated:true + note（说清 共多少 / 给了多少 / 怎么拿更多）✓
//   ③ 计数和提示放在 JSON 最前面 ✓（用 struct 保证顺序 ✗ map 会按 key 排序 ✗）
// ============================================================================

import "unicode/utf8"

// capText 按【字符】截断 ✓（不能按字节 ✗ 中文会被切成半个字 ✗）
// 返回（截断后的文本, 是否截断, 总字符数）
func capText(s string, maxChars int) (string, bool, int) {
	total := utf8.RuneCountInString(s)
	if maxChars <= 0 || total <= maxChars {
		return s, false, total
	}
	r := []rune(s)
	return string(r[:maxChars]), true, total
}

// capList 按条数截断 ✓ 返回（截断后的切片, 是否截断, 总条数）
func capList(items []string, max int) ([]string, bool, int) {
	total := len(items)
	if max <= 0 || total <= max {
		return items, false, total
	}
	return items[:max], true, total
}
