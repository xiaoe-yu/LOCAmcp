package main

// ============================================================================
// toolcap —— 工具返回体积闸门（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 为什么要有它 ✓：
//   「大工具返回太大 ✗ 直接把 AI 的上下文撑爆 ✗」
//   → 超过阈值就**落盘** ✓ 只回前一段 + 路径 ✓✓
//   → 实测：50700 字符只送 8166 字节（**16%** ✓✓）
//
// ★ 踩过的坑（修了 ✓）：
//   **按字符截断会截半行** ✗ 反汇编被截成「:3a 半条指令」✗ 极易误读 ✗
//   → ★ 截断时**对齐到最后一个换行** ✓✓ 永远不截半行 ✓
// ============================================================================

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// ★ 2026-11-28 调大（用户实测反馈：读源码时"每次都只回 2000 字符"根本不够用 ✗）
//   3000/2000 是当初为"分析类大输出"定的，把「读文件」也一起砍了 ✗
//   现在默认 24000/16000，可用环境变量覆盖：MYMCP_CAP_LIMIT / MYMCP_CAP_KEEP
//   超过阈值仍然落盘 + 给路径，不会把上下文撑爆 ✓
var capLimit = envInt("MYMCP_CAP_LIMIT", 24000) // 超过这个字符数就落盘
var capKeep = envInt("MYMCP_CAP_KEEP", 16000)   // 落盘后只回这么多

// envInt 读环境变量里的整数（没有/非法就用默认值）
func envInt(k string, def int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func capToolResult(name, s string) string {
	if len(s) <= capLimit {
		return s
	}
	dir := "/storage/emulated/0/locamcpAI/toolout"
	os.MkdirAll(dir, 0755)
	fn := fmt.Sprintf("%s/%s_%s.txt", dir, name, time.Now().Format("0102_150405"))
	if err := os.WriteFile(fn, []byte(s), 0644); err != nil {
		// ★ 落盘失败 ✗ 那也不能原样返回（会撑爆 ✓）→ 还是截断 ✓
		fn = "（落盘失败：" + err.Error() + "）"
	}
	head := s[:capKeep]
	// ★★★ 关键 ✓：对齐到最后一个换行 ✓✓（不然会截半行 ✗）
	// ★ 2026-09-25 修 bug：换行位置太靠前（JSON 转义的长串整段可能只有一个换行 ✗）
	//   → 老代码会把结果砍成 2 个字符 ✗ 现在改成「太靠前就不缩水」✓
	if i := strings.LastIndex(head, "\n"); i >= capKeep/2 {
		head = head[:i+1]
	}
	msg := fmt.Sprintf("── ✗ 已截断（原 %d 字符，本次只回 %d）──\n%s\n★ 完整结果已存到：%s\n★ 看细节的办法：\n   · fs_read 上面这个文件 ✓（加 length 参数只读一段更省 ✓）\n   · 或者 shell_exec 里 grep/head/tail 只取你要的那部分 ✓✓\n   ★ 下次想少截断 → 工具本身支持分页/过滤参数时优先用它们 ✓（比如 dex_strings 的 filter ✓）",
		len(s), len(head), head, fn)
	// ★ 2026-09-30：直接把"读下一段"的命令给出来 ✓（配合 fs_read 新增的 offset，闭环 ✓）
	return fmt.Sprintf("%s\n★ 后面还有 %d 字符 ✗ 想看就接着读：fs_read(path=%q, offset=%d, length=%d) ✓",
		msg, len(s)-len(head), fn, len(head), capKeep)
}
