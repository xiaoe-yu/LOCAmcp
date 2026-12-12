package main

// unpack_e2e_test.go —— 自动脱壳实战测试（2026-10-01）
// 拿真 App 跑：扫内存 → 找 ELF 明文 → dump → 自动补节表 ✓
import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestUnpackSo(t *testing.T) {
	// 靶子：微信（只在它跑着时测 ✓）
	pids := strings.Fields(runShell("pidof com.tencent.mm", 8).Stdout)
	if len(pids) == 0 {
		t.Skip("微信没在跑，跳过 ✗")
	}
	pid := pids[0]
	t.Logf("靶子: com.tencent.mm pid=%s", pid)

	// ① 挑一个已知的库做定向脱壳（快 ✓）
	out, isErr := toolUnpackSo(Args{"pid": pid, "hint": "libWCDB"})
	t.Logf("① unpack_so(hint=libWCDB) isErr=%v\n%s", isErr, truncForLog(out, 2500))

	// ② 全扫（更慢 ✓ 但能看出一个进程里有多少明文 ELF ✓）
	out2, isErr2 := toolUnpackSo(Args{"pid": pid, "hint": "libMMProtocal"})
	t.Logf("② unpack_so(hint=libMMProtocal) isErr=%v\n%s", isErr2, truncForLog(out2, 1200))

	// ③ 把捞出来的东西直接分析（r2 出函数 ✓）
	if !isErr {
		var fixed string
		for _, ln := range strings.Split(out, "\n") {
			if strings.Contains(ln, ".fixed.so") {
				s := strings.TrimSpace(strings.Trim(ln, "\","))
				if strings.HasSuffix(s, ".fixed.so") && !strings.Contains(s, "已修复") {
					fixed = s
				}
			}
		}
		if fixed == "" {
			fixed = "/storage/emulated/0/locamcpAI/unpack/libWCDB.fixed.so"
		}
		if _, err := os.Stat(fixed); err == nil {
			r, _ := toolR2Funcs(Args{"path": fixed, "limit": "6"})
			t.Logf("③ r2_funcs(自动脱壳产物) →\n%s", truncForLog(r, 900))
		} else {
			t.Logf("③ 没找到 fixed 文件（%s）✗", fixed)
		}
	}
}

func truncForLog(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + fmt.Sprintf("\n...（截断，原 %d 字符 ✓）", len(s))
}
