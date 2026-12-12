package main

// elfdump_e2e_test.go —— 无节表 ELF 修复的端到端验收（2026-10-01）
// 样本：/data/local/tmp/dyn_dump.so = 截断版 libc（只有程序头、没有节表 ✗ 模拟内存 dump）
// 验收标准：修复后用 llvm-objdump 能反汇编出真指令 ✓（修之前会报 no section overlaps ✗）
import (
	"os"
	"strings"
	"testing"
)

func TestElfFixDump(t *testing.T) {
	src := "/data/local/tmp/dyn_dump.so"
	fixed := "/data/local/tmp/dyn_dump.fixed.so"
	if _, err := os.Stat(src); err != nil {
		t.Skip("没有样本文件，跳过 ✗")
	}

	// ① 修复前：objdump 应该失败 ✗（对照）
	r := runShell("llvm-objdump -d "+shq(src)+" 2>&1 | head -3", 40)
	t.Logf("① 修复前 objdump:\n%s%s", r.Stdout, r.Stderr)

	// ② 修复
	out, isErr := toolElfFixDump(Args{"path": src, "out": fixed})
	t.Logf("② elf_fixdump isErr=%v\n%s", isErr, out)
	if isErr {
		t.Fatalf("修复失败 ✗")
	}

	// ③ 修复后：objdump 应该能出真指令 ✓
	r = runShell("llvm-objdump -d "+shq(fixed)+" 2>&1 | head -12", 60)
	t.Logf("③ 修复后 objdump:\n%s%s", r.Stdout, r.Stderr)
	okDisasm := strings.Contains(r.Stdout, "\t") && !strings.Contains(r.Stdout, "no section overlaps")
	if !okDisasm {
		t.Fatalf("修复后仍然反汇编不了 ✗")
	}

	// ④ 模块自己的工具链也验一下
	r2 := runShell("llvm-objdump -h "+shq(fixed)+" 2>&1 | head -12", 40)
	t.Logf("④ 修复后的节表:\n%s%s", r2.Stdout, r2.Stderr)

	// ⑤ 顺手在真样本（加密 so）上跑一次，确认不崩 + 给出人话结论 ✓
	if _, err := os.Stat("/storage/emulated/0/逆向/测试.so"); err == nil {
		out2, isErr2 := toolElfFixDump(Args{"path": "/storage/emulated/0/逆向/测试.so", "out": "/data/local/tmp/ceshi.fixed.so"})
		t.Logf("⑤ 在买家样本上跑（内容加密 ✗ 预期能给结构但内容是乱码 ✓）isErr=%v\n%s", isErr2, out2)
	}
}
