package main

import (
	"fmt"
	"strings"
)

// ---------- 反汇编 ----------

// elfSymHexAddr 用 nm 查符号地址（返回十六进制字符串，objdump 可直接用）
func elfSymHexAddr(path, name string) (string, bool) {
	r := tmRun("nm -D --defined-only "+shq(path)+" 2>&1", 60)
	for _, ln := range strings.Split(r.Stdout+r.Stderr, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 3 {
			continue
		}
		if f[len(f)-1] == name {
			a := strings.TrimLeft(f[0], "0")
			if a == "" {
				a = "0"
			}
			return a, true
		}
	}
	return "", false
}

// toolElfDisasmEx 反汇编（带：输出上限、符号被 strip 时自动按地址兜底、明确报错）
func toolElfDisasmEx(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	count := argInt(args, "count", 200)
	if count <= 0 {
		count = 200
	}
	capped := false
	if count > 600 {
		count = 600
		capped = true
	}
	dis, llvmDis := pickDisasm()
	if dis == "" {
		return jsonString(map[string]any{"ok": false, "error": "没有反汇编器（llvm-objdump / objdump 都没有）",
			"tip": "跑 toolchain_init 一键装工具链 ✓"}), true
	}
	cmd := dis + " -d "
	sym := argString(args, "symbol")
	symMode := sym != ""
	if symMode {
		if llvmDis {
		if llvmDis {
			cmd += "--disassemble-symbols=" + shq(sym) + " "
		} else if hexa, ok := elfSymHexAddr(p, sym); ok {
			// GNU objdump 不支持按符号 ✗ 先用 nm 定位地址再按地址反汇编 ✓
			if v, ok2 := parseAddr("0x" + hexa); ok2 {
				cmd += fmt.Sprintf("--start-address=0x%x --stop-address=0x%x ", v, v+uint64(count*4))
			}
		}
		} else if hexa, ok := elfSymHexAddr(p, sym); ok {
			// GNU objdump 不支持按符号 ✗ 先用 nm 定位地址再按地址反汇编 ✓
			if v, ok2 := parseAddr("0x" + hexa); ok2 {
				cmd += fmt.Sprintf("--start-address=0x%x --stop-address=0x%x ", v, v+uint64(count*4))
			}
		}
	} else if a := argString(args, "addr"); a != "" {
		if v, ok := parseAddr(a); ok {
			cmd += fmt.Sprintf("--start-address=0x%x --stop-address=0x%x ", v, v+uint64(count*4))
		}
	}
	cmd += shq(p) + " 2>&1 | tail -n " + itoa(count+5)
	r := tmRun(cmd, 120)
	out := strings.TrimSpace(r.Stdout + r.Stderr)

	// 按符号反汇编失败（二进制被 strip 掉了）→ 用 nm 定位地址再按地址反汇编
	if symMode && (strings.Contains(out, "missing symbol") || strings.Contains(out, "no symbols") || !strings.Contains(out, ":")) {
		if hexa, ok := elfSymHexAddr(p, sym); ok {
			cmd2 := dis + " -d --start-address=0x" + hexa + " " + shq(p) + " 2>&1 | tail -n " + itoa(count+5)
			r2 := tmRun(cmd2, 120)
			out2 := strings.TrimSpace(r2.Stdout + r2.Stderr)
			if out2 != "" && strings.Contains(out2, ":") {
				res := map[string]any{
					"path":   p,
					"output": out2,
					"addr":   "0x" + hexa,
					"note":   "该文件符号表已被 strip，已用 nm 定位到 0x" + hexa + " 再按地址反汇编",
				}
				if capped {
					res["capped"] = true
					res["hint"] = "输出已限制 600 行，更多内容请用 addr 参数分段查看"
				}
				return jsonString(res), false
			}
		}
		return jsonString(map[string]any{
			"error": "反汇编失败：找不到符号 " + sym + "（该二进制可能被 strip）",
			"hint":  "① 先用 elf_symbols 查符号地址 ② 再用 addr 参数按地址反汇编",
		}), true
	}
	if out == "" {
		return jsonString(map[string]any{"error": "反汇编无输出（可能不是 ELF 或工具缺失）"}), true
	}
	res := map[string]any{"path": p, "output": out}
	if capped {
		res["capped"] = true
		res["hint"] = "输出已限制 600 行，更多内容请用 addr 参数分段查看"
	}
	return jsonString(res), false
}

// pickDisasm 选反汇编器：llvm-objdump 优先（输出更友好 ✓），没有就退回 binutils objdump ✓
// 第二个返回值 = 是不是 llvm-objdump（两者参数不同 ✗ 要区别对待 ✓）
func pickDisasm() (string, bool) {
	if tmHas("llvm-objdump") {
		return "llvm-objdump", true
	}
	if p := tmWhich("objdump"); p != "" {
		return shq(p), false
	}
	return "", false
}
