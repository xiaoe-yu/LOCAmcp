package main

// ============================================================================
// const_search —— 搜 ARM64 里的立即数/常量（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #2 ✓：
//   「搜常量不好用 ✗ 找密钥/卡密/魔数时，64 位常量是 **movz+movk 拼出来的** ✗
//     按字符串搜不到 ✗ 也不会还原 ✗」
//   → ★ 本工具**解析 movz/movk 指令流** ✓ 把拼出来的 8 字节常量还原 ✓✓
//   → 还能搜字符串 ✓ 并给出**文件偏移 + 反汇编 + 附近函数名** ✓
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type constHit struct {
	Off  uint64 `json:"offset"`
	Kind string `json:"kind"`
	Asm  string `json:"asm"`
	Func string `json:"func,omitempty"`
}

// 解析地址字符串 ✓
func constParseNum(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseUint(s, 0, 64); err == nil {
		return v, true
	}
	if v, err := strconv.ParseUint(s, 16, 64); err == nil {
		return v, true
	}
	return 0, false
}

// 找地址附近最近的函数名 ✓
func constNearestFunc(syms []elfSymRec, addr uint64) string {
	best := ""
	var bestA uint64
	for _, s := range syms {
		if s.Addr <= addr && s.Addr > bestA {
			bestA = s.Addr
			best = s.Name
		}
	}
	if best == "" {
		return ""
	}
	if bestA == addr {
		return best
	}
	return fmt.Sprintf("%s+0x%x", best, addr-bestA)
}

// ★ 扫 ARM64 movz/movk ✓ 还原 64 位常量 ✓✓（反馈 #2 的核心 ✓）
func constScanMoves(code []byte, base uint64, syms []elfSymRec, want uint64) []constHit {
	var hits []constHit
	// ★ 跟踪最近的 movz 链 ✓
	regs := map[int]uint64{}  // 寄存器 → 已拼好的值
	isMove := map[int]bool{}  // 该寄存器是不是 movz/movk 建出来的
	type pend struct {
		reg int
		val uint64
		off uint64
		asm string
	}
	var lastPend *pend

	for i := 0; i+4 <= len(code); i += 4 {
		ins := binary.LittleEndian.Uint32(code[i:])
		// movz: 110100101  hw(2)  imm16  Rd(5)  → 0x52800000 / 0xD2800000
		if ins&0x7F800000 == 0x52800000 || ins&0x7F800000 == 0xD2800000 {
			is64 := ins&0x80000000 != 0
			hw := int((ins >> 21) & 3)
			imm := uint64((ins >> 5) & 0xFFFF)
			rd := int(ins & 0x1F)
			shift := hw * 16
			val := imm << uint(shift)
			regs[rd] = val
			isMove[rd] = true
			lastPend = &pend{rd, val, uint64(i), fmt.Sprintf("movz x%d, #0x%x (<<%d)", rd, imm, shift)}
			_ = is64
			continue
		}
		// movk: 111100101  hw(2)  imm16  Rd(5)  → 0x72800000 / 0xF2800000
		if ins&0x7F800000 == 0x72800000 || ins&0x7F800000 == 0xF2800000 {
			hw := int((ins >> 21) & 3)
			imm := uint64((ins >> 5) & 0xFFFF)
			rd := int(ins & 0x1F)
			shift := hw * 16
			if isMove[rd] {
				mask := uint64(0xFFFF) << uint(shift)
				regs[rd] = (regs[rd] &^ mask) | (imm << uint(shift))
				if lastPend != nil && lastPend.reg == rd {
					lastPend.val = regs[rd]
					lastPend.asm += fmt.Sprintf(" + movk x%d, #0x%x (<<%d)", rd, imm, shift)
				}
				// ★ 拼完了 ✓ 检查是不是要找的 ✓
				if want != 0 && regs[rd] == want && lastPend != nil {
					hits = append(hits, constHit{
						Off: lastPend.off, Kind: "movz+movk 拼出的 64 位常量",
						Asm: lastPend.asm, Func: constNearestFunc(syms, base+lastPend.off),
					})
				}
			}
			continue
		}
		// 其他指令 → 这个寄存器被覆盖了 ✓ 不再是"常量构造"✓
		rd := int(ins & 0x1F)
		if ins&0x7F000000 != 0 {
			isMove[rd] = false
		}
	}
	return hits
}

func toolConstSearch(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（so/ELF 文件）"}), true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	if len(data) < 64 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return jsonString(map[string]any{
			"ok": false,
			"error": "这不是 ELF/so 文件 ✗（如果是 APK 里的 so ✓ 请先 apk_unzip 解出来 ✓ 或者直接传 APK 我帮你找 ✓）",
			"hint":  "① apk_unzip(path=apk) 解包 ✓ ② 再对 lib/arm64-v8a/xxx.so 调本工具 ✓",
			"是ELF":  false,
		}), true
	}
	value := argString(args, "value")
	if value == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 value（要搜的常量：0x1234 / 12345 / \"字符串\" 都行）"}), true
	}
	maxN := argInt(args, "max", 30)
	if maxN <= 0 || maxN > 500 {
		maxN = 30
	}
	syms := elfQuickSymbols(data)

	var hits []constHit
	num, isNum := constParseNum(value)
	// ① 搜"字符串"形式 ✓
	strHits := 0
	if !isNum || len(value) > 3 {
		pat := []byte(value)
		if len(pat) >= 2 {
			for i := 0; i+len(pat) <= len(data); i++ {
				if data[i] != pat[0] {
					continue
				}
				if string(data[i:i+len(pat)]) == value {
					hits = append(hits, constHit{
						Off: uint64(i), Kind: "字符串",
						Asm: fmt.Sprintf("%q @ 0x%x", value, i),
					})
					strHits++
					if len(hits) >= maxN*4 {
						break
					}
				}
			}
		}
	}
	// ② 搜"裸数值"✓（小端 4/8 字节 ✓）
	if isNum {
		b4 := make([]byte, 4)
		b8 := make([]byte, 8)
		binary.LittleEndian.PutUint32(b4, uint32(num))
		binary.LittleEndian.PutUint64(b8, num)
		for i := 0; i+4 <= len(data); i++ {
			if data[i] == b4[0] && data[i+1] == b4[1] && data[i+2] == b4[2] && data[i+3] == b4[3] {
				hits = append(hits, constHit{Off: uint64(i), Kind: "32 位裸数值", Asm: fmt.Sprintf("0x%x @ 0x%x", uint32(num), i)})
			}
			if i+8 <= len(data) && data[i] == b8[0] && data[i+1] == b8[1] && data[i+2] == b8[2] && data[i+3] == b8[3] &&
				data[i+4] == b8[4] && data[i+5] == b8[5] && data[i+6] == b8[6] && data[i+7] == b8[7] {
				hits = append(hits, constHit{Off: uint64(i), Kind: "64 位裸数值", Asm: fmt.Sprintf("0x%x @ 0x%x", num, i)})
			}
			if len(hits) >= maxN*4 {
				break
			}
		}
	}
	// ③ ★★★ 搜"movz+movk 拼出来的"✓✓（反馈 #2 的核心 ✓）
	for _, s := range elfSections(data) {
		if !strings.Contains(s.Name, "text") {
			continue
		}
		if s.Size == 0 || s.Off+s.Size > uint64(len(data)) {
			continue
		}
		code := data[s.Off : s.Off+s.Size]
		base := s.Addr
		if base == 0 {
			base = s.Off
		}
		// 正则形式：把值当 uint64 ✓（只用低 8 字节 ✓）
		h2 := constScanMoves(code, base, syms, num)
		if len(h2) > 0 {
			hits = append(hits, h2...)
		}
		// 若是字符串形式 ✗ 16 进制串也能当数值 ✓
		if len(value) > 3 && !isNum {
			if v, ok := constParseNum("0x" + strings.Trim(value, "0x")); ok {
				h3 := constScanMoves(code, base, syms, v)
				hits = append(hits, h3...)
			}
		}
	}

	// 去重 + 排序 ✓
	seen := map[string]bool{}
	var uniq []constHit
	for _, h := range hits {
		k := fmt.Sprintf("%x|%s", h.Off, h.Kind)
		if seen[k] {
			continue
		}
		seen[k] = true
		uniq = append(uniq, h)
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i].Off < uniq[j].Off })
	truncated := false
	if len(uniq) > maxN {
		uniq = uniq[:maxN]
		truncated = true
	}

	// 给裸数值补函数名 ✓
	for i := range uniq {
		if uniq[i].Func == "" && strings.Contains(uniq[i].Kind, "裸数值") {
			uniq[i].Func = constNearestFunc(syms, uniq[i].Off)
		}
	}

	res := map[string]any{
		"ok": len(uniq) > 0, "文件": path, "搜索": value,
		"命中数": len(uniq), "截断了": truncated,
		"命中": uniq,
	}
	if len(uniq) == 0 {
		res["tip"] = "没找到 ✗ → ① 换个形式试试（十进制 / 0x 十六进制 / 字符串 ✓）② 常量可能不在这个 so 里 ✓ ③ 可能是加密后存的 ✗"
	} else {
		res["tip"] = "★ 「movz+movk 拼出的 64 位常量」那类最值钱 ✓ 因为按字符串根本搜不到 ✓✓（反馈 #2 那个痛点 ✓）"
	}

	return jsonString(res), len(uniq) == 0
}

func init() {
	reg(&Tool{
		Name:        "const_search",
		Description: "搜 ARM64 里的立即数/常量(movz+movk 拼出来的 8 字节常量也能搜到,找密钥/卡密/魔数必备)",
		InputSchema: obj(
			prop("path", "ELF/so 文件路径(APK 里的请先 apk_unzip)", true),
			prop("value", "要搜的常量: 0x1234 / 12345 / \"字符串\" 都行", true),
			prop("max", "最多返回几个(默认30)", false),
		),
		Handler: toolConstSearch,
	})
}
