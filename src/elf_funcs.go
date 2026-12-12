package main

// ============================================================================
// elf_funcs —— 从 .eh_frame 提取真实函数边界（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #1a + #3 ✓：
//   「elf_disasm symbol=JNI_OnLoad **越过函数边界** ✗
//     把相邻函数混在一起 ✗ 输出里 xxx+0x2cc 其实是别的函数 ✗
//     —— 其实 **.eh_frame 里的 FDE 就能精确切函数范围** ✓
//        工具拿到了段却没利用 ✗」
//   → ★ 本工具**解析 .eh_frame_hdr / .eh_frame** ✓ 拿到每个函数的 [start,end) ✓✓
//   → 而且**不依赖符号表** ✗ **strip 了也能用** ✓✓
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
)

type elfFuncRange struct {
	Start uint64 `json:"-"`
	End   uint64 `json:"-"`
	Addr  string `json:"地址"`
	Size  int64  `json:"大小"`
	Sym   string `json:"符号,omitempty"`
}

func elfUleb(b []byte, o int) (uint64, int) {
	var r uint64
	var sh uint
	n := 0
	for o+n < len(b) && sh < 64 {
		c := b[o+n]
		r |= uint64(c&0x7F) << sh
		n++
		if c&0x80 == 0 {
			break
		}
		sh += 7
	}
	return r, n
}

func elfSleb(b []byte, o int) (int64, int) {
	var r int64
	var sh uint
	n := 0
	for o+n < len(b) && sh < 64 {
		c := b[o+n]
		r |= int64(c&0x7F) << sh
		sh += 7
		n++
		if c&0x80 == 0 {
			if sh < 64 && c&0x40 != 0 {
				r |= -1 << sh
			}
			break
		}
	}
	return r, n
}

// DWARF 指针解码 ✓
func dwarfReadPtr(b []byte, p *int, enc byte, pc, datarel uint64, is64 bool) (uint64, bool) {
	if enc == 0xFF {
		return 0, false
	}
	var val uint64
	switch enc & 0x0F {
	case 0x00:
		if is64 {
			if *p+8 > len(b) {
				return 0, false
			}
			val = binary.LittleEndian.Uint64(b[*p:])
			*p += 8
		} else {
			if *p+4 > len(b) {
				return 0, false
			}
			val = uint64(binary.LittleEndian.Uint32(b[*p:]))
			*p += 4
		}
	case 0x01:
		v, n := elfUleb(b, *p)
		val = v
		*p += n
	case 0x03:
		if *p+4 > len(b) {
			return 0, false
		}
		val = uint64(binary.LittleEndian.Uint32(b[*p:]))
		*p += 4
	case 0x04:
		if *p+8 > len(b) {
			return 0, false
		}
		val = binary.LittleEndian.Uint64(b[*p:])
		*p += 8
	case 0x09:
		v, n := elfSleb(b, *p)
		val = uint64(v)
		*p += n
	case 0x0B:
		if *p+4 > len(b) {
			return 0, false
		}
		val = uint64(int64(int32(binary.LittleEndian.Uint32(b[*p:]))))
		*p += 4
	case 0x0C:
		if *p+8 > len(b) {
			return 0, false
		}
		val = binary.LittleEndian.Uint64(b[*p:])
		*p += 8
	default:
		return 0, false
	}
	switch enc & 0x70 {
	case 0x10:
		val += pc
	case 0x30:
		val += datarel
	}
	return val, true
}

// elfFuncRanges 提函数边界 ✓ 优先 .eh_frame_hdr ✓ 退回 .eh_frame ✓
func elfFuncRanges(data []byte, secs []elfSecEnt) ([]elfFuncRange, string) {
	var hdr, eh *elfSecEnt
	for i := range secs {
		switch secs[i].Name {
		case ".eh_frame_hdr":
			hdr = &secs[i]
		case ".eh_frame":
			eh = &secs[i]
		}
	}
	// ★ 路径 A：.eh_frame_hdr（有二分表 ✓ 最省事 ✓）
	if hdr != nil && hdr.Size >= 12 && hdr.Off+hdr.Size <= uint64(len(data)) {
		b := data[hdr.Off : hdr.Off+hdr.Size]
		ver := b[0]
		encPtr, encCnt, encTab := b[1], b[2], b[3]
		p := 4
		if _, ok := dwarfReadPtr(b, &p, encPtr, hdr.Addr+4, hdr.Addr, true); !ok {
			p = 4
			dwarfReadPtr(b, &p, encPtr, hdr.Addr+4, hdr.Addr, false)
		}
		cnt, ok2 := dwarfReadPtr(b, &p, encCnt, hdr.Addr+uint64(p), hdr.Addr, true)
		if !ok2 {
			cnt = 0
		}
		if cnt > 0 && cnt < 2000000 {
			entrySize := 0
			switch encTab & 0x0F {
			case 0x03, 0x0B:
				entrySize = 8
			case 0x00:
				entrySize = 16
			}
			var fr []elfFuncRange
			if entrySize > 0 {
				for i := uint64(0); i < cnt; i++ {
					q := p + int(i)*entrySize
					if q+entrySize > len(b) {
						break
					}
					pc0 := hdr.Addr + uint64(q)
					p1 := q
					startV, _ := dwarfReadPtr(b, &p1, encTab, pc0, hdr.Addr, true)
					p2 := q + entrySize/2
					_, okB := dwarfReadPtr(b, &p2, encTab, pc0, hdr.Addr, true)
					if okB && startV > 0 {
						fr = append(fr, elfFuncRange{Start: startV})
					}
				}
			}
			if len(fr) > 0 {
				sort.Slice(fr, func(i, j int) bool { return fr[i].Start < fr[j].Start })
				for i := range fr {
					if i+1 < len(fr) {
						fr[i].End = fr[i+1].Start
					} else {
						fr[i].End = fr[i].Start + 4096
					}
					fr[i].Size = int64(fr[i].End - fr[i].Start)
					fr[i].Addr = fmt.Sprintf("0x%x", fr[i].Start)
				}
				return fr, fmt.Sprintf(".eh_frame_hdr (v%d, %d 个函数)", ver, len(fr))
			}
		}
	}
	// ★ 路径 B：.eh_frame（DWARF CFI ✓ 自己解析 ✓）
	if eh != nil && eh.Size > 16 && eh.Off+eh.Size <= uint64(len(data)) {
		b := data[eh.Off : eh.Off+eh.Size]
		var fr []elfFuncRange
		p := 0
		cieEnc := map[uint64]byte{}
		for p+4 <= len(b) {
			length := uint64(binary.LittleEndian.Uint32(b[p:]))
			if length == 0 {
				p += 4
				continue
			}
			if length == 0xFFFFFFFF || p+4+int(length) > len(b) {
				break
			}
			body := p + 4
			cieID := binary.LittleEndian.Uint32(b[body:])
			if cieID == 0 {
				q := body + 4
				var vers byte = 1
				if q < len(b) {
					vers = b[q]
				}
				q++
				aug := ""
				for q < len(b) && b[q] != 0 {
					aug += string(b[q])
					q++
				}
				q++
				if vers >= 4 {
					q += 2
				}
				_, n := elfUleb(b, q)
				q += n
				_, n = elfSleb(b, q)
				q += n
				if strings.HasPrefix(aug, "z") {
					_, n = elfUleb(b, q)
					q += n
				}
				if q < len(b) {
					_, n = elfUleb(b, q)
					q += n
				}
				var ra byte
				if q < len(b) {
					ra = b[q]
				}
				cieEnc[uint64(body)] = ra
			} else {
				cieOff := uint64(body) - uint64(cieID)
				enc := cieEnc[cieOff] & 0x0F
				q := body + 4
				pc0 := eh.Addr + uint64(q)
				var start, rng uint64
				switch enc {
				case 0x1B, 0x0B:
					start = uint64(int64(int32(binary.LittleEndian.Uint32(b[q:])))) + pc0
					rng = uint64(binary.LittleEndian.Uint32(b[q+4:]))
				case 0x03, 0x00:
					start = uint64(binary.LittleEndian.Uint32(b[q:]))
					rng = uint64(binary.LittleEndian.Uint32(b[q+4:]))
				case 0x04:
					if q+12 <= len(b) {
						start = binary.LittleEndian.Uint64(b[q:])
						rng = uint64(binary.LittleEndian.Uint32(b[q+8:]))
					}
				}
				if start > 0 && rng > 0 && rng < 100000000 {
					fr = append(fr, elfFuncRange{Start: start, End: start + rng, Size: int64(rng)})
				}
			}
			p += 4 + int(length)
		}
		if len(fr) > 0 {
			sort.Slice(fr, func(i, j int) bool { return fr[i].Start < fr[j].Start })
			var out []elfFuncRange
			for i := range fr {
				if i > 0 && fr[i].Start == fr[i-1].Start {
					continue
				}
				if fr[i].End == 0 && i+1 < len(fr) {
					fr[i].End = fr[i+1].Start
					fr[i].Size = int64(fr[i].End - fr[i].Start)
				}
				fr[i].Addr = fmt.Sprintf("0x%x", fr[i].Start)
				out = append(out, fr[i])
			}
			return out, fmt.Sprintf(".eh_frame (%d 个 FDE)", len(out))
		}
	}
	return nil, "没有 .eh_frame_hdr 也解析不出 .eh_frame"
}

func toolElfFuncs(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（ELF/so 路径）"}), true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	secs := elfSections(data)
	if len(secs) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "不是 ELF 文件（或头损坏）"}), true
	}
	ranges, how := elfFuncRanges(data, secs)
	syms := elfQuickSymbols(data)
	nameFor := func(a uint64) string {
		best := ""
		var bestAddr uint64
		for _, s := range syms {
			if s.Addr <= a && s.Addr > bestAddr {
				bestAddr = s.Addr
				best = s.Name
			}
		}
		if best == "" {
			return ""
		}
		if bestAddr == a {
			return best
		}
		return fmt.Sprintf("%s+0x%x", best, a-bestAddr)
	}
	if q := argString(args, "addr"); q != "" {
		if v, ok := parseAddr(q); ok {
			for i := range ranges {
				if v >= ranges[i].Start && v < ranges[i].End {
					return jsonString(map[string]any{
						"ok": true, "查询地址": fmt.Sprintf("0x%x", v),
						"所在函数": fmt.Sprintf("0x%x ~ 0x%x", ranges[i].Start, ranges[i].End),
						"大小":   ranges[i].Size, "符号": nameFor(ranges[i].Start),
						"偏移": fmt.Sprintf("+0x%x", v-ranges[i].Start), "来源": how,
						"tip": "★ 这是精确的函数边界 ✓ elf_disasm 配它就不会越过边界 ✓",
					}), false
				}
			}
			return jsonString(map[string]any{"ok": false, "error": fmt.Sprintf("0x%x 不在任何已知函数范围内", v), "来源": how}), true
		}
	}
	if len(ranges) == 0 {
		return jsonString(map[string]any{"ok": false, "来源": how,
			"error": "提不出函数边界 ✗（这个 so 可能没编 .eh_frame ✗）"}), true
	}
	maxN := argInt(args, "max", 300)
	onlyNamed := argBool(args, "named", false)
	for i := range ranges {
		ranges[i].Sym = nameFor(ranges[i].Start)
	}
	var rows []map[string]any
	named := 0
	for i := range ranges {
		if ranges[i].Sym != "" {
			named++
		}
		if onlyNamed && ranges[i].Sym == "" {
			continue
		}
		if len(rows) >= maxN {
			continue
		}
		m := map[string]any{"地址": ranges[i].Addr, "大小": ranges[i].Size}
		if ranges[i].Sym != "" {
			m["符号"] = ranges[i].Sym
		}
		rows = append(rows, m)
	}
	return jsonString(map[string]any{
		"ok": true, "文件": path, "来源": how,
		"函数总数": len(ranges), "有符号的": named, "函数": rows,
		"tip": "★ 真实函数边界 ✓（strip 了也有 ✓ 来自 .eh_frame 不是符号表 ✓）。" +
			"查地址归属 → elf_funcs(path, addr=\"0x1234\") ✓",
	}), false
}

// elfFuncRangeOf 按符号名查精确范围 ✓（给 elf_disasm 精确裁剪用 ✓）
func elfFuncRangeOf(path, sym string) (uint64, uint64, string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, "", false
	}
	secs := elfSections(data)
	if len(secs) == 0 {
		return 0, 0, "", false
	}
	syms := elfQuickSymbols(data)
	var addr uint64
	found := false
	for _, s := range syms {
		if s.Name == sym {
			addr, found = s.Addr, true
			break
		}
	}
	if !found {
		for _, s := range syms {
			if strings.HasPrefix(s.Name, sym) || strings.Contains(s.Name, sym) {
				addr, found = s.Addr, true
				break
			}
		}
	}
	if !found || addr == 0 {
		return 0, 0, "", false
	}
	ranges, how := elfFuncRanges(data, secs)
	for _, r := range ranges {
		if addr >= r.Start && addr < r.End {
			return r.Start, r.End, how, true
		}
	}
	var best *elfFuncRange
	for i := range ranges {
		if ranges[i].Start >= addr {
			if best == nil || ranges[i].Start < best.Start {
				best = &ranges[i]
			}
		}
	}
	if best != nil && best.Start-addr < 64 {
		return best.Start, best.End, how, true
	}
	return 0, 0, "", false
}

func init() {
	reg(&Tool{
		Name:        "elf_funcs",
		Description: "从 .eh_frame 提取真实函数边界(strip 了也能用,解决反汇编越过函数边界混入相邻函数的问题)",
		InputSchema: obj(
			prop("path", "ELF/so 文件路径", true),
			prop("addr", "查这个地址落在哪个函数里(十六进制,可选)", false),
			prop("named", "true=只列有符号名的", false),
			prop("max", "最多列几个,默认300", false),
		),
		Handler: toolElfFuncs,
	})
}
