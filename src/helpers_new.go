package main

// ============================================================================
// helpers_new.go —— 新增工具用的公共 helper（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 为什么单独一个文件 ✓：
//   09-18 基线的 ELF 解析在 tools_so*.go 里 ✗ 接口不一样 ✗
//   为了**不动旧代码** ✓ 新工具自带一套 ✓（自包含 ✓ 互不影响 ✓）
// ============================================================================

import (
	"encoding/binary"
	"strings"
)

// elfSymRec 一个符号 ✓
type elfSymRec struct {
	Name string
	Addr uint64
	Size uint64
}

// elfSections 快速列 ELF 段 ✓（返回 name→(addr,off,size) ✓ 够用就行 ✓）
type elfSecEnt struct {
	Name string
	Addr uint64
	Off  uint64
	Size uint64
}

func elfSections(data []byte) []elfSecEnt {
	var out []elfSecEnt
	if len(data) < 64 || data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return out
	}
	is64 := data[4] == 2
	var shOff, shEnt, shNum, shStr uint64
	if is64 {
		shOff = binary.LittleEndian.Uint64(data[0x28:])
		shEnt = uint64(binary.LittleEndian.Uint16(data[0x3A:]))
		shNum = uint64(binary.LittleEndian.Uint16(data[0x3C:]))
		shStr = uint64(binary.LittleEndian.Uint16(data[0x3E:]))
	} else {
		shOff = uint64(binary.LittleEndian.Uint32(data[0x20:]))
		shEnt = uint64(binary.LittleEndian.Uint16(data[0x2E:]))
		shNum = uint64(binary.LittleEndian.Uint16(data[0x30:]))
		shStr = uint64(binary.LittleEndian.Uint16(data[0x32:]))
	}
	if shOff == 0 || shEnt == 0 || shNum == 0 || shNum > 4096 || shOff+shNum*shEnt > uint64(len(data)) {
		return out
	}
	var strTab []byte
	if shStr < shNum {
		b := shOff + shStr*shEnt
		var o, sz uint64
		if is64 {
			o = binary.LittleEndian.Uint64(data[b+0x18:])
			sz = binary.LittleEndian.Uint64(data[b+0x20:])
		} else {
			o = uint64(binary.LittleEndian.Uint32(data[b+0x10:]))
			sz = uint64(binary.LittleEndian.Uint32(data[b+0x14:]))
		}
		if o+sz <= uint64(len(data)) {
			strTab = data[o : o+sz]
		}
	}
	for i := uint64(0); i < shNum; i++ {
		b := shOff + i*shEnt
		var nameOff uint32
		var addr, off, size uint64
		if is64 {
			nameOff = binary.LittleEndian.Uint32(data[b:])
			addr = binary.LittleEndian.Uint64(data[b+0x10:])
			off = binary.LittleEndian.Uint64(data[b+0x18:])
			size = binary.LittleEndian.Uint64(data[b+0x20:])
		} else {
			nameOff = binary.LittleEndian.Uint32(data[b:])
			addr = uint64(binary.LittleEndian.Uint32(data[b+0x0C:]))
			off = uint64(binary.LittleEndian.Uint32(data[b+0x10:]))
			size = uint64(binary.LittleEndian.Uint32(data[b+0x14:]))
		}
		name := ""
		if int(nameOff) < len(strTab) {
			nb := strTab[nameOff:]
			if z := strings.IndexByte(string(nb), 0); z >= 0 {
				name = string(nb[:z])
			}
		}
		out = append(out, elfSecEnt{name, addr, off, size})
	}
	return out
}

// elfQuickSymbols 拿符号表 ✓（只要 FUNC 类 ✓ 名字 + 地址 ✓）
func elfQuickSymbols(data []byte) []elfSymRec {
	var out []elfSymRec
	secs := elfSections(data)
	if len(secs) == 0 {
		return out
	}
	is64 := data[4] == 2
	secByName := map[string]elfSecEnt{}
	for _, s := range secs {
		secByName[s.Name] = s
	}
	for _, nm := range []string{".symtab", ".dynsym"} {
		sec, ok := secByName[nm]
		if !ok || sec.Size == 0 || sec.Off+sec.Size > uint64(len(data)) {
			continue
		}
		var strTab []byte
		linkName := ".strtab"
		if nm == ".dynsym" {
			linkName = ".dynstr"
		}
		if st, ok2 := secByName[linkName]; ok2 && st.Off+st.Size <= uint64(len(data)) {
			strTab = data[st.Off : st.Off+st.Size]
		}
		if len(strTab) == 0 {
			continue
		}
		ent := uint64(24)
		if !is64 {
			ent = 16
		}
		if ent == 0 {
			continue
		}
		n := sec.Size / ent
		if n > 500000 {
			n = 500000
		}
		b := data[sec.Off : sec.Off+sec.Size]
		for i := uint64(0); i < n; i++ {
			p := i * ent
			if p+ent > uint64(len(b)) {
				break
			}
			var nameOff uint32
			var addr, size uint64
			var info byte
			if is64 {
				nameOff = binary.LittleEndian.Uint32(b[p:])
				info = b[p+4]
				addr = binary.LittleEndian.Uint64(b[p+8:])
				size = binary.LittleEndian.Uint64(b[p+16:])
			} else {
				nameOff = binary.LittleEndian.Uint32(b[p:])
				addr = uint64(binary.LittleEndian.Uint32(b[p+4:]))
				size = uint64(binary.LittleEndian.Uint32(b[p+8:]))
				info = b[p+12]
			}
			if info&0x0F != 2 { // STT_FUNC ✓
				continue
			}
			if addr == 0 {
				continue
			}
			sn := ""
			if int(nameOff) < len(strTab) {
				nb := strTab[nameOff:]
				if z := strings.IndexByte(string(nb), 0); z >= 0 {
					sn = string(nb[:z])
				}
			}
			if sn == "" {
				continue
			}
			out = append(out, elfSymRec{sn, addr, size})
		}
	}
	return out
}

// extractPrintable 提取文件里的可打印字符串 ✓（找密钥/URL/线索必备 ✓）
func extractPrintable(data []byte) string {
	var b strings.Builder
	run := make([]byte, 0, 64)
	flush := func() {
		if len(run) >= 4 {
			b.Write(run)
			b.WriteByte('\n')
		}
		run = run[:0]
	}
	for _, c := range data {
		if c >= 0x20 && c < 0x7F {
			run = append(run, c)
		} else {
			flush()
		}
	}
	flush()
	return b.String()
}
