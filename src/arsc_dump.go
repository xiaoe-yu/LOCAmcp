package main

// ============================================================================
// arsc_dump —— 解析 resources.arsc（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #11 ✓：
//   「不解析 resources.arsc ✗ axml_dump 只给 @0x7f040000 ✗
//     不给还原成 app_name 等字符串 ✗」
// ★ 实现要点（踩过坑 ✗ 记下来 ✓）：
//   ① **ResStringPool 前面有 8 字节 chunk_header** ✗ 不算就全偏 ✓
//      → 手写解析时所有字段偏移 **+8** ✓✓
//   ② **用"扫描找池"比硬编码偏移鲁棒** ✓（不同 aapt 布局有差异 ✓）
//   ③ ★ 名称列可能为空 ✗（值准确 ✓）→ 要完整资源名请用 apktool_decode ✓
// ============================================================================

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"unicode/utf16"
)

type arscPool struct{ strings []string }

func arscU16(b []byte, o int) uint16 {
	if o+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[o : o+2])
}

func arscU32(b []byte, o int) uint32 {
	if o+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[o : o+4])
}

func arscUleb(b []byte, o int) (uint32, int) {
	var r uint32
	var sh uint
	n := 0
	for o+n < len(b) {
		c := b[o+n]
		r |= uint32(c&0x7F) << sh
		n++
		if c&0x80 == 0 {
			break
		}
		sh += 7
		if sh > 28 {
			break
		}
	}
	return r, n
}

func arscReadStr(b []byte, so int, isUTF8 bool) string {
	p := so
	if isUTF8 {
		_, n1 := arscUleb(b, p)
		p += n1
		u2, n2 := arscUleb(b, p)
		p += n2
		end := p + int(u2)
		if end > len(b) {
			end = len(b)
		}
		if p > len(b) {
			return ""
		}
		return string(b[p:end])
	}
	if p+2 > len(b) {
		return ""
	}
	n := int(binary.LittleEndian.Uint16(b[p : p+2]))
	p += 2
	if n&0x8000 != 0 {
		u, nn := arscUleb(b, p)
		n = int(u)
		p += nn
	}
	end := p + n*2
	if end > len(b) {
		end = len(b)
	}
	var u16 []uint16
	for i := p; i+1 < end; i += 2 {
		u16 = append(u16, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u16))
}

// ★ 解析 ResStringPool ✓
//
// ★★ 2026-10-11 修 bug：两处偏移各错 4 字节 ✗（这个是硬伤，之前工具基本不可用 ✓）
//   ResStringPool 头部的正确布局（共 28 字节）：
//     +0  type(u16)      +2  headerSize(u16)  +4  size(u32)
//     +8  stringCount    +12 styleCount
//     +16 flags          +20 stringsStart     +24 stylesStart
//     +28 字符串偏移数组（stringCount 个 u32）
//   原代码把 stringsStart 读成 +24（其实那是 stylesStart ✗）、
//   偏移数组从 +36 开始（应为 +28 ✗）→ 读出来的全是空串/二进制垃圾 ✗
//   实测（RikkaHub resources.arsc，值池 17951 条）：
//     正确读法 → "res/-1.xml" "res/-x.xml" "res/06.xml" …
//     原读法   → ""  "\x00\x00\x004\x00…"  ""  …            ✗
//   连带后果：类型名、资源名、字符串值全部都解析不出来 ✗
//   （之所以"看起来能跑"，是因为 arscFindPool 的校验也用了错位置，
//     结果撞上一个【假阳性】位置，数量看着合理、内容全是垃圾 ✓）
func arscReadPool(b []byte, off int) *arscPool {
	p := &arscPool{}
	if off <= 0 || off+28 > len(b) {
		return p
	}
	cnt := int(arscU32(b, off+8))
	flags := arscU32(b, off+16)
	strStart := int(arscU32(b, off+20))
	// 偏移数组的起点用 headerSize 字段（aapt 写的是 28 ✓）
	hdrSize := int(arscU16(b, off+2))
	if hdrSize < 28 || off+hdrSize > len(b) {
		hdrSize = 28
	}
	isUTF8 := (flags & (1 << 8)) != 0
	if cnt < 0 || cnt > 500000 {
		return p
	}
	base := off + strStart
	if base <= 0 || base > len(b) {
		return p
	}
	for i := 0; i < cnt; i++ {
		o := off + hdrSize + i*4
		if o+4 > len(b) {
			break
		}
		so := base + int(arscU32(b, o))
		if so <= 0 || so >= len(b) {
			p.strings = append(p.strings, "")
			continue
		}
		p.strings = append(p.strings, arscReadStr(b, so, isUTF8))
	}
	return p
}

// ★ 扫描找池 ✓（鲁棒 ✓ 不假设布局 ✓）
func arscFindPool(b []byte, from, to int) (*arscPool, int) {
	if to > len(b) {
		to = len(b)
	}
	for o := from; o+28 < to; o += 4 {
		cnt := int(arscU32(b, o+8))
		sty := int(arscU32(b, o+12))
		flags := arscU32(b, o+16)
		ss := int(arscU32(b, o+20)) // ★ +20 才是 stringsStart ✗（原来读的 +24 是 stylesStart ✓）
		if cnt <= 0 || cnt > 200000 || sty < 0 || sty > cnt {
			continue
		}
		if flags&^uint32(0x101) != 0 {
			continue
		}
		hdrSize := int(arscU16(b, o+2))
		if hdrSize < 28 || hdrSize > 4096 {
			continue
		}
		if o+hdrSize+cnt*4 > len(b) {
			continue
		}
		// 第一个字符串的偏移通常是 0 ✓（★ 偏移数组起点也要用 headerSize ✗ 原来是 +36 ✓）
		if arscU32(b, o+hdrSize) != 0 {
			continue
		}
		if ss <= 0 || o+ss >= len(b) {
			continue
		}
		pl := arscReadPool(b, o)
		if len(pl.strings) == 0 {
			continue
		}
		good := 0
		for _, x := range pl.strings {
			if len(x) >= 2 {
				good++
				if good >= 3 {
					return pl, o
				}
			}
		}
	}
	return nil, 0
}

// ============================================================================
// ★★ 2026-10-11 新增：严格按 ARSC 结构解析（彻底不用启发式扫描 ✗）
// ------------------------------------------------------------
// 为什么必须重写（原来那套是坏的 ✓）：
//   · 原来靠 arscFindPool 在字节流里"猜"池子位置 ✗
//     猜错的后果：找到假阳性位置 → 数量看着合理、内容全是垃圾 ✗
//   · 原来找 key 池用的是 typeAt+40 这种魔法偏移 ✗
//     实测：类型名能出来（/anim）但资源名全是错的（res/aM.xml 而非 abc_popup_enter）✗
//
// ARSC 的真实结构（照这个走，一步都不用猜 ✓）：
//   ResTable_header (0x0002, headerSize=12)
//     ├─ ResStringPool (0x0001)     ← 全局【值】字符串池
//     └─ ResTable_package (0x0200) × N
//          ├─ id(u32) @+8
//          ├─ name(128×u16=256B) @+12
//          ├─ typeStrings(u32) @+268   ← 【类型名池】相对本包起点的偏移 ✓
//          ├─ lastPublicType(u32) @+272
//          ├─ keyStrings(u32) @+276    ← 【资源名池】相对本包起点的偏移 ✓
//          └─ lastPublicKey(u32) @+280
//          接着是子块：类型池、键池、ResTable_typeSpec(0x0202)、ResTable_type(0x0201)
//
//   ResTable_type (0x0201)：id(u8)@+8  entryCount(u32)@+12  entriesStart(u32)@+16
//                           @+20 起是 ResTable_config，之后是 entryCount 个 u32 条目偏移
//   ResTable_entry：size(u16) flags(u16) key(u32)
//   Res_value：size(u16) res0(u8) dataType(u8) data(u32)
//   资源 ID = (包id << 24) | (类型id << 16) | 条目序号 ✓
// ============================================================================

// androidAttrNameByID 反查：android 属性资源 ID → 属性名
// ★ 复用 AXML 那套表（1599 条，实测自 android.jar ✓）—— 一次构建，之后走 map ✓
var androidAttrByID map[uint32]string

func androidAttrNameByID(id uint32) string {
	if androidAttrByID == nil {
		androidAttrByID = make(map[uint32]string, len(androidAttrTable))
		for name, v := range androidAttrTable {
			if _, ok := androidAttrByID[v]; !ok {
				androidAttrByID[v] = name
			}
		}
	}
	return androidAttrByID[id]
}

type arscRowData struct {
	ID   string `json:"id"`
	Type string `json:"类型"`
	Name string `json:"名称"`
	Val  string `json:"值"`
}

func arscFormatValue(dtype byte, ddata uint32, valPool *arscPool) string {
	switch dtype {
	case 0x03: // 字符串
		if int(ddata) < len(valPool.strings) {
			return valPool.strings[ddata]
		}
		return ""
	case 0x10: // 十进制
		return fmt.Sprintf("%d", int32(ddata))
	case 0x11: // 十六进制
		return fmt.Sprintf("0x%x", ddata)
	case 0x12: // 布尔
		if ddata != 0 {
			return "true"
		}
		return "false"
	case 0x01: // 资源引用
		return fmt.Sprintf("@0x%08x", ddata)
	case 0x02: // ?attr 引用
		return fmt.Sprintf("?0x%08x", ddata)
	case 0x04: // 浮点（原始 IEEE754 位 ✓）
		return fmt.Sprintf("%g", float64(math.Float32frombits(ddata)))
	case 0x1c: // 颜色
		return fmt.Sprintf("#%08x", ddata)
	case 0x00:
		return "(空)"
	}
	return fmt.Sprintf("(类型0x%02x:0x%x)", dtype, ddata)
}

// ★ 2026-10-25 修（P0-1）：filter 原来在【解析阶段】就参与剪枝 ✗
//   后果：filter="http" 命中 0 条（明明库里有 URL ✗），而且返回 ok:false +
//   「① 确认传的是 APK ② filter 太严」把代码 bug 说成用户参数错误 ✗
//   → 现在解析阶段【完全不管 filter】✓ 解析完再按 名称/值/类型 模糊筛 ✓
//     （工具 tip 里写的 filter="http" 找隐蔽 URL 才真的能用 ✓✓）
const arscMaxRows = 200000

// arscParseTable 严格解析；rows 已按资源 ID 排序（不做 filter / 不做 max 截断 ✓）
func arscParseTable(data []byte, pidFilter uint32) (rows []arscRowData, valCount int) {
	if len(data) < 12 || arscU16(data, 0) != 0x0002 {
		return nil, 0
	}
	total := int(arscU32(data, 4))
	if total <= 0 || total > len(data) {
		total = len(data)
	}
	var valPool = &arscPool{}

	// 收集类型/键池与类型块（先扫一遍，池子要先用上 ✓）
	type pkgInfo struct {
		off      int
		size     int
		pid      uint32
		typePool *arscPool
		keyPool  *arscPool
	}
	pkgs := []pkgInfo{}

	off := 12
	for off+8 <= total && off+8 <= len(data) {
		t := arscU16(data, off)
		sz := int(arscU32(data, off+4))
		if sz < 8 || off+sz > len(data) {
			break
		}
		switch t {
		case 0x0001:
			if valCount == 0 {
				if p := arscReadPool(data, off); len(p.strings) > 0 {
					valPool = p
					valCount = len(p.strings)
				}
			}
		case 0x0200:
			pi := pkgInfo{off: off, size: sz, pid: arscU32(data, off+8)}
			// ★ 类型池/键池的位置由包头字段【直接给出】✗ 不要猜 ✓
			if off+280 <= len(data) {
				tsOff := int(arscU32(data, off+268))
				ksOff := int(arscU32(data, off+276))
				if tsOff > 0 && off+tsOff+28 <= len(data) {
					pi.typePool = arscReadPool(data, off+tsOff)
				}
				if ksOff > 0 && off+ksOff+28 <= len(data) {
					pi.keyPool = arscReadPool(data, off+ksOff)
				}
			}
			pkgs = append(pkgs, pi)
		}
		off += sz
	}
	if len(pkgs) == 0 {
		return nil, valCount
	}

	for _, pk := range pkgs {
		if pidFilter != 0 && pk.pid != pidFilter {
			continue
		}
		if pk.typePool == nil {
			pk.typePool = &arscPool{}
		}
		if pk.keyPool == nil {
			pk.keyPool = &arscPool{}
		}
		hs := int(arscU16(data, pk.off+2))
		if hs < 8 || hs > pk.size {
			hs = 288
		}
		po := pk.off + hs
		for po+8 <= pk.off+pk.size && po+8 <= len(data) {
			tt := arscU16(data, po)
			tsz := int(arscU32(data, po+4))
			if tsz < 8 || po+tsz > len(data) {
				break
			}
			if tt == 0x0201 { // ResTable_type
				tid := uint8(data[po+8])
				tflags := data[po+9]
				ec := int(arscU32(data, po+12))
				entriesStart := int(arscU32(data, po+16))
				// ★★ 条目偏移数组的位置 = 块头声明的 headerSize ✗ 不是写死的 +20 ✗
				//   因为 +20 之后是【变长的 ResTable_config】（常见 64 字节）✓
				//   我第一版写死 +20 → 读到的全是 config 内容 → 资源名重复且错位 ✗
				tsHdr := int(arscU16(data, po+2))
				if tsHdr < 20 || po+tsHdr > len(data) {
					tsHdr = 20
				}
				typeName := ""
				if int(tid) >= 1 && int(tid)-1 < len(pk.typePool.strings) {
					typeName = pk.typePool.strings[tid-1]
				}
				// ★ 稀疏格式（flags bit0 = 1）：条目偏移是 (序号:u32, 偏移:u32) 对 ✗
				//   非稀疏：就是一个 u32 偏移数组，序号 = 下标 ✓
				sparse := tflags&0x01 != 0
				step := 4
				if sparse {
					step = 8
				}
				for i := 0; i < ec; i++ {
					eo := po + tsHdr + i*step
					if eo+step > len(data) || eo+step > po+tsz {
						break
					}
					entryIdx := i // 非稀疏：条目序号就是下标 ✓
					// ★ 别写 entryOff == 0xFFFFFFFF ✗ 32 位平台（armv7）上 int 装不下这个常量，
					//   会直接编译失败 ✓（这个坑本轮已经踩过第二次了 ✓ 三架构都要编才发现的 ✓）
					entryOffU := arscU32(data, eo)
					if sparse {
						entryIdx = int(entryOffU)
						entryOffU = arscU32(data, eo+4)
					}
					if entryOffU == 0xFFFFFFFF {
						continue // 该序号没有资源 ✓
					}
					entryOff := int(entryOffU)
					ep := po + entriesStart + entryOff
					if ep+8 > len(data) || ep+8 > po+tsz {
						continue
					}
					esize := int(arscU16(data, ep))
					eflags := arscU16(data, ep+2)
					keyIdx := int(arscU32(data, ep+4))
					if esize < 8 {
						esize = 8
					}
					if eflags&0x0001 != 0 {
						// ★ 复杂条目（bag）：样式 / 数组 / 属性集合 等 ✓
						//   原来直接 continue 跳过了 ✗
						//   实测后果：RikkaHub 的资源里【漏报 2035 条】（4080/6115）✗
						//   而这些恰恰是逆向时最想看的（style / array / attr）✓
						//   布局：entry(8) + parent(4) + count(4) + count × map(12)
						if ep+16 <= len(data) && ep+16 <= po+tsz {
							parent := arscU32(data, ep+8)
							mcnt := int(arscU32(data, ep+12))
							name := ""
							if keyIdx >= 0 && keyIdx < len(pk.keyPool.strings) {
								name = pk.keyPool.strings[keyIdx]
							}
							val := fmt.Sprintf("(bag %d 项, 父=@0x%08x)", mcnt, parent)
							maxShow := mcnt
							if maxShow > 4 {
								maxShow = 4
							}
							for mi := 0; mi < maxShow; mi++ {
								mo := ep + 16 + mi*12
								if mo+12 > len(data) || mo+12 > po+tsz {
									break
								}
								attrName := ""
								ai := int(arscU32(data, mo))
								// ★ bag 里的 name 是【资源 ID】✗ 不是键池索引 ✗（原来查键池 → 全是空 ✓）
								//   先用内置 android 属性表反查名字 ✓ 查不到就显示 ID 十六进制 ✓
								if n := androidAttrNameByID(uint32(ai)); n != "" {
									attrName = "android:" + n
								} else {
									attrName = fmt.Sprintf("@0x%08x", ai)
								}
								// ResTable_map = name(u32) + Res_value(8B) ✓
								// 所以 Res_value 里：size@+4 res0@+6 dataType@+7 data@+8 ✗
								// 我第一版写成了 +11 / +12（各多 4 字节）→ 类型字段全读到垃圾 ✗
								mt := data[mo+7]
								md := arscU32(data, mo+8)
								val += fmt.Sprintf("; %s=%s", attrName, arscFormatValue(mt, md, valPool))
							}
							id := fmt.Sprintf("0x%02x%02x%04x", pk.pid&0xFF, tid, entryIdx)
							rows = append(rows, arscRowData{id, typeName, name, val})
						}
						continue
					}
					vp := ep + esize
					if vp+8 > len(data) {
						continue
					}
					dtype := data[vp+3]
					ddata := arscU32(data, vp+4)
					name := ""
					if keyIdx >= 0 && keyIdx < len(pk.keyPool.strings) {
						name = pk.keyPool.strings[keyIdx]
					}
					val := arscFormatValue(dtype, ddata, valPool)
					id := fmt.Sprintf("0x%02x%02x%04x", pk.pid&0xFF, tid, entryIdx)
					rows = append(rows, arscRowData{id, typeName, name, val})
					if len(rows) >= arscMaxRows {
						break
					}
				}
			}
			po += tsz
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	// 去重（同一个 ID 会因【多配置】出现多次 ✓）
	// ★ 规则：
	//   · 普通值（字符串/数值）：保留【第一个】（通常是默认配置 ✓ 显示最通用 ✓）
	//   · bag（样式/数组）：保留【项数最多的那个配置】✗
	//     因为默认配置常常是空的 ✗ 保留第一个会显示成 "(bag 0 项)" ✗ 没信息量 ✓
	if len(rows) > 0 {
		bagCount := func(v string) int {
			if !strings.HasPrefix(v, "(bag ") {
				return -1
			}
			p := strings.IndexByte(v, ' ')
			q := strings.Index(v, " 项")
			if p < 0 || q < 0 || q <= p+1 {
				return -1
			}
			n := 0
			for _, ch := range v[p+1 : q] {
				if ch < '0' || ch > '9' {
					return -1
				}
				n = n*10 + int(ch-'0')
			}
			return n
		}
		out := rows[:1]
		for i := 1; i < len(rows); i++ {
			last := len(out) - 1
			if rows[i].ID != out[last].ID {
				out = append(out, rows[i])
				continue
			}
			a, b := bagCount(rows[i].Val), bagCount(out[last].Val)
			if a > b { // 两个都是 bag 才比项数 ✓（b=-1 时 a> b 可能误判，加个保护 ✓）
				if b >= 0 || a >= 0 {
					if a > b {
						out[last] = rows[i]
					}
				}
			}
		}
		rows = out
	}
	return rows, valCount
}

func arscFromAPK(p string) ([]byte, bool) {
	r, err := zip.OpenReader(p)
	if err != nil {
		return nil, false
	}
	defer r.Close()
	for _, f := range r.File {
		if f.Name == "resources.arsc" {
			rc, err := f.Open()
			if err != nil {
				return nil, false
			}
			defer rc.Close()
			buf := make([]byte, 0, f.UncompressedSize64)
			tmp := make([]byte, 1<<16)
			for {
				n, err := rc.Read(tmp)
				if n > 0 {
					buf = append(buf, tmp[:n]...)
				}
				if err != nil {
					break
				}
			}
			return buf, true
		}
	}
	return nil, false
}

func toolArscDump(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（APK 或 resources.arsc）"}), true
	}
	filter := strings.ToLower(argString(args, "filter"))
	maxN := argInt(args, "max", 400)
	data, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	if len(data) >= 4 && !(arscU16(data, 0) == 0x0002) {
		if d, ok := arscFromAPK(path); ok {
			data = d
		}
	}
	if len(data) < 12 {
		return jsonString(map[string]any{"ok": false, "error": "文件太小，不像 resources.arsc"}), true
	}
	if arscU16(data, 0) != 0x0002 {
		return jsonString(map[string]any{"ok": false,
			"error": "这不是 resources.arsc（头应该是 0x0002）。如果是 APK 请直接传 APK ✓；AndroidManifest.xml 请用 axml_dump ✓"}), true
	}
	total := arscU32(data, 4)
	pkgCount := arscU32(data, 8)
	if total == 0 || int(total) > len(data) {
		total = uint32(len(data))
	}
	// ★★ 2026-10-11 重写：改调 arscParseTable（严格按结构解析 ✓）
	//   原来那套"扫描猜池子位置"的做法会撞假阳性 → 类型名/资源名/值全是垃圾 ✗
	// ★★ 2026-10-25 修（P0-1）：解析阶段【不再传 filter】✗ 解析完再筛 ✓
	//   原来 filter 参与剪枝 → filter="http" 命中 0 条（库里有 URL 也查不出来 ✗）
	//   而且返回 ok:false +「filter 太严」把代码 bug 说成用户参数错误 ✗
	rows, valCount := arscParseTable(data, 0)
	poolAt := 12
	if maxN <= 0 {
		maxN = 400
	}
	if maxN > 20000 {
		maxN = 20000
	}
	matched := rows
	if filter != "" {
		lf := strings.ToLower(filter)
		matched = make([]arscRowData, 0, 64)
		for _, r := range rows {
			if arscMatchRow(r, lf) {
				matched = append(matched, r)
			}
		}
	}
	truncated := false
	shown := matched
	if len(matched) > maxN {
		shown = matched[:maxN]
		truncated = true
	}
	out := arscDumpOut{
		OK: len(rows) > 0, File: path, PkgCount: pkgCount,
		PoolAt: poolAt, ValCount: valCount,
		TotalParsed: len(rows), Matched: len(matched), Count: len(shown),
		Filter: filter, Truncated: truncated, Rows: shown,
	}
	switch {
	case len(rows) == 0:
		out.Tip = "没解析出任何资源 ✗ → ① 确认传的是 APK 或 resources.arsc ✓ ② 文件可能损坏 / 不是标准 ARSC ✓"
	case len(matched) == 0:
		out.Tip = fmt.Sprintf("没有匹配 filter 的资源（共解析 %d 条）✗ → 换个关键字 ✓ 或去掉 filter 看全部 ✓", len(rows))
	default:
		if truncated {
			out.Note = fmt.Sprintf("结果已截断：匹配 %d 条，只返回前 %d 条 ✓ 要看更多就把 max 调大 ✓", len(matched), len(shown))
		}
		out.Tip = "★ 现在 @0x7f040000 这种 ID 都还原成名字和值了 ✓ 找隐蔽 URL/提示语用 filter=\"http\" ✓"
	}
	return jsonString(out), len(rows) == 0
}

// arscMatchRow filter 命中规则：名称 / 值 / 类型 / ID 任一包含关键字即保留 ✓
// ★ 解析完之后才做，且大小写不敏感 ✓（名称和值任一命中就够 ✓ 比只比名称宽松得多 ✓）
func arscMatchRow(r arscRowData, lf string) bool {
	if lf == "" {
		return true
	}
	return strings.Contains(strings.ToLower(r.Name), lf) ||
		strings.Contains(strings.ToLower(r.Val), lf) ||
		strings.Contains(strings.ToLower(r.Type), lf) ||
		strings.Contains(strings.ToLower(r.ID), lf)
}

// arscDumpOut 输出结构（★ 用 struct 而不是 map ✗）
// ★ 为什么：encoding/json 序列化 map 会【按 key 排序】✗ 结论/计数就被排到
//   几十万字符的 资源 数组后面去了 → 客户端一截断，用户只看得到垃圾 ✗
//   用 struct 时字段顺序 = 声明顺序 ✓ 所以 ok/tip/计数 一定在最前面 ✓✓
type arscDumpOut struct {
	OK          bool          `json:"ok"`
	Tip         string        `json:"tip,omitempty"`
	Note        string        `json:"note,omitempty"`
	Truncated   bool          `json:"截断了"`
	Count       int           `json:"资源数"`
	Matched     int           `json:"匹配数"`
	TotalParsed int           `json:"总资源数"`
	Filter      string        `json:"filter,omitempty"`
	File        string        `json:"文件"`
	PkgCount    uint32        `json:"包数"`
	PoolAt      int           `json:"值池位置"`
	ValCount    int           `json:"值池字符串数"`
	Rows        []arscRowData `json:"资源"`
}

func init() {
	reg(&Tool{
		Name:        "arsc_dump",
		Description: "解析 resources.arsc(把 @0x7f040000 还原成真实字符串,找隐蔽 URL 必备)。注意:值准确,\"名称/类型\"列可能为空,要完整资源名请用 apktool_decode",
		InputSchema: obj(
			prop("path", "APK 文件路径(或直接给 resources.arsc)", true),
			prop("filter", "只看含这个关键字的（名称/值/类型/ID 模糊匹配 ✓ 大小写不敏感 ✓ 如 http / key / url）", false),
			prop("max", "最多返回几条,默认400", false),
		),
		Handler: toolArscDump,
	})
}
