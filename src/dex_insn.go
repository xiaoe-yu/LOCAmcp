package main

// ============================================================================
// dex_insn.go —— DEX 指令长度表与遍历器（2026-10-11 新增）
// ------------------------------------------------------------
// ★ 为什么必须有这个文件：
//   DEX 指令长度【不固定】✗ 有 1 / 2 / 3 / 4 / 5 个 16 位码元五种 ✓
//   如果按固定步长走（比如"看到 invoke 就 +3 字节"✗），就会走错位：
//     把一条指令的后半截当成新指令解析 ✗
//     → 漏检（该找到的找不到）+ 误检（找出一堆不存在的东西）✗
//   实测代价：sig_check_locate 第一版按固定步长走，
//     连自己造的、明确写了 getPackageInfo(GET_SIGNATURES) 的样本都检不出来 ✓
//
// ★ 好消息：格式名的【首位数字】就是码元数 ✓
//     10x=1  12x=1  22c=2  35c=3  51l=5  45cc=4 …
//   所以只要把每个操作码的格式记下来就够了 ✓
//
// ★ 另外还有 3 种"伪指令"（payload），它们藏在 nop 的壳里（op=0x00 且第二字节≠0）：
//     packed-switch-payload / sparse-switch-payload / array-data-payload
//   长度是变长的，必须单独算 ✗ 否则同样会错位 ✓
// ============================================================================

// dexInsnUnits 返回该操作码占用的 16 位码元数
// 依据：Dalvik 字节码表（格式名首位 = 码元数）
func dexInsnUnits(op byte) int {
	switch {
	// ---- 1 码元 ----
	case op == 0x00, op == 0x01, op == 0x04, op == 0x07:
		return 1
	case op >= 0x0A && op <= 0x12:
		return 1
	case op == 0x1D, op == 0x1E:
		return 1
	case op == 0x21, op == 0x27:
		return 1
	case op == 0x28:
		return 1
	case op == 0x3E && op <= 0x43:
		return 1
	case op == 0x73, op == 0x79, op == 0x7A:
		return 1
	case op >= 0x7B && op <= 0x8F:
		return 1
	case op >= 0xB0 && op <= 0xCF:
		return 1
	case op >= 0xE3 && op <= 0xF9:
		return 1

	// ---- 2 码元 ----
	case op == 0x02, op == 0x05, op == 0x08:
		return 2
	case op == 0x13, op == 0x15, op == 0x16, op == 0x19:
		return 2
	case op == 0x1A, op == 0x1C, op == 0x1F:
		return 2
	case op == 0x20, op == 0x22, op == 0x23:
		return 2
	case op == 0x29:
		return 2
	case op >= 0x32 && op <= 0x3D:
		return 2
	case op >= 0x44 && op <= 0x51: // aget/aput（23x）
		return 2
	case op >= 0x52 && op <= 0x6D: // iget/iput/sget/sput（22c/21c）
		return 2
	case op >= 0x90 && op <= 0xAF: // 二元运算（23x）
		return 2
	case op >= 0xD0 && op <= 0xE2: // lit16/lit8
		return 2
	case op == 0xFE, op == 0xFF:
		return 2

	// ---- 3 码元 ----
	case op == 0x03, op == 0x06, op == 0x09:
		return 3
	case op == 0x14, op == 0x17:
		return 3
	case op == 0x1B:
		return 3
	case op == 0x24, op == 0x25, op == 0x26:
		return 3
	case op == 0x2A, op == 0x2B, op == 0x2C:
		return 3
	case op >= 0x2D && op <= 0x31: // cmp（23x = 2 码元 ✗ 不是 3 ✓）
		return 2
	case op >= 0x6E && op <= 0x72: // invoke（35c）
		return 3
	case op >= 0x74 && op <= 0x78: // invoke/range（3rc）
		return 3
	case op == 0xFC, op == 0xFD: // invoke-custom（35c/3rc）
		return 3

	// ---- 4 码元 ----
	case op == 0xFA, op == 0xFB: // invoke-polymorphic（45cc/4rcc）
		return 4

	// ---- 5 码元 ----
	case op == 0x18: // const-wide（51l）
		return 5
	}
	// 兜底：按 1 码元处理（宁可少走也不越界 ✓）
	return 1
}

// dexInsnWidth 返回该指令的字节数（= 码元数 * 2）
func dexInsnWidth(op byte) int { return dexInsnUnits(op) * 2 }

// dexPayloadSize 处理 nop 壳里的 payload，返回该 payload 占用的【字节数】
// 返回 0 表示这不是 payload（就是普通 nop ✓）
func dexPayloadSize(data []byte, off int) int {
	if off+1 >= len(data) || data[off] != 0x00 {
		return 0
	}
	ident := data[off+1]
	switch ident {
	case 0x01: // packed-switch-payload
		// 结构：u2 ident, u2 size, u4 first_key, s4 targets[size]
		if off+8 > len(data) {
			return 0
		}
		size := int(data[off+2]) | int(data[off+3])<<8
		return 8 + size*4
	case 0x02: // sparse-switch-payload
		// 结构：u2 ident, u2 size, s4 keys[size], s4 targets[size]
		if off+4 > len(data) {
			return 0
		}
		size := int(data[off+2]) | int(data[off+3])<<8
		return 4 + size*8
	case 0x03: // array-data-payload
		// 结构：u2 ident, u2 element_width, u4 size, data[]
		if off+8 > len(data) {
			return 0
		}
		elemWidth := int(data[off+2]) | int(data[off+3])<<8
		size := int(data[off+4]) | int(data[off+5])<<8 | int(data[off+6])<<16 | int(data[off+7])<<24
		if elemWidth <= 0 {
			return 8
		}
		total := 8 + (size*elemWidth+1)/2*2
		return total
	}
	return 0
}

// dexWalkInsns 正确遍历 [start, end) 范围内的指令，对每条回调 (offset, opcode)
// ★ 自动跳过 payload，不会错位 ✓
func dexWalkInsns(data []byte, start, end int, fn func(off int, op byte)) {
	if start < 0 {
		start = 0
	}
	if end > len(data) {
		end = len(data)
	}
	i := start
	for i < end {
		op := data[i]
		if op == 0x00 {
			if n := dexPayloadSize(data, i); n > 0 {
				i += n
				continue
			}
		}
		fn(i, op)
		i += dexInsnWidth(op)
	}
}

// ============================================================================
// MUTF-8 解码（DEX 字符串池用的是 Java 的 modified UTF-8）
// ------------------------------------------------------------
// ★ 为什么必须有这个函数：
//   有些人（包括本模块早期的 tools_apk.go ✓）把 string_data_item 的
//   uleb128 当成【字节长度】来读字符串 ✗
//   但那个数是【UTF-16 码元数】✗
//     · 纯 ASCII 时两者相等 → 一直发现不了 ✗
//     · 含中文/emoji 时就会【截断】✗
//   实测（RikkaHub classes3.dex，36163 个串）：744 个被截断，
//     且这 744 个【全部】含非 ASCII 字符 ✓ 100% 吻合 ✓
//   影响最大的是 dex_search：搜中文会漏 ✗
//
// ★ MUTF-8 与标准 UTF-8 的三处不同：
//   ① U+0000 编码成 0xC0 0x80（所以串里永不出现裸 0x00 ✓
//      → 可以安全地"读到 0x00 为止"来定串尾 ✓）
//   ② 增补平面字符（emoji 等）用【代理对】表示，各 3 字节共 6 字节；
//      标准 UTF-8 是 4 字节 ✗ 不解码会变成非法 UTF-8 ✗
//   ③ 不使用 4 字节序列
// ============================================================================

func dexDecodeMUTF8(b []byte) string {
	// 快路径：纯 ASCII 直接返回（绝大多数类名/方法名都是 ASCII ✓ 省一次分配 ✓）
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return string(b)
	}

	out := make([]rune, 0, len(b))
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c < 0x80:
			out = append(out, rune(c))
			i++
		case c&0xE0 == 0xC0 && i+1 < len(b):
			// 2 字节（含 U+0000 的 0xC0 0x80 ✓）
			out = append(out, rune(c&0x1F)<<6|rune(b[i+1]&0x3F))
			i += 2
		case c&0xF0 == 0xE0 && i+2 < len(b):
			r := rune(c&0x0F)<<12 | rune(b[i+1]&0x3F)<<6 | rune(b[i+2]&0x3F)
			i += 3
			// 高代理项后面跟低代理项 → 合成增补平面字符 ✓
			if r >= 0xD800 && r <= 0xDBFF && i+2 < len(b) && b[i]&0xF0 == 0xE0 {
				r2 := rune(b[i]&0x0F)<<12 | rune(b[i+1]&0x3F)<<6 | rune(b[i+2]&0x3F)
				if r2 >= 0xDC00 && r2 <= 0xDFFF {
					out = append(out, 0x10000+((r-0xD800)<<10)+(r2-0xDC00))
					i += 3
					continue
				}
			}
			out = append(out, r)
		default:
			// 认不出来就原样保留（宁可显示怪字符，也不要丢信息 ✓）
			out = append(out, rune(c))
			i++
		}
	}
	return string(out)
}

// dexStringAt 从 data[off] 开始读一个 DEX 字符串（uleb128 长度 + MUTF-8 + 0x00）
// ★ 长度只用来【跳过】它，定串尾靠 0x00 ✓（MUTF-8 保证串里没有裸 0x00 ✓）
func dexStringAt(data []byte, off int) string {
	if off <= 0 || off >= len(data) {
		return ""
	}
	_, n := arscUleb(data, off)
	p := off + n
	end := p
	for end < len(data) && data[end] != 0 {
		end++
	}
	if p > end {
		return ""
	}
	return dexDecodeMUTF8(data[p:end])
}
