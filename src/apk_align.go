package main

// ============================================================================
// apk_align.go —— ★ 纯 Go 的 zipalign（2026-10-11 新增）
// ------------------------------------------------------------
// 为什么需要：
//   · v2/v3 签名本身不要求对齐，但 **未压缩条目（尤其 .so）必须 4 字节对齐**，
//     否则 Android 6+ 在 extractNativeLibs=false 时 mmap 会失败 ✗
//   · Android 15 起原生库要求 **16KB 页对齐** ✗
//   · 改包工具（apktool 等）重打包后往往【丢失对齐】✗ 必须重新对齐 ✓
//   · 原来只能靠 Termux 的 zipalign ✗ 装了才有；本工具让模块自带这个能力 ✓
//
// ★ 实现要点（决定了稳不稳）：
//   ① 只改【本地文件头】的 extra 字段来补足对齐 ✗
//      不改中央目录的 extra（ZIP 规范允许两者不同 ✓ 平台读数据看的是本地头 ✓）
//   ② 数据区【原样搬运】✗ 绝不重新压缩 ✗
//      而且搬的是 [数据起点, 下一条目的本地头) 这一整段 ✓
//      —— 这样连"数据描述符（data descriptor）"之类的尾巴也一起带过去 ✓
//      比"只搬 compSize 个字节"稳得多 ✓
//   ③ 中央目录里每条的"本地头偏移"要跟着更新 ✓
//
// ★ 顺序很重要：对齐 → 签名 ✓ 反过来会把签名弄失效 ✗
//   （因为改动字节会让 v2 的整包摘要失效 ✓）
//
// 工具：apk_zipalign
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	cdSig       = 0x02014b50
	lfhSig      = 0x04034b50
	alignPadID  = 0xD935 // 对齐填充用的 extra 块 id（与常见实现一致 ✓）
	soPageAlign = 16384  // Android 15 起原生库的页对齐要求 ✓
)

type alignEntry struct {
	name      string
	localOff  uint32
	method    uint16
	dataStart int // 绝对偏移
	nextOff   int // 下一条目的本地头偏移（或中央目录偏移）
	nameLen   int
	extra     []byte // 本地头的 extra（原始，可能为空）
}

func init() {
	reg(&Tool{
		Name:        "apk_zipalign",
		Description: "★★ APK 对齐（纯 Go zipalign ✓ 不用装 Termux 工具 ✓）改包后必做 ✓ 未压缩条目 4 字节对齐，原生库可选 16KB 页对齐（Android 15 要求 ✓）★ 必须【先对齐再签名】✗ 反了签名会失效 ✗",
		InputSchema: obj(
			prop("apk", "要处理的 APK 路径", true),
			prop("out", "输出路径（默认原地覆盖 ✓）", false),
			prop("align", "对齐字节数（默认 4 ✓）", false),
			prop("soPageAlign", "是否把 .so 对齐到 16KB 页（默认 false ✓ 开了体积会变大 ✓ Android 15 上装不上时再开 ✓）", false),
			prop("force", "强行对齐【已签名】的包（会毁掉 v2/v3 签名 ✗ 只有你打算紧接着重新签名时才用 ✓ 默认 false ✓）", false),
		),
		Handler: toolApkZipAlign,
	})
}

func toolApkZipAlign(args Args) (string, bool) {
	apk := strings.TrimSpace(argString(args, "apk"))
	if apk == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 apk 路径 ✓"}), true
	}
	if _, err := os.Stat(apk); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "找不到文件：" + apk}), true
	}
	align := argInt(args, "align", 4)
	if align != 4 && align != 8 && align != 16 && align != 4096 && align != 16384 {
		align = 4
	}
	soAlign := argBool(args, "soPageAlign", false)
	out := strings.TrimSpace(argString(args, "out"))
	if out == "" {
		out = apk
	}

	data, err := os.ReadFile(apk)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
	}

	// ---- 定位中央目录 ----
	eocd, err := findEOCD(data)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	cdSizeU := binary.LittleEndian.Uint32(data[eocd+12 : eocd+16])
	cdOffU := binary.LittleEndian.Uint32(data[eocd+16 : eocd+20])
	if cdOffU == 0xFFFFFFFF || cdSizeU == 0xFFFFFFFF {
		return jsonString(map[string]any{"ok": false, "error": "这个 APK 用了 ZIP64 ✗ 暂不支持"}), true
	}
	cdOff := int(cdOffU)
	cdSize := int(cdSizeU)
	if cdOff < 0 || cdOff+cdSize > len(data) {
		return jsonString(map[string]any{"ok": false, "error": "中央目录越界 ✗ 文件可能损坏"}), true
	}
	// 已有签名块的话，条目区只到签名块开头 ✓（签名块不能被搬到别处 ✗
	// 不过正常流程是先对齐再签名，这里遇到带签名的包会明确警告 ✓）
	entryAreaEnd := cdOff
	hasBlk := false
	if cdOff >= 24 && string(data[cdOff-16:cdOff]) == apkSigBlockMag {
		size2 := binary.LittleEndian.Uint64(data[cdOff-24 : cdOff-16])
		if size2 >= 24 && uint64(cdOff) >= size2+8 {
			entryAreaEnd = cdOff - int(size2) - 8
			hasBlk = true
		}
	}
	// ★★ 2026-10-24 P0 修复（用户实测：对齐已签名的包 → 528716 字节，
	//   比原包少 4096 = 整个签名块被丢掉 ✗ 而返回却是 ok:true ✗）
	//   为什么不能"保留签名块"：对齐会改【本地头偏移 + 中央目录】✗
	//   而 v2 摘要覆盖的正是这些字节 → 签名必然失效 ✓
	//   （apksigner 也是先对齐再签名 ✓）所以这里必须【拒绝】而不是硬着头皮干 ✓
	if hasBlk && !argBool(args, "force", false) {
		return jsonString(map[string]any{
			"ok":    false,
			"error": "这个 APK 已经签过名了 ✗ 对齐会让签名失效（还会丢掉签名块）✓ " +
				"正确顺序：先 apk_zipalign 再 apk_sign_v2 ✓ " +
				"如果确实要丢掉签名强行对齐，加 force=true",
			"hasSignatureBlock": true,
			"signedBytes":       int(binary.LittleEndian.Uint64(data[cdOff-24:cdOff-16])) + 8,
		}), true
	}

	// ---- 解析中央目录，收集条目 ----
	entries := []alignEntry{}
	cdRecs := []int{} // 每条在中央目录里的起始偏移，稍后原地改本地头偏移 ✓
	p := cdOff
	for p+46 <= cdOff+cdSize {
		if binary.LittleEndian.Uint32(data[p:p+4]) != cdSig {
			break
		}
		nameLen := int(binary.LittleEndian.Uint16(data[p+28 : p+30]))
		extraLen := int(binary.LittleEndian.Uint16(data[p+30 : p+32]))
		cmtLen := int(binary.LittleEndian.Uint16(data[p+32 : p+34]))
		localOff := binary.LittleEndian.Uint32(data[p+42 : p+46])
		name := ""
		if p+46+nameLen <= len(data) {
			name = string(data[p+46 : p+46+nameLen])
		}
		method := binary.LittleEndian.Uint16(data[p+10 : p+12])
		e := alignEntry{name: name, localOff: localOff, method: method}
		// 读本地头，拿 nameLen 和 extraLen
		lo := int(localOff)
		if lo+30 <= len(data) && binary.LittleEndian.Uint32(data[lo:lo+4]) == lfhSig {
			ln := int(binary.LittleEndian.Uint16(data[lo+26 : lo+28]))
			le := int(binary.LittleEndian.Uint16(data[lo+28 : lo+30]))
			e.nameLen = ln
			if lo+30+le <= len(data) {
				e.extra = append([]byte(nil), data[lo+30:lo+30+le]...)
			}
			e.dataStart = lo + 30 + ln + le
		} else {
			e.dataStart = -1
		}
		entries = append(entries, e)
		cdRecs = append(cdRecs, p)
		p += 46 + nameLen + extraLen + cmtLen
	}
	if len(entries) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "中央目录里没有条目 ✗"}), true
	}

	// 按本地头偏移排序（中央目录顺序不一定等于物理顺序 ✗）
	idx := make([]int, len(entries))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool { return entries[idx[a]].localOff < entries[idx[b]].localOff })
	// 确定每条目的数据区终点
	for k, ei := range idx {
		e := &entries[ei]
		if k+1 < len(idx) {
			e.nextOff = int(entries[idx[k+1]].localOff)
		} else {
			e.nextOff = entryAreaEnd
		}
		if e.dataStart < 0 || e.nextOff < e.dataStart || e.nextOff > len(data) {
			return jsonString(map[string]any{"ok": false, "error": "条目结构异常（本地头对不上）✗ 文件可能不是标准 ZIP"}), true
		}
	}

	// ---- 重建 ----
	var buf []byte
	buf = make([]byte, 0, len(data)+4096)
	newLocalOff := map[int]uint32{}
	paddedCount := 0

	for _, ei := range idx {
		e := &entries[ei]
		// 本条要用的对齐值
		useAlign := align
		if soAlign && e.method == 0 && strings.HasSuffix(strings.ToLower(e.name), ".so") {
			useAlign = soPageAlign
		}
		newLocalOff[ei] = uint32(len(buf))

		// 本地头 30 字节 + 名字 + extra，之后就是数据
		base := len(buf) + 30 + e.nameLen + len(e.extra)
		pad := 0
		if e.method == 0 && useAlign > 1 { // 只有未压缩条目才需要对齐 ✓
			if r := base % useAlign; r != 0 {
				pad = useAlign - r
			}
			// ★★ 坑：填充块自己要用标准 extra 块格式 [id:2][size:2] → 头部就占 4 字节 ✗
			//   所以 pad 必须是 4 的倍数（且 >= 4）✗
			//   pad 落在 1/2/3 时，块最小 4 字节会【越过】对齐点 ✗
			//   实测教训：不处理这一条 → 242 个补对齐条目里 241 个仍然没对齐 ✗
			//   （4 字节对齐时 pad∈{1,2,3} 的概率正好约 3/4 ✓ 数字完全吻合 ✓）
			//   修法：多加一个对齐单位 ✓（新位置 = base + pad + align ≡ base - r ≡ 0 ✓）
			if pad > 0 && pad < 4 {
				pad += useAlign
			}
		}
		extra := e.extra
		if pad > 0 {
			// 追加一个对齐填充块：[id:2][size:2][payload]
			// 块本身占 4 字节，所以 payload = pad - 4；若 pad < 4 就把整个块做成 4 字节
			payload := pad - 4
			if payload < 0 {
				// pad 最小按 4 的倍数给（align 是 4 的倍数 ✓）
				payload = 0
			}
			blk := make([]byte, 4+payload)
			binary.LittleEndian.PutUint16(blk[0:2], alignPadID)
			binary.LittleEndian.PutUint16(blk[2:4], uint16(payload))
			extra = append(append([]byte(nil), e.extra...), blk...)
			paddedCount++
		}
		if len(extra) > 65535 {
			return jsonString(map[string]any{"ok": false, "error": "extra 字段过长，无法补对齐 ✗"}), true
		}

		// 写本地头（原样搬 30 字节，只改 extra 长度并追加填充）
		hdr := make([]byte, 30)
		copy(hdr, data[e.localOff:uint32(int(e.localOff)+30)])
		binary.LittleEndian.PutUint16(hdr[28:30], uint16(len(extra)))
		buf = append(buf, hdr...)
		buf = append(buf, data[e.localOff+30:uint32(e.localOff)+uint32(30+e.nameLen)]...)
		buf = append(buf, extra...)
		// 数据区原样搬运（含可能的数据描述符 ✓）
		buf = append(buf, data[e.dataStart:e.nextOff]...)
	}

	// ---- 写中央目录（只改每条的本地头偏移 ✓）----
	newCdOff := len(buf)
	cd := make([]byte, cdSize)
	copy(cd, data[cdOff:cdOff+cdSize])
	for i, rec := range cdRecs {
		binary.LittleEndian.PutUint32(cd[rec-cdOff+42:rec-cdOff+46], newLocalOff[i])
	}
	buf = append(buf, cd...)

	// ---- 写 EOCD（改中央目录偏移与大小 ✓）----
	eocdBytes := make([]byte, len(data)-eocd)
	copy(eocdBytes, data[eocd:])
	binary.LittleEndian.PutUint32(eocdBytes[12:16], uint32(cdSize))
	binary.LittleEndian.PutUint32(eocdBytes[16:20], uint32(newCdOff))
	buf = append(buf, eocdBytes...)

	if err := os.WriteFile(out, buf, 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), true
	}

	// ---- 自检：验证对齐 ----
	// ★ 注意别把尺子也写错 ✗（实测踩过 ✓）：
	//   本地头里 extra 长度的字段位置是【本地头 + 28】✗
	//   不是【本地头 + 28 + 名字长度】✗（那样等于把名字长度加了两次 ✓
	//   算出来的 dataOff 是垃圾值，会误报"没对齐"✓ 而官方 zipalign 说没问题 ✓）
	bad := 0
	for k := range idx {
		e := &entries[idx[k]]
		if e.method != 0 {
			continue
		}
		useAlign := align
		if soAlign && strings.HasSuffix(strings.ToLower(e.name), ".so") {
			useAlign = soPageAlign
		}
		lo := int(newLocalOff[idx[k]])
		if lo+30 > len(buf) {
			continue
		}
		el := int(binary.LittleEndian.Uint16(buf[lo+28 : lo+30]))
		dataOff := lo + 30 + e.nameLen + el
		if dataOff%useAlign != 0 {
			bad++
		}
	}

	res := map[string]any{
		"ok":     bad == 0,
		"输出":     out,
		"条目数":    len(entries),
		"补对齐条目数": paddedCount,
		"对齐字节":   align,
		"原生库页对齐": func() string {
			if soAlign {
				return "已开启（16KB ✓）"
			}
			return "未开启（默认 ✓ 若 Android 15 上装不上再开 ✓）"
		}(),
		"自检": func() string {
			if bad == 0 {
				return "✓ 所有未压缩条目都已对齐"
			}
			return fmt.Sprintf("✗ 还有 %d 个条目没对齐", bad)
		}(),
		"大小变化": fmt.Sprintf("%d → %d 字节", len(data), len(buf)),
		"注意":   "★ 顺序必须是【先对齐 → 再签名】✗ 反了签名会失效 ✗；本工具会保留已压缩条目原样不动 ✓",
	}
	if hasBlk {
		res["警告"] = "这个 APK 已经【带有 v2/v3 签名】✗ 对齐会改变文件字节 → 原签名会失效 ✗ 请对齐后重新用 apk_sign_v2 签名 ✓"
	}
	return jsonString(res), false
}
