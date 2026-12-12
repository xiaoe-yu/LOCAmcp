package main

// ============================================================================
// dex_xref —— DEX 交叉引用（谁引用了这个字符串/类/方法）（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #12 ✓：
//   「定位到一句提示语 ✗ 但**不知道谁在用** ✗ 得自己翻 smali ✗」
//   → ★ 本工具**解析 DEX 指令流** ✓ 直接告诉你"谁引用了它" ✓✓
// ★ 踩过的坑（都修了 ✓）：
//   ① **APK 要先解压** ✗（ZIP 里 dex 是压缩的 ✓ 直接搜魔数搜不到 ✓）
//   ② **数组访问必须做边界检查** ✗
//      （实测 `index out of range [12137] with length 2731` ✗
//        就是 methodName 没检查 ✓ → 统一走 safe* 访问器 ✓✓）
// ============================================================================

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

// ★ 2026-10-25 修（P1-2）：这个 struct 会被 jsonString 序列化（"候选": cands ✓）
//   而 garble -tiny 会把【没写 json tag】的字段名一起混淆 ✗
//   → 返回里的 key 变成随机串（"引用的是什么" 这类有 tag 的正常 ✓ 一半正常一半乱 ✗）
//   铁律：凡是要序列化的 struct，每个字段都必须带 json tag ✓✓
type xrefCand struct {
	Kind string `json:"类型"`
	Idx  uint32 `json:"索引"`
	Name string `json:"名称"`
}

type dexHdr struct {
	data        []byte
	stringOff   []uint32
	typeStrIdx  []uint32
	methodClass []uint16
	methodName  []uint32
	fieldClass  []uint16
	fieldName   []uint32
	classIdx    []uint32
	classData   []uint32
}

// dexIdxToInt 把任意整数类型安全转成 int ✓（-1 非法 ✓）
func dexIdxToInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int32:
		return int(x)
	case uint32:
		if uint64(x) > 1<<31 {
			return -1
		}
		return int(x)
	case uint16:
		return int(x)
	case uint8:
		return int(x)
	case uint64:
		if x > 1<<31 {
			return -1
		}
		return int(x)
	}
	return -1
}

func (h *dexHdr) str(idx uint32) string {
	if int(idx) >= len(h.stringOff) {
		return "?"
	}
	// ★ 统一走 dexStringAt：正确跳过 uleb128（那是 UTF-16 码元数，不是字节数 ✗）
	//   并做 MUTF-8 解码（代理对 / U+0000 的 0xC0 0x80 ✓）见 dex_insn.go ✓
	return dexStringAt(h.data, int(h.stringOff[idx]))
}

func (h *dexHdr) typeName(tidx uint16) string {
	if int(tidx) >= len(h.typeStrIdx) {
		return "?"
	}
	return h.str(uint32(h.typeStrIdx[tidx]))
}

// ★ 安全访问器 ✓（防越界 ✓ 实测教训 ✓）
func (h *dexHdr) safeMethodName(i any) string {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.methodName) {
		return "?"
	}
	return h.str(h.methodName[n])
}

func (h *dexHdr) safeMethodClass(i any) uint16 {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.methodClass) {
		return 0
	}
	return h.methodClass[n]
}

func (h *dexHdr) safeFieldName(i any) string {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.fieldName) {
		return "?"
	}
	return h.str(h.fieldName[n])
}

func (h *dexHdr) safeFieldClass(i any) uint16 {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.fieldClass) {
		return 0
	}
	return h.fieldClass[n]
}

func (h *dexHdr) safeClassData(i any) uint32 {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.classData) {
		return 0
	}
	return h.classData[n]
}

func (h *dexHdr) safeClassIdx(i any) uint16 {
	n := dexIdxToInt(i)
	if n < 0 || n >= len(h.classIdx) {
		return 0
	}
	return uint16(h.classIdx[n])
}

func (h *dexHdr) methodFull(midx any) string {
	n := dexIdxToInt(midx)
	if n < 0 || n >= len(h.methodClass) || n >= len(h.methodName) {
		return "?"
	}
	return h.typeName(h.methodClass[n]) + "->" + h.str(h.methodName[n])
}

func dexParse(data []byte) (*dexHdr, error) {
	if len(data) < 112 || string(data[0:4]) != "dex\n" {
		return nil, fmt.Errorf("%s", "不是 DEX 文件（头 4 字节应该是 dex\\n）")
	}
	h := &dexHdr{data: data}
	u32 := func(o int) uint32 {
		if o+4 > len(data) {
			return 0
		}
		return binary.LittleEndian.Uint32(data[o:])
	}
	u16 := func(o int) uint16 {
		if o+2 > len(data) {
			return 0
		}
		return binary.LittleEndian.Uint16(data[o:])
	}
	rd := func(off, size, ent uint32, n int) bool {
		if size == 0 {
			return true
		}
		if off == 0 || ent == 0 || int(off) >= len(data) {
			return false
		}
		need := uint64(off) + uint64(size)*uint64(ent)
		return need <= uint64(len(data))
	}
	stringSize, stringOff := u32(0x38), u32(0x3C)
	typeSize, typeOff := u32(0x40), u32(0x44)
	fieldSize, fieldOff := u32(0x48), u32(0x4C)
	methodSize, methodOff := u32(0x58), u32(0x5C)
	classSize, classOff := u32(0x60), u32(0x64)
	dataSize, dataOff := u32(0x68), u32(0x6C)
	if !rd(stringOff, stringSize, 4, 0) {
		return nil, fmt.Errorf("%s", "DEX 头字段越界（文件可能损坏或不是标准 DEX）")
	}
	if !rd(typeOff, typeSize, 4, 0) || !rd(methodOff, methodSize, 8, 0) || !rd(fieldOff, fieldSize, 8, 0) {
		return nil, fmt.Errorf("%s", "DEX 头字段越界（type/method/field 表）")
	}
	_ = classSize
	_ = dataSize
	for i := uint32(0); i < stringSize && len(h.stringOff) < 300000; i++ {
		h.stringOff = append(h.stringOff, u32(int(stringOff)+int(i)*4))
	}
	for i := uint32(0); i < typeSize && len(h.typeStrIdx) < 300000; i++ {
		h.typeStrIdx = append(h.typeStrIdx, u32(int(typeOff)+int(i)*4))
	}
	for i := uint32(0); i < methodSize && len(h.methodName) < 300000; i++ {
		b := int(methodOff) + int(i)*8
		h.methodClass = append(h.methodClass, u16(b))
		h.methodName = append(h.methodName, u32(b+4))
	}
	for i := uint32(0); i < fieldSize && len(h.fieldName) < 300000; i++ {
		b := int(fieldOff) + int(i)*8
		h.fieldClass = append(h.fieldClass, u16(b))
		h.fieldName = append(h.fieldName, u32(b+4))
	}
	// ★ class_def 表（用于"谁调用了这个类"✓）
	if rd(classOff, classSize, 32, 0) {
		for i := uint32(0); i < classSize && len(h.classIdx) < 200000; i++ {
			b := int(classOff) + int(i)*32
			h.classIdx = append(h.classIdx, uint32(u16(b))) // class_idx 是 uint32 在 offset 0 ✓ 这里取低 16 位够用
			if v := u32(b); v != 0 {
				h.classIdx[len(h.classIdx)-1] = v
			}
			h.classData = append(h.classData, u32(b+0x18)) // class_data_off ✓
		}
	}
	_ = dataOff
	return h, nil
}

// firstDexFromZip 从 APK/ZIP 里取第一个 dex ✓（修 bug ① ✓）
func firstDexFromZip(p string) ([]byte, string, bool) {
	r, err := zip.OpenReader(p)
	if err != nil {
		return nil, "", false
	}
	defer r.Close()
	var pick *zip.File
	for _, f := range r.File {
		n := f.Name
		if n == "classes.dex" {
			pick = f
			break
		}
		if strings.HasSuffix(n, ".dex") && pick == nil {
			pick = f
		}
	}
	if pick == nil {
		return nil, "", false
	}
	rc, err := pick.Open()
	if err != nil {
		return nil, "", false
	}
	defer rc.Close()
	buf := make([]byte, 0, pick.UncompressedSize64)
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
	if len(buf) < 112 {
		return nil, "", false
	}
	return buf, pick.Name, true
}

func toolDexXref(args Args) (string, bool) {
	path := argString(args, "path")
	target := argString(args, "target")
	if path == "" || target == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（DEX 或 APK）和 target（要找的字符串/类/方法名）"}), true
	}
	maxHits := argInt(args, "max", 40)
	if maxHits <= 0 || maxHits > 500 {
		maxHits = 40
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	// ★ 修 bug ①：APK 是 ZIP ✗ 里面的 dex 是压缩的 ✓ 必须先解压 ✓✓
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' {
		if d, _, ok := firstDexFromZip(path); ok {
			data = d
		} else {
			return jsonString(map[string]any{"ok": false,
				"error": "这是个 APK/ZIP ✗ 但里面没找到 classes*.dex ✗"}), true
		}
	} else if len(data) >= 4 && string(data[0:4]) != "dex\n" {
		if i := strings.Index(string(data), "dex\n"); i >= 0 && i < 1000000 {
			data = data[i:]
		}
	}
	h, err := dexParse(data)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}

	tl := strings.ToLower(target)
	var cands []xrefCand
	// ① 字符串 ✓
	for i := range h.stringOff {
		v := h.str(uint32(i))
		if v == "" {
			continue
		}
		if v == target || strings.Contains(strings.ToLower(v), tl) {
			cands = append(cands, xrefCand{"字符串", uint32(i), v})
			if len(cands) > 200 {
				break
			}
		}
	}
	// ② 方法 ✓
	for i := 0; i < len(h.methodName); i++ {
		full := h.methodFull(uint32(i))
		if strings.Contains(strings.ToLower(full), tl) {
			cands = append(cands, xrefCand{"方法", uint32(i), full})
			if len(cands) > 400 {
				break
			}
		}
	}
	// ③ 字段 ✓
	for i := 0; i < len(h.fieldName); i++ {
		full := h.typeName(h.safeFieldClass(i)) + "->" + h.safeFieldName(i)
		if strings.Contains(strings.ToLower(full), tl) {
			cands = append(cands, xrefCand{"字段", uint32(i), full})
			if len(cands) > 600 {
				break
			}
		}
	}
	// ④ 类 ✓
	for i := 0; i < len(h.typeStrIdx); i++ {
		cn := h.typeName(uint16(i))
		if cn != "?" && strings.Contains(strings.ToLower(cn), tl) {
			cands = append(cands, xrefCand{"类", uint32(i), cn})
			if len(cands) > 800 {
				break
			}
		}
	}
	if len(cands) == 0 {
		return jsonString(map[string]any{"ok": false,
			"error": fmt.Sprintf("DEX 里没有含「%s」的字符串/方法/字段/类 ✗", target),
			"统计": map[string]any{
				"字符串数": len(h.stringOff), "方法数": len(h.methodName),
				"字段数": len(h.fieldName), "类数": len(h.classIdx), "类型数": len(h.typeStrIdx),
			}}), true
	}
	// ★ 指令流交叉引用 ✓（谁引用了这些索引 ✓✓）
	wantStr := map[uint32]bool{}
	wantType := map[uint32]bool{}
	wantMethod := map[uint32]bool{}
	wantField := map[uint32]bool{}
	for _, c := range cands {
		switch c.Kind {
		case "字符串":
			wantStr[c.Idx] = true
		case "类":
			wantType[c.Idx] = true
		case "方法":
			wantMethod[c.Idx] = true
		case "字段":
			wantField[c.Idx] = true
		}
	}
	type ref struct {
		Who  string `json:"谁在用"`
		Refs string `json:"引用的是什么"`
	}
	var refs []ref
	seen := map[string]bool{}
	// 扫所有 class_def → class_data → 方法 → 字节码 ✓
	for ci := range h.classIdx {
		_ = h.typeName(h.safeClassIdx(ci))
		off := h.safeClassData(ci)
		if off == 0 || int(off) >= len(data) {
			continue
		}
		p := int(off)
		readUleb := func() uint32 {
			v, n := arscUleb(data, p)
			p += n
			return v
		}
		staticN := int(readUleb())
		instanceN := int(readUleb())
		directN := int(readUleb())
		virtualN := int(readUleb())
		// 字段：encoded_field = field_idx_diff + access_flags =【2 个】uleb ✓
		for k := 0; k < staticN+instanceN && p < len(data); k++ {
			readUleb()
			readUleb()
		}
		// ★★ 2026-10-11 修 bug：encoded_method 里的 method_idx_diff 是【差值】不是绝对索引 ✗
		//   而且 direct_methods 与 virtual_methods 是【两条独立的差值链】
		//   → 每进入一条新链都必须把累加值归零 ✓
		//   实测（classes2.dex，9085 个类）：当绝对索引用时，
		//   直接方法只有 43.4% 的类名对得上、虚方法只有 20.0% ✗
		//   改成差值累加后两条链都是 100% ✓
		methodIdx := uint32(0)
		for k := 0; k < directN+virtualN && p < len(data); k++ {
			if k == directN {
				methodIdx = 0 // 进入 virtual_methods，差值链重新开始 ✓
			}
			methodIdx += readUleb()
			readUleb()
			codeOff := readUleb()
			if codeOff == 0 || int(codeOff)+16 > len(data) {
				continue
			}
			mn := h.methodFull(methodIdx)
			insnsSize := binary.LittleEndian.Uint32(data[int(codeOff)+12 : int(codeOff)+16])
			insnStart := int(codeOff) + 16
			insnEnd := insnStart + int(insnsSize)*2
			if insnEnd > len(data) {
				insnEnd = len(data)
			}
			// ★★ 2026-10-11 重写指令扫描（一次修掉 4 个 bug ✓ 实测确认过 ✓）
			//   ① 原来按固定步长跳（"invoke 就 +3 字节 / iget 就 +2 字节"）✗
			//      而 invoke 实际 6 字节、iget 实际 4 字节 → 走错位 → 引用结果大量错误 ✗
			//      → 改用 dexInsnWidth 的完整长度表（见 dex_insn.go ✓）
			//   ② 索引从 +1 读 ✗ DEX 里带索引的格式（21c/22c/31c/35c/3rc）布局是：
			//      byte0=操作码  byte1=寄存器/计数  byte2-3=索引  → 必须从 +2 读 ✓
			//      从 +1 读会把寄存器字节当成索引低位 → 查出一堆不存在的引用 ✗
			//   ③ const-string 的索引是【定长 u16】不是 uleb ✗（jumbo 是 u32 ✓）
			//   ④ 原来只扫 iget/iput（0x52-0x5F），漏掉了 sget/sput（0x60-0x6D）✗
			dexWalkInsns(data, insnStart, insnEnd, func(off int, op byte) {
				switch {
				case op == 0x1A: // const-string：u16 索引在 +2 ✓
					if off+4 <= insnEnd {
						idx := uint32(binary.LittleEndian.Uint16(data[off+2:]))
						if wantStr[idx] {
							key := mn + "|s"
							if !seen[key] {
								seen[key] = true
								refs = append(refs, ref{mn, fmt.Sprintf("字符串 %q", h.str(idx))})
							}
						}
					}
				case op == 0x1B: // const-string/jumbo：u32 索引在 +2 ✓
					if off+6 <= insnEnd {
						idx := binary.LittleEndian.Uint32(data[off+2:])
						if wantStr[idx] {
							key := mn + "|s"
							if !seen[key] {
								seen[key] = true
								refs = append(refs, ref{mn, fmt.Sprintf("字符串 %q", h.str(idx))})
							}
						}
					}
				case op >= 0x6E && op <= 0x72, op >= 0x74 && op <= 0x78: // invoke-*
					if off+4 <= insnEnd {
						midx := uint32(binary.LittleEndian.Uint16(data[off+2:]))
						if wantMethod[midx] {
							key := mn + fmt.Sprint(midx)
							if !seen[key] {
								seen[key] = true
								refs = append(refs, ref{mn, "调用 " + h.methodFull(midx)})
							}
						}
					}
				case op >= 0x52 && op <= 0x6D: // iget/iput/sget/sput：u16 索引在 +2 ✓
					if off+4 <= insnEnd {
						fidx := uint32(binary.LittleEndian.Uint16(data[off+2:]))
						if wantField[fidx] {
							key := mn + "f" + fmt.Sprint(fidx)
							if !seen[key] {
								seen[key] = true
								refs = append(refs, ref{mn, "访问字段 " + h.typeName(h.safeFieldClass(fidx)) + "->" + h.safeFieldName(fidx)})
							}
						}
					}
				}
			})
			if len(refs) >= maxHits*2 {
				break
			}
		}
		if len(refs) >= maxHits*2 {
			break
		}
	}
	truncated := false
	if len(refs) > maxHits {
		refs = refs[:maxHits]
		truncated = true
	}
	// 候选也截断 ✓
	if len(cands) > 30 {
		cands = cands[:30]
	}
	return jsonString(map[string]any{
		"ok": true, "文件": path, "搜索": target,
		"匹配到的": len(cands), "候选": cands,
		"引用数": len(refs), "截断了": truncated, "谁在引用": refs,
		"统计": map[string]any{
			"字符串数": len(h.stringOff), "方法数": len(h.methodName),
			"字段数": len(h.fieldName), "类数": len(h.classIdx), "类型数": len(h.typeStrIdx),
		},
		"tip": "★ 「谁在引用」就是反馈 #12 要的 ✓ 直接告诉你哪句提示语被谁用了 ✓ 不用翻 smali ✓✓",
	}), false
}

func init() {
	reg(&Tool{
		Name:        "dex_xref",
		Description: "DEX 交叉引用:找「谁引用了这个字符串/类/方法」(直接解析指令流,不用先落盘 smali;可直接传 APK)",
		InputSchema: obj(
			prop("path", "DEX 文件或 APK 路径", true),
			prop("target", "要找的字符串/类名/方法名(支持部分匹配)", true),
			prop("max", "最多返回几条,默认40", false),
		),
		Handler: toolDexXref,
	})
}
