package main

import (
	"fmt"
	"regexp"
	"strings"
)

func init() {
	reg(&Tool{Name: "dex_smali", Description: "把 DEX 中的类反汇编成 smali 文本（无需 apktool，快）", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("class", "类名（支持部分匹配，如 SettingsActivity）", true),
		prop("maxLines", "最多输出行数，默认1500", false),
	), Handler: toolDexSmali})
	reg(&Tool{Name: "dex_smali_method", Description: "只反汇编某个方法（更省输出）", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("class", "类名（支持部分匹配）", true),
		prop("method", "方法名（支持部分匹配，如 onCreate）", true),
		prop("maxLines", "最多输出行数，默认600", false),
	), Handler: toolDexSmaliMethod})
}

var labelRe = regexp.MustCompile(":l[0-9a-f]+")

func findClassIndex(df *dexFile, name string) (uint32, string) {
	bestIdx := uint32(0xFFFFFFFF)
	bestName := ""
	bestScore := -(1 << 30)
	for i := uint32(0); i < df.classN; i++ {
		o := df.classOff + i*32
		if int(o+32) > len(df.data) {
			break
		}
		cn := df.typeName(u32le(df.data, int(o)))
		if cn == name {
			return i, cn
		}
		if !strings.Contains(cn, name) {
			continue
		}
		// 打分：非内部类优先、名字越短越优先
		score := 0
		if strings.Contains(cn, "$") {
			score -= 50
		}
		score -= len(cn) / 4
		if score > bestScore {
			bestScore = score
			bestIdx = i
			bestName = cn
		}
	}
	if bestIdx != 0xFFFFFFFF {
		return bestIdx, bestName
	}
	return 0xFFFFFFFF, ""
}

func disasmMethod(df *dexFile, m dexMethod, maxLines int, withOffsets bool) string {
	if m.codeOff == 0 {
		return "(无代码/抽象方法)"
	}
	co := int(m.codeOff)
	if co+16 > len(df.data) {
		return "(code_item 越界)"
	}
	regs := u16le(df.data, co)
	tries := u16le(df.data, co+6)
	insnsCount := u32le(df.data, co+12)
	insns := make([]uint16, 0, insnsCount)
	base := co + 16
	for i := uint32(0); i < insnsCount; i++ {
		off := base + int(i)*2
		if off+2 > len(df.data) {
			break
		}
		insns = append(insns, u16le(df.data, off))
	}

	ctx := &smaliCtx{df: df, registers: int(regs)}

	// 第一遍：收集跳转标签
	labels := map[uint32]bool{}
	pc := 0
	for pc < len(insns) {
		low := int(insns[pc] & 0xFF)
		high := int(insns[pc] >> 8)
		if low == 0x00 && (high == 0x01 || high == 0x02 || high == 0x03) {
			// payload：跳过
			skip := 1
			if high == 0x01 || high == 0x02 {
				if pc+1 < len(insns) {
					size := int(insns[pc+1])
					skip = 2 + 4*size
				}
			} else { // 0x03 fill-array-data
				if pc+3 < len(insns) {
					width := int(insns[pc+1])
					size := int(uint32(insns[pc+2]) | uint32(insns[pc+3])<<16)
					words := (width*size + 1) / 2
					skip = 4 + words
				}
			}
			pc += skip
			continue
		}
		txt, n := ctx.decode(insns, pc)
		for _, l := range labelRe.FindAllString(txt, -1) {
			var v uint32
			fmt.Sscanf(l[2:], "%x", &v)
			labels[v] = true
		}
		if n <= 0 {
			n = 1
		}
		pc += n
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "    .registers %d\n", regs)
	if tries > 0 {
		fmt.Fprintf(&sb, "    # 含 %d 个 try/catch（未展开）\n", tries)
	}
	pc = 0
	lines := 0
	for pc < len(insns) {
		if lines >= maxLines {
			sb.WriteString("    # ...(已截断)\n")
			break
		}
		byteOff := uint32(pc * 2)
		if labels[byteOff] {
			fmt.Fprintf(&sb, "    :l%x\n", byteOff)
			lines++
		}
		low := int(insns[pc] & 0xFF)
		high := int(insns[pc] >> 8)
		if low == 0x00 && (high == 0x01 || high == 0x02) {
			fmt.Fprintf(&sb, "    # payload(switch) @+0x%x\n", byteOff)
			size := 0
			if pc+1 < len(insns) {
				size = int(insns[pc+1])
			}
			pc += 2 + 4*size
			lines++
			continue
		}
		if low == 0x00 && high == 0x03 {
			fmt.Fprintf(&sb, "    # payload(fill-array-data) @+0x%x\n", byteOff)
			width, size := 0, 0
			if pc+3 < len(insns) {
				width = int(insns[pc+1])
				size = int(uint32(insns[pc+2]) | uint32(insns[pc+3])<<16)
			}
			pc += 4 + (width*size+1)/2
			lines++
			continue
		}
		txt, n := ctx.decode(insns, pc)
		if withOffsets {
			fmt.Fprintf(&sb, "    :%x  %s\n", byteOff, strings.TrimSpace(txt))
		} else {
			fmt.Fprintf(&sb, "    %s\n", strings.TrimSpace(txt))
		}
		lines++
		if n <= 0 {
			n = 1
		}
		pc += n
	}
	return sb.String()
}

func buildSmali(df *dexFile, classArg, methodArg string, maxLines int, withOffsets bool) (string, error) {
	ci, cname := findClassIndex(df, classArg)
	if ci == 0xFFFFFFFF {
		return "", fmt.Errorf("未找到类: %s", classArg)
	}
	c, err := df.parseClass(ci)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, ".class %s %s\n", strings.Join(accessFlags(c.flags, "class"), " "), cname)
	if c.superIdx != 0xFFFFFFFF && c.superIdx != 0 {
		fmt.Fprintf(&sb, ".super %s\n", df.typeName(c.superIdx))
	}
	if c.srcIdx != 0xFFFFFFFF && c.srcIdx != 0 {
		fmt.Fprintf(&sb, ".source \"%s\"\n", df.readString(c.srcIdx))
	}
	sb.WriteString("\n")
	for _, f := range c.fields {
		ref := df.fieldRef(f.idx)
		parts := strings.SplitN(ref, "->", 2)
		if len(parts) == 2 {
			fmt.Fprintf(&sb, ".field %s %s\n", strings.Join(accessFlags(f.flags, "field"), " "), parts[1])
		}
	}
	sb.WriteString("\n")
	matched := 0
	for _, m := range c.methods {
		full := df.methodRef(m.idx)
		parts := strings.SplitN(full, "->", 2)
		sig := full
		if len(parts) == 2 {
			sig = parts[1]
		}
		if methodArg != "" && !strings.Contains(sig, methodArg) {
			continue
		}
		matched++
		fmt.Fprintf(&sb, ".method %s %s\n", strings.Join(accessFlags(m.flags, "method"), " "), sig)
		sb.WriteString(disasmMethod(df, m, maxLines, withOffsets))
		sb.WriteString(".end method\n\n")
		if sb.Len() > maxLines*120 {
			sb.WriteString("# ...(输出过大，已截断，可缩小 maxLines 或用 dex_smali_method)\n")
			break
		}
	}
	if matched == 0 {
		return "", fmt.Errorf("该类下未找到匹配方法: %s", methodArg)
	}
	return sb.String(), nil
}

func toolDexSmali(args Args) (string, bool) {
	p := argString(args, "path")
	class := argString(args, "class")
	if p == "" || class == "" {
		return jsonString(map[string]any{"error": "需要 path 与 class"}), true
	}
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	// ★ 2026-10-24：默认 1500 → 300（用户反馈一次吃掉大量上下文 ✗）
	maxLines := argInt(args, "maxLines", 300)
	if maxLines <= 0 || maxLines > 20000 {
		maxLines = 300
	}
	out, err := buildSmali(df, class, "", maxLines, true)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"file": name, "class": class, "smali": out}), false
}

func toolDexSmaliMethod(args Args) (string, bool) {
	p := argString(args, "path")
	class := argString(args, "class")
	method := argString(args, "method")
	if p == "" || class == "" || method == "" {
		return jsonString(map[string]any{"error": "需要 path、class、method"}), true
	}
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	maxLines := argInt(args, "maxLines", 300)   // 同上：600 → 300
	if maxLines <= 0 || maxLines > 20000 {
		maxLines = 300
	}
	out, err := buildSmali(df, class, method, maxLines, true)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"file": name, "class": class, "method": method, "smali": out}), false
}
