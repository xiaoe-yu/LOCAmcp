package main

// ============================================================================
// jni_table —— 解 JNI 方法表（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #3 ✓：
//   「JNI_OnLoad → RegisterNatives → {"check","(Ljava/lang/String;)Z"}
//     这张表**没人帮我解** ✗」
// ★ 两种 JNI 注册 ✓：
//   ① **静态注册**：函数名就是 Java_<包>_<类>_<方法> → 符号表里全能看到 ✓✓
//   ② **动态注册**：JNI_OnLoad 里 RegisterNatives 传表 → 静态看不全 ✗ 但能看出它存在 ✓
// ============================================================================

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// JNI 名字转义 ✓：_1→_  _2→;  _3→[
func jniEscape(s string) string {
	s = strings.ReplaceAll(s, "_1", deob("JCeoZvbJ3GxVi/b1UN5Fiq0="))
	s = strings.ReplaceAll(s, "_2", ";")
	s = strings.ReplaceAll(s, "_3", "[")
	return strings.ReplaceAll(s, deob("4VLZiw4A6nsQgjMW3kAdKpI="), "_")
}

func jniNameToJava(sym string) (cls, meth, note string) {
	if !strings.HasPrefix(sym, "Java_") {
		return "", "", ""
	}
	body := strings.TrimPrefix(sym, "Java_")
	parts := strings.Split(body, "_")
	if len(parts) < 2 {
		return jniEscape(body), "", "（只有类名，可能是默认包）"
	}
	methRaw := parts[len(parts)-1]
	cls = jniEscape(strings.Join(parts[:len(parts)-1], "."))
	meth = jniEscape(methRaw)
	return cls, meth, ""
}

func jniGuess(sym string) string {
	c, m, _ := jniNameToJava(sym)
	if m != "" {
		return c + "." + m
	}
	return c
}

func toolJniTable(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（so 文件路径）"}), true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	secs := elfSections(data)
	if len(secs) == 0 {
		return jsonString(map[string]any{"ok": false,
			"error": "不是 ELF 文件（APK 里的 so 请先 apk_unzip ✓）"}), true
	}
	syms := elfQuickSymbols(data)
	var rows []map[string]any
	hasOnLoad := false
	onLoadAddr := ""
	for _, s := range syms {
		if strings.HasPrefix(s.Name, "JNI_OnLoad") {
			hasOnLoad = true
			onLoadAddr = fmt.Sprintf("0x%x", s.Addr)
			continue
		}
		if strings.HasPrefix(s.Name, "Java_") {
			cls, meth, note := jniNameToJava(s.Name)
			m := map[string]any{
				"符号": s.Name, "Java方法": jniGuess(s.Name),
				"地址": fmt.Sprintf("0x%x", s.Addr),
			}
			if cls != "" {
				m["类"] = cls
			}
			if meth != "" {
				m["方法"] = meth
			}
			if note != "" {
				m["note"] = note
			}
			rows = append(rows, m)
		}
	}
	var others []string
	for _, s := range syms {
		if strings.HasPrefix(s.Name, "JNI_") && !strings.HasPrefix(s.Name, "JNI_OnLoad") {
			others = append(others, fmt.Sprintf("%s @0x%x", s.Name, s.Addr))
		}
	}
	sort.Strings(others)
	// ★ 字符串线索 ✓（strip 了符号表没 ✗ 但字符串可能在 ✓✓）
	txt := extractPrintable(data)
	var dynHint []string
	strHasOnLoad := false
	for _, k := range []string{"RegisterNatives", "JNI_OnLoad", "Ljava/lang/String;", "(Ljava/lang/String;)Z", "GetEnv"} {
		if strings.Contains(txt, k) {
			dynHint = append(dynHint, k)
		}
	}
	if strings.Contains(txt, "JNI_OnLoad") {
		strHasOnLoad = true
	}
	realOnLoad := hasOnLoad || strHasOnLoad
	res := map[string]any{
		"ok": true, "文件": path, "so": true,
		"静态注册的JNI方法数": len(rows), "JNI方法": rows,
		"有JNI_OnLoad": realOnLoad,
	}
	if hasOnLoad {
		res["JNI_OnLoad地址"] = onLoadAddr
	}
	if !hasOnLoad && strHasOnLoad {
		res["JNI_OnLoad来源"] = "★ 符号表里没有(strip 了) 但**字符串里有** ✓ 说明确实是 JNI 库 ✓"
	}
	if len(others) > 0 {
		res["其他JNI符号"] = others
	}
	if len(dynHint) > 0 {
		res["发现的线索"] = dynHint
	}
	var tips []string
	if len(rows) > 0 {
		tips = append(tips, fmt.Sprintf("★ 上面 %d 个是**静态注册**的 ✓ 名字就是 Java 方法 ✓ 可直接 elf_disasm 它们的地址 ✓", len(rows)))
	}
	if realOnLoad {
		tips = append(tips, "★ 有 **JNI_OnLoad** → 说明**还有动态注册**的 ✗（RegisterNatives 传表 ✓ 静态看不全 ✗）→ 可以用 elf_disasm(symbol=\"JNI_OnLoad\") 看它调了什么 ✓")
	}
	if len(rows) == 0 && !realOnLoad {
		tips = append(tips, "✗ 既没有 Java_* 也没有 JNI_OnLoad → 这个 so **可能不是 JNI 库** ✓（或者被 strip 得只剩动态符号 ✓）")
	}
	tips = append(tips, "★ 反汇编某个 JNI 方法 → elf_disasm(path, symbol=\"Java_xxx_yyy\") ✓（现在会精确裁剪到函数边界 ✓）")
	res["tip"] = tips
	return jsonString(res), len(rows) == 0 && !realOnLoad
}

func init() {
	reg(&Tool{
		Name:        "jni_table",
		Description: "解 JNI 方法表(静态注册的 Java_* 符号还原成 Java 方法名,标出 JNI_OnLoad 提示动态注册)",
		InputSchema: obj(
			prop("path", "so 文件路径(APK 里的先 apk_unzip 出来)", true),
		),
		Handler: toolJniTable,
	})
}
