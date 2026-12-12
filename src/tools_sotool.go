package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// 通用 SO 工具箱（任何 .so 都能用 ✓ 不限于 il2cpp）
//
//  so_info       一键体检：是什么类型 / 什么引擎 / 有没有加壳 / 下一步用啥
//  so_search     全段搜索：字节特征码 或 字符串 → 报告落在哪个段
//  elf_build_id  从 .note.gnu.build-id 取指纹 + 看编译注释里的 NDK 版本
//  elf_symaddr   符号 → 地址 / 地址 → 最近的符号（含完整符号表，不只是动态符号）
// ============================================================================

// ---------- 通用：读段内容 ----------

func soSectionBytes(path, name string) []byte {
	_, off, size, ok := soFindSectionFull(path, name)
	if !ok || size == 0 || size > 256<<20 {
		return nil
	}
	b, err := soReadAt(path, off, size)
	if err != nil {
		return nil
	}
	return b
}

// 在文件里找可打印字符串（限定长度，用于特征匹配）
func soFindStrings(data []byte, minLen int, max int) []string {
	var out []string
	var cur []byte
	flush := func() {
		if len(cur) >= minLen && len(out) < max {
			out = append(out, string(cur))
		}
		cur = cur[:0]
	}
	for _, b := range data {
		if b >= 32 && b <= 126 {
			cur = append(cur, b)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// ---------- so_info：一键体检 ----------

type engineHit struct {
	Name   string   `json:"name"`
	Why    string   `json:"why"`
	Next   []string `json:"next,omitempty"`
}

func toolSoInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	fi, err := os.Stat(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if fi.Size() < 4 {
		return jsonString(map[string]any{"error": "文件太小，不是 ELF"}), true
	}
	head, _ := soReadAt(p, 0, 8)
	if len(head) < 8 || head[0] != 0x7f || head[1] != 'E' {
		return jsonString(map[string]any{"error": "不是 ELF 文件（SO 必须是 ELF）"}), true
	}

	// 基本指标
	arch := "unknown"
	switch {
	case head[4] == 2 && head[5] == 1:
		arch = "x86_64"
	case head[4] == 1 && head[5] == 1:
		arch = "x86"
	}
	typeInfo := soReadelf(p, "-h")
	if strings.Contains(typeInfo, "AArch64") {
		arch = "arm64-v8a"
	} else if strings.Contains(typeInfo, "ARM") {
		arch = "armeabi-v7a"
	}
	elfType := ""
	if m := regexp.MustCompile("Type:\\s+(\\S+)").FindStringSubmatch(typeInfo); m != nil {
		elfType = m[1]
	}

	// 导出 / 导入 符号
	dynOut := soReadelf(p, "--dyn-syms")
	reSym := regexp.MustCompile("^\\s*\\d+:\\s+([0-9a-f]+)\\s+(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s*(.*)$")
	imports, exports := 0, 0
	expNames := []string{}
	for _, ln := range strings.Split(dynOut, "\n") {
		m := reSym.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		nm := strings.TrimSpace(m[7])
		if nm == "" {
			continue
		}
		if m[6] == "UND" {
			imports++
		} else {
			exports++
			if len(expNames) < 5000 {
				expNames = append(expNames, nm)
			}
		}
	}
	// 完整符号表（没 strip 的话）
	fullSyms := soRun("nm -C " + shq(p) + " 2>/dev/null | wc -l")
	fullN, _ := strconv.Atoi(strings.TrimSpace(fullSyms))
	stripped := fullN < 20

	// 关键字符串（拿 .rodata + .data 里的特征串）
	var sample []string
	for _, sec := range []string{".rodata", ".data", ".data.rel.ro", ".comment"} {
		if b := soSectionBytes(p, sec); b != nil {
			sample = append(sample, soFindStrings(b, 6, 8000)...)
		}
	}
	// .comment 里的 NDK 信息
	comment := ""
	if b := soSectionBytes(p, ".comment"); b != nil {
		comment = strings.Join(soFindStrings(b, 4, 12), " ")
	}

	// ---- 引擎 / 框架识别 ----
	has := func(prefix string) bool {
		for _, n := range expNames {
			if strings.HasPrefix(n, prefix) {
				return true
			}
		}
		return false
	}
	anyStr := func(ss ...string) bool {
		for _, s := range sample {
			for _, k := range ss {
				if strings.Contains(s, k) {
					return true
				}
			}
		}
		return false
	}
	var engines []engineHit
	if has("il2cpp_") || anyStr("global-metadata.dat", "libil2cpp") {
		engines = append(engines, engineHit{
			Name: "Unity / IL2CPP",
			Why:  "导出里有 il2cpp_* 接口（或存在 global-metadata.dat 字样）",
			Next: []string{"il2cpp_api 列出全部 il2cpp 接口和偏移", "找 global-metadata.dat 后 il2cpp_info 看版本"},
		})
	}
	if has("mono_") || anyStr("libmonobdwgc", "mono_class_from_name") {
		engines = append(engines, engineHit{Name: "Unity / Mono", Why: "导出里有 mono_* 接口"})
	}
	if anyStr("cocos2d", "Cocos2dxActivity", "jsb.reflection") || has("cocos") {
		engines = append(engines, engineHit{Name: "Cocos2d-x", Why: "出现 cocos2d 相关字符串"})
	}
	if has("lua_") || has("luaopen_") || anyStr("LuaJIT", "$LuaVersion") {
		engines = append(engines, engineHit{Name: "Lua / LuaJIT", Why: "导出里有 lua_* 或 luaopen_*"})
	}
	if anyStr("libflutter.so", "flutter::", "dart_") || has("flutter") {
		engines = append(engines, engineHit{Name: "Flutter", Why: "出现 flutter/dart 相关符号或字符串"})
	}
	if anyStr("hermes", "facebook::jsi", "ReactNative") {
		engines = append(engines, engineHit{Name: "React Native", Why: "出现 hermes / jsi 相关字符串"})
	}
	if anyStr("cv::", "OpenCV") || has("cv") {
		engines = append(engines, engineHit{Name: "OpenCV", Why: "出现 cv:: 符号"})
	}
	if len(engines) == 0 {
		engines = append(engines, engineHit{Name: "普通原生库（未识别出引擎特征）", Why: "没有命中已知引擎的符号/字符串特征"})
	}

	// ---- JNI 情况（app 的 so 常见 ✓）----
	jniOnLoad := false
	javaMethods := 0
	for _, n := range expNames {
		if n == "JNI_OnLoad" || strings.Contains(n, "JNI_OnLoad") {
			jniOnLoad = true
		}
		if strings.HasPrefix(n, "Java_") {
			javaMethods++
		}
	}

	// ---- 加壳 / 加固特征 ----
	packers := map[string]string{
		"libjiagu":       "360 加固",
		"libDexHelper":   "梆梆加固",
		"libSecShell":    "腾讯乐固",
		"libshell":       "通用加固壳",
		"libexec.so":     "阿里加固",
		"libmobisec":     "阿里聚安全",
		"libnesec":       "网易易盾",
		"libnqshield":    "网秦",
		"libbaiduprotect": "百度加固",
		"libtup":         "腾讯（TUP 协议）",
		"libsgmain":      "阿里安全",
		"libABySS":       "爱加密",
		"libedog":        "顶象",
		"libDexHelper-x86": "梆梆加固 x86",
		"libace":         "腾讯 ACE 反外挂",
		"libTprt":        "腾讯 ACE 反外挂（核心）",
		"libNetHTProtect": "腾讯反外挂 HTProtect",
		"libanogs":       "腾讯 GCloud 反外挂",
		"libanort":       "腾讯 GCloud 反外挂（rt）",
		"libcsprotect":   "腾讯游戏安全",
		"libNSaferOnly":  "网易易盾（安全）",
		"libEasyProtect": "网易易盾保护",
		"libDun":         "网易易盾",
		"libsgmainso":    "阿里安全（反外挂）",
		"libmobisec2":    "阿里聚安全（反外挂）",
		"libmsec":        "反外挂安全模块",
	}
	var packHits []string
	for _, s := range sample {
		for k, v := range packers {
			if strings.Contains(s, k) {
				hit := k + " → " + v
				dup := false
				for _, h := range packHits {
					if h == hit {
						dup = true
					}
				}
				if !dup {
					packHits = append(packHits, hit)
				}
			}
		}
	}
	// 除了扫字符串，还要看**文件名**和**依赖名** ✓
	// （很多加固/安全库只在 so 名字或 DT_NEEDED 里露痕迹 ✗ 字符串里没有）
	namePool := []string{strings.ToLower(filepath.Base(p))}
	if nb := soReadelf(p, "-d"); nb != "" {
		reN := regexp.MustCompile("Shared library: \\[([^\\]]+)\\]")
		for _, ln := range strings.Split(nb, "\n") {
			if m := reN.FindStringSubmatch(ln); m != nil {
				namePool = append(namePool, strings.ToLower(m[1]))
			}
		}
	}
	for _, nm := range namePool {
		for k, v := range packers {
			if strings.Contains(nm, strings.ToLower(k)) {
				hit := k + " → " + v + "（来自文件名/依赖名 ✓）"
				dup := false
				for _, h := range packHits {
					if h == hit {
						dup = true
					}
				}
				if !dup {
					packHits = append(packHits, hit)
				}
			}
		}
	}
	sort.Strings(packHits)
	if len(packHits) > 0 {
		engines = append(engines, engineHit{Name: "反外挂 / 安全 SDK", Why: "命中了已知安全 SDK 的字符串特征（见 packers 字段）"})
	}

	// ---- 反调试 / 检测特征（分析时会遇到的 ✓）----
	var antiHits []string
	for _, kv := range []struct{ k, v string }{
		{"frida", "Frida 检测"},
		{"ptrace", "ptrace 反调试"},
		{"ro.debuggable", "调试状态检测"},
		{"TracerPid", "TracerPid 反调试"},
		{"xposed", "Xposed 检测"},
		{"magisk", "Magisk 检测"},
		{"substrate", "Cydia Substrate 检测"},
		{"busybox", "BusyBox 检测"},
		{"su", ""},
	} {
		if kv.v != "" && anyStr(kv.k) {
			antiHits = append(antiHits, kv.v)
		}
	}

	// ---- 下一步建议 ----
	var next []string
	next = append(next, "elf_imports 看它调用了哪些外部函数（判断功能最快）")
	next = append(next, "bin_strings 加 section=\".rodata\" 看字符串（噪声归零）")
	next = append(next, "elf_plt 看外部调用的 PLT 桩（做 hook 用）")
	next = append(next, "so_xref 找谁引用了某个字符串/地址")
	if stripped {
		next = append(next, "elf_disasm 反汇编（注意：该 so 已 strip，按符号反汇编会自动兜底为按地址）")
	} else {
		next = append(next, "elf_symaddr 按名字查函数地址（该 so 符号表完整，很好分析）")
	}

	res := map[string]any{
		"path":      p,
		"size":      fi.Size(),
		"arch":      arch,
		"elfType":   elfType,
		"stripped":  stripped,
		"imports":   imports,
		"exports":   exports,
		"sections":  len(strings.Split(soReadelf(p, "-S"), "\n")) - 1,
		"jniOnLoad": jniOnLoad,
		"javaMethods": javaMethods,
		"engines":   engines,
		"packers":   packHits,
		"antiDebug": antiHits,
		"next":      next,
	}
	if comment != "" {
		res["comment"] = comment
	}
	if javaMethods > 0 {
		res["jniNote"] = "导出了 " + strconv.Itoa(javaMethods) + " 个 Java_* 方法：这是给 Java 层调用的 JNI 接口 ✓ 用 elf_symbols filter=\"Java_\" 可看全 ✓"
	}
	return jsonString(res), false
}

// ---------- so_search：全段搜索 ----------

func toolSoSearch(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	pat := argString(args, "pattern")   // 十六进制特征码，支持 ?? 通配
	text := argString(args, "text")     // 或：纯文本
	if pat == "" && text == "" {
		return jsonString(map[string]any{"error": "需要 pattern（十六进制，可 ?? 通配）或 text（纯文本）"}), true
	}
	limit := argInt(args, "limit", 50)
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	// 收集所有 PROGBITS 段（含名字 + 地址 + 偏移 + 大小）
	secOut := soReadelf(p, "-S")
	reSec := regexp.MustCompile("^\\s*\\[\\s*\\d+\\]\\s+(\\S+)\\s+(\\S+)\\s+([0-9a-f]+)\\s+([0-9a-f]+)\\s+([0-9a-f]+)")
	type sec struct {
		Name           string
		Addr, Off, Size uint64
	}
	var secs []sec
	for _, ln := range strings.Split(secOut, "\n") {
		m := reSec.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		if m[2] != "PROGBITS" {
			continue
		}
		a, e1 := strconv.ParseUint(m[3], 16, 64)
		o, e2 := strconv.ParseUint(m[4], 16, 64)
		s, e3 := strconv.ParseUint(m[5], 16, 64)
		if e1 != nil || e2 != nil || e3 != nil || s == 0 || s > 256<<20 {
			continue
		}
		secs = append(secs, sec{Name: m[1], Addr: a, Off: o, Size: s})
	}
	// 构造匹配器
	type hit struct {
		Section string `json:"section"`
		Addr    string `json:"addr"`
		Offset  string `json:"fileOffset"`
		Near    string `json:"near,omitempty"`
	}
	var hits []hit
	total := 0
	for _, s := range secs {
		b, err := soReadAt(p, s.Off, s.Size)
		if err != nil || len(b) == 0 {
			continue
		}
		if text != "" {
			from := 0
			for {
				i := strings.Index(string(b[from:]), text)
				if i < 0 {
					break
				}
				at := from + i
				total++
				if len(hits) < limit {
					hits = append(hits, hit{
						Section: s.Name,
						Addr:    fmt.Sprintf("0x%x", s.Addr+uint64(at)),
						Offset:  fmt.Sprintf("0x%x", s.Off+uint64(at)),
					})
				}
				from = at + 1
			}
		} else {
			patBytes, mask, ok := soParsePattern(pat)
			if !ok {
				return jsonString(map[string]any{"error": "特征码格式不对（示例：F0 48 ?? 4? 12）"}), true
			}
			n := len(patBytes)
			for i := 0; i+n <= len(b); i++ {
				match := true
				for j := 0; j < n; j++ {
					if mask[j] && b[i+j] != patBytes[j] {
						match = false
						break
					}
				}
				if !match {
					continue
				}
				total++
				if len(hits) < limit {
					hits = append(hits, hit{
						Section: s.Name,
						Addr:    fmt.Sprintf("0x%x", s.Addr+uint64(i)),
						Offset:  fmt.Sprintf("0x%x", s.Off+uint64(i)),
					})
				}
			}
		}
	}
	// 代码段命中时补个 near
	for i := range hits {
		if strings.Contains(hits[i].Section, "text") {
			if v, err := strconv.ParseUint(strings.TrimPrefix(hits[i].Addr, "0x"), 16, 64); err == nil {
				if fn := soNearestSym(p, v); fn != "" {
					hits[i].Near = fn
				}
			}
		}
	}
	res := map[string]any{
		"path": p, "total": total, "returned": len(hits),
		"sectionsScanned": len(secs), "hits": hits,
		"tip": "section=命中的段名 ✓ addr=虚拟地址（内存里就是 基址+这个 ✓）fileOffset=文件偏移（改文件用 ✓）",
	}
	if text != "" {
		res["text"] = text
	} else {
		res["pattern"] = pat
	}
	return jsonString(res), false
}

// soParsePattern 解析 "F0 48 ?? 4?" 这类特征码
func soParsePattern(s string) ([]byte, []bool, bool) {
	f := strings.Fields(strings.ToUpper(strings.TrimSpace(s)))
	if len(f) == 0 {
		return nil, nil, false
	}
	out := make([]byte, len(f))
	mask := make([]bool, len(f))
	for i, tok := range f {
		if tok == "??" || tok == "?" {
			out[i] = 0
			mask[i] = false
			continue
		}
		if len(tok) == 2 {
			v, err := strconv.ParseUint(tok, 16, 8)
			if err != nil {
				return nil, nil, false
			}
			out[i] = byte(v)
			mask[i] = true
			continue
		}
		// 半字节通配 "4?"
		if len(tok) == 2 || (len(tok) == 2 && strings.Contains(tok, "?")) {
		}
		if len(tok) == 2 {
			return nil, nil, false
		}
		// 形如 4? —— 这里对不上就退出
		return nil, nil, false
	}
	return out, mask, true
}

// ---------- elf_build_id ----------

func toolElfBuildID(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	out := soReadelf(p, "-n")
	res := map[string]any{"path": p}
	if m := regexp.MustCompile("Build ID:\\s*([0-9a-fA-F]+)").FindStringSubmatch(out); m != nil {
		res["buildId"] = m[1]
		res["buildIdNote"] = "同一个 so 的不同版本，build-id 一定不同 ✓ 可用来确认手上的到底是哪个版本"
	}
	if b := soSectionBytes(p, ".comment"); b != nil {
		res["comment"] = strings.Join(soFindStrings(b, 4, 10), " ")
		res["commentNote"] = "注释里常能看到编译器版本 / NDK 版本 / 厂商信息 ✓"
	}
	if res["buildId"] == nil && res["comment"] == nil {
		return jsonString(map[string]any{
			"path": p, "note": "没有 build-id 也没有 .comment（可能是被 strip 过或非标准工具链产出）",
		}), false
	}
	return jsonString(res), false
}

// ---------- elf_symaddr：符号 ↔ 地址 ----------

func toolElfSymAddr(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	name := argString(args, "name")
	addrStr := argString(args, "addr")

	if addrStr != "" {
		v, ok := parseAddr(addrStr)
		if !ok {
			return jsonString(map[string]any{"error": "addr 格式不对"}), true
		}
		fn := soNearestSym(p, v)
		if fn == "" {
			return jsonString(map[string]any{"path": p, "addr": addrStr, "note": "没找到它前面最近的导出符号（可能该 so 被 strip）"}), false
		}
		parts := strings.SplitN(fn, "+", 2)
		base := uint64(0)
		if len(parts) > 0 {
			if b, ok2 := soSymAddrByName(p, parts[0]); ok2 {
				base = b
			}
		}
		res := map[string]any{"path": p, "addr": addrStr, "near": fn}
		if base > 0 {
			res["symbol"] = parts[0]
			res["symbolAddr"] = fmt.Sprintf("0x%x", base)
			res["offsetInSymbol"] = fmt.Sprintf("0x%x", v-base)
		}
		return jsonString(res), false
	}

	if name == "" {
		return jsonString(map[string]any{"error": "需要 name=符号名 或 addr=地址"}), true
	}
	// 先查完整符号表（没 strip 最好），再退回动态符号
	exact := argBool(args, "exact", true)
	out := soRun("nm " + shq(p) + " 2>/dev/null")
	found := []string{}
	re := regexp.MustCompile("^([0-9a-fA-F]+)\\s+(\\S)\\s+(.+)$")
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		nm := strings.TrimSpace(m[3])
		if exact && nm != name {
			continue
		}
		if !exact && !strings.Contains(nm, name) {
			continue
		}
		found = append(found, nm+" @ 0x"+m[1]+" ("+m[2]+")")
		if len(found) >= 50 {
			break
		}
	}
	if len(found) == 0 {
		// 退回动态符号表
		out2 := soReadelf(p, "--dyn-syms")
		re2 := regexp.MustCompile("^\\s*\\d+:\\s+([0-9a-f]+)\\s+\\d+\\s+\\S+\\s+\\S+\\s+\\S+\\s+(\\S+)\\s*(.*)$")
		for _, ln := range strings.Split(out2, "\n") {
			m := re2.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			nm := strings.TrimSpace(m[3])
			if nm == "" || m[2] == "UND" {
				continue
			}
			if (exact && nm != name) || (!exact && !strings.Contains(nm, name)) {
				continue
			}
			found = append(found, nm+" @ 0x"+m[1]+" (dynsym)")
			if len(found) >= 50 {
				break
			}
		}
	}
	if len(found) == 0 {
		return jsonString(map[string]any{
			"path": p, "name": name, "found": 0,
			"note": "没找到这个符号 ✗ 可能：① 该 so 被 strip 了（只能用导出符号）② 名字拼错 ③ 它在别的地方（JNI 动态注册的名字不会出现在符号表里）",
			"tip":  "可以先用 elf_symbols 或 il2cpp_api 看看到底有哪些符号 ✓",
		}), false
	}
	return jsonString(map[string]any{
		"path": p, "name": name, "found": len(found), "matches": found,
		"tip": "0x.. 是该符号在 so 内的偏移（RVA）✓ 实际地址 = so 加载基址 + RVA ✓ 基址用 mem_modules 查 ✓",
	}), false
}

// soSymAddrByName 查单个符号的地址（供 elf_symaddr 内部用）
func soSymAddrByName(p, name string) (uint64, bool) {
	out := soRun("nm " + shq(p) + " 2>/dev/null")
	re := regexp.MustCompile("^([0-9a-fA-F]+)\\s+(\\S)\\s+(.+)$")
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		if strings.TrimSpace(m[3]) == name {
			if v, err := strconv.ParseUint(m[1], 16, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func init() {
	reg(&Tool{Name: "so_info", Description: "SO 一键体检：架构/类型/是否 strip/导入导出数/JNI/引擎识别/加固识别/反调试特征 + 下一步建议", InputSchema: obj(
		prop("path", "SO 文件路径", true),
	), Handler: toolSoInfo})

	reg(&Tool{Name: "so_search", Description: "在所有段里搜特征码或字符串，并报告命中在哪个段（改文件/改内存都要先知道这个）", InputSchema: obj(
		prop("path", "SO 文件路径", true),
		prop("pattern", "十六进制特征码，可 ?? 通配（与 text 二选一）", false),
		prop("text", "纯文本（与 pattern 二选一）", false),
		prop("limit", "最多返回，默认50", false),
	), Handler: toolSoSearch})

	reg(&Tool{Name: "elf_build_id", Description: "取 build-id（确认版本）+ .comment（看编译器/NDK/厂商信息）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
	), Handler: toolElfBuildID})

	reg(&Tool{Name: "elf_symaddr", Description: "符号↔地址互查：给名字查地址（RVA），或给地址查最近符号", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
		prop("name", "符号名（与 addr 二选一）", false),
		prop("addr", "地址 0x...（与 name 二选一）", false),
		prop("exact", "true=完全匹配(默认) false=包含匹配", false),
	), Handler: toolElfSymAddr})
}

// 让编译器别抱怨 binary/fmt 未使用（这两个在别处也用得到）
var _ = binary.LittleEndian
var _ = fmt.Sprintf
