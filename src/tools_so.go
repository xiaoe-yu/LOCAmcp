package main

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"time"
	"strconv"
	"strings"
)

// ============================================================================
// SO / ELF 深度逆向工具（借力 Termux 的 llvm-readelf / llvm-objdump，解析其输出）
//
// 为什么这么做：手写 ELF 解析容易在版本差异上翻车 ✗ 而这些 LLVM 工具本身很可靠 ✓
// 代价只是要稳一点地解析它们的文本输出 ✓
// ============================================================================

// ---------- 通用解析辅助 ----------

// soRun 跑一条 llvm 工具命令（自动带上 Termux 库路径 ✓）
func soRun(cmd string) string {
	r := tmRun(cmd, 90)
	return r.Stdout + r.Stderr
}

// soReadelf 拼一条 llvm-readelf 命令
func soReadelf(path, flag string) string {
	return soRun("llvm-readelf " + flag + " " + shq(path) + " 2>&1")
}

// soObjdump 拼一条 llvm-objdump 命令
func soObjdump(path, extra string) string {
	return soRun("llvm-objdump -d " + extra + " " + shq(path) + " 2>&1")
}

// soFindSection 从 readelf -S 输出里取某个段的地址与大小
// 返回 (addr, size, ok)
func soFindSection(path, name string) (uint64, uint64, bool) {
	out := soReadelf(path, "-S")
	for _, ln := range strings.Split(out, "\n") {
		// 形如:  [13] .plt  PROGBITS  000000000002cea0 02cea0 000ba0 00  AX  0  0  16
		if !strings.Contains(ln, " "+name+" ") && !strings.Contains(ln, " "+name+"\t") {
			continue
		}
		f := strings.Fields(ln)
		// 找到段名后，接下来是 TYPE / ADDR / OFF / SIZE
		for i, tok := range f {
			if tok == name && i+3 < len(f) {
				addr, err1 := strconv.ParseUint(f[i+2], 16, 64)
				size, err2 := strconv.ParseUint(f[i+4], 16, 64)
				if err1 == nil && err2 == nil {
					return addr, size, true
				}
			}
		}
	}
	return 0, 0, false
}

// ---------- ① elf_dynamic：依赖 / SONAME / RPATH ----------

func toolElfDynamic(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	out := soReadelf(p, "-d")
	if strings.TrimSpace(out) == "" || strings.Contains(out, "Error") {
		return jsonString(map[string]any{"error": "读取失败（可能不是 ELF 或工具缺失）", "raw": soTrunc(out, 300)}), true
	}
	needed := []string{}
	info := map[string]any{}
	reNeeded := regexp.MustCompile("\\(NEEDED\\)\\s+Shared library: \\[([^\\]]+)\\]")
	reSoname := regexp.MustCompile("\\(SONAME\\)\\s+Library soname: \\[([^\\]]+)\\]")
	reRpath := regexp.MustCompile("\\((RPATH|RUNPATH)\\)\\s+Library (?:rpath|runpath): \\[([^\\]]+)\\]")
	rePair := regexp.MustCompile("\\((\\w+)\\)\\s+(.+)")
	for _, ln := range strings.Split(out, "\n") {
		if m := reNeeded.FindStringSubmatch(ln); m != nil {
			needed = append(needed, m[1])
			continue
		}
		if m := reSoname.FindStringSubmatch(ln); m != nil {
			info["soname"] = m[1]
			continue
		}
		if m := reRpath.FindStringSubmatch(ln); m != nil {
			info[m[1]] = strings.TrimSpace(m[2])
			continue
		}
		if m := rePair.FindStringSubmatch(ln); m != nil {
			tag := m[1]
			val := strings.TrimSpace(m[2])
			switch tag {
			case "INIT", "FINI", "INIT_ARRAY", "FINI_ARRAY", "TEXTREL", "BIND_NOW", "FLAGS", "FLAGS_1":
				if _, exists := info[tag]; !exists {
					info[tag] = val
				}
			}
		}
	}
	res := map[string]any{
		"path":     p,
		"needed":   needed,
		"neededN":  len(needed),
		"isStatic": len(needed) == 0,
	}
	for k, v := range info {
		res[k] = v
	}
	if len(needed) == 0 {
		res["note"] = "没有 DT_NEEDED：说明这是静态链接（Go 编译的二进制常见）或已 strip 掉动态段"
	}
	return jsonString(res), false
}

// ---------- ② elf_imports：导入表（这个 so 调用了谁）----------

func toolElfImports(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	limit := argInt(args, "limit", 300)
	if limit <= 0 || limit > 5000 {
		limit = 300
	}
	filter := argString(args, "filter")
	und := argBool(args, "undefined", true) // 默认只看未定义（导入）

	out := soReadelf(p, "--dyn-syms")
	if strings.TrimSpace(out) == "" {
		return jsonString(map[string]any{"error": "读取失败（可能不是 ELF 或工具缺失）"}), true
	}
	// 形如:  4: 0000000000000000     0 FUNC    GLOBAL DEFAULT   UND memcpy@LIBC
	re := regexp.MustCompile("^\\s*\\d+:\\s+([0-9a-f]+)\\s+(\\d+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s+(\\S+)\\s*(.*)$")
	type imp struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Bind string `json:"bind"`
	}
	var imports, exports []imp
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "Num:") || strings.Contains(ln, "Symbol table") {
			continue
		}
		m := re.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		typ, bind, ndx, name := m[3], m[4], m[6], strings.TrimSpace(m[7])
		if name == "" {
			continue
		}
		if filter != "" && !strings.Contains(name, filter) {
			continue
		}
		it := imp{Name: name, Type: typ, Bind: bind}
		if ndx == "UND" {
			imports = append(imports, it)
		} else {
			exports = append(exports, it)
		}
	}
	sort.Slice(imports, func(i, j int) bool { return imports[i].Name < imports[j].Name })
	sort.Slice(exports, func(i, j int) bool { return exports[i].Name < exports[j].Name })

	impNames := []string{}
	for i, x := range imports {
		if i >= limit {
			break
		}
		impNames = append(impNames, x.Name)
	}
	res := map[string]any{
		"path":        p,
		"importCount": len(imports),
		"exportCount": len(exports),
		"imports":     impNames,
	}
	if !und {
		expNames := []string{}
		for i, x := range exports {
			if i >= limit {
				break
			}
			expNames = append(expNames, x.Name)
		}
		res["exports"] = expNames
	}
	if len(imports) == 0 {
		res["note"] = "没有导入符号：多为静态链接（Go/Rust 静态构建）或该库不依赖外部符号"
	} else {
		res["tip"] = "导入表反映的是「这个 so 调用了哪些外部函数」✗ 是判断功能的最快线索 ✓（如 socket/pthread/dlopen 等）"
	}
	return jsonString(res), false
}

// ---------- ③ elf_relocs：重定位表 ----------

func toolElfRelocs(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	only := strings.ToUpper(argString(args, "type")) // 如 JUMP_SLOT / GLOB_DAT / RELATIVE

	out := soReadelf(p, "-r")
	if strings.TrimSpace(out) == "" {
		return jsonString(map[string]any{"error": "读取失败（可能不是 ELF 或工具缺失）"}), true
	}
	// 形如: 0000000000033350  0000000100000402 R_AARCH64_JUMP_SLOT  0000000000000000 memcpy@LIBC + 0
	re := regexp.MustCompile("^([0-9a-f]{6,})\\s+([0-9a-f]+)\\s+(\\S+)\\s+([0-9a-f]+)\\s+(\\S+)")
	counts := map[string]int{}
	type row struct {
		Offset string `json:"offset"`
		Type   string `json:"type"`
		Symbol string `json:"symbol"`
	}
	var rows []row
	total := 0
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		t := m[3]
		counts[t]++
		total++
		if only != "" && !strings.Contains(t, only) {
			continue
		}
		if len(rows) < limit {
			rows = append(rows, row{Offset: "0x" + m[1], Type: t, Symbol: m[5]})
		}
	}
	type kv struct {
		K string `json:"type"`
		N int    `json:"count"`
	}
	var byType []kv
	for k, v := range counts {
		byType = append(byType, kv{K: k, N: v})
	}
	sort.Slice(byType, func(i, j int) bool { return byType[i].N > byType[j].N })
	return jsonString(map[string]any{
		"path": p, "total": total, "byType": byType,
		"returned": len(rows), "relocs": rows,
		"tip": "JUMP_SLOT = 外部函数调用点（配合 elf_plt 可看到哪个 plt 桩调哪个函数）✓",
	}), false
}

// ---------- ④ elf_plt：PLT 桩 → 目标函数 映射（做 hook 最想要 ✓）----------

func toolElfPlt(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	// 1) 取 JUMP_SLOT 重定位：GOT 地址 → 符号名
	relOut := soReadelf(p, "-r")
	reRel := regexp.MustCompile("^([0-9a-f]{6,})\\s+([0-9a-f]+)\\s+(\\S*JUMP_SLOT\\S*)\\s+([0-9a-f]+)\\s+(\\S+)")
	got2sym := map[uint64]string{}
	for _, ln := range strings.Split(relOut, "\n") {
		m := reRel.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		if a, err := strconv.ParseUint(m[1], 16, 64); err == nil {
			got2sym[a] = m[5]
		}
	}
	if len(got2sym) == 0 {
		return jsonString(map[string]any{
			"path":  p,
			"count": 0,
			"note":  "没有 JUMP_SLOT 重定位：多为静态链接二进制，不存在 PLT 外部调用 ✓",
		}), false
	}

	// 2) 反汇编 .plt，逐桩还原它指向的 GOT 地址
	d := soObjdump(p, "--section=.plt")
	// 形如:   2cea0: b000016f     	adrp	x15, 0x2f0000
	reIns := regexp.MustCompile("^\\s*([0-9a-f]+):\\s+([0-9a-f]{8})\\s+(\\S+)\\s*(.*)$")
	type stub struct {
		Addr  uint64
		Page  uint64 // adrp 得到的页基址
		GotHi uint64 // ldr [x16, #imm] 里的 imm（作为页内偏移）
		GotLo uint64 // add x16, x16, #imm
	}
	var stubs []*stub
	var cur *stub
	for _, ln := range strings.Split(d, "\n") {
		m := reIns.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		addr, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil {
			continue
		}
		op, argsStr := m[3], m[4]
		if op == "adrp" {
			cur = &stub{Addr: addr}
			stubs = append(stubs, cur)
			if i := strings.Index(argsStr, "0x"); i >= 0 {
				if v, e := strconv.ParseUint(strings.Fields(strings.ReplaceAll(argsStr[i:], ",", " "))[0], 0, 64); e == nil {
					cur.Page = v
				}
			}
			continue
		}
		if cur == nil {
			continue
		}
		if op == "ldr" && strings.Contains(argsStr, "#0x") {
			if i := strings.Index(argsStr, "#0x"); i >= 0 {
				tok := strings.Fields(strings.ReplaceAll(argsStr[i+1:], "]", " "))
				if len(tok) > 0 {
					if v, e := strconv.ParseUint(tok[0], 0, 64); e == nil {
						cur.GotHi = v
					}
				}
			}
			continue
		}
		if op == "add" && strings.Contains(argsStr, "#0x") {
			if i := strings.Index(argsStr, "#0x"); i >= 0 {
				tok := strings.Fields(strings.ReplaceAll(argsStr[i+1:], ",", " "))
				if len(tok) > 0 {
					if v, e := strconv.ParseUint(tok[0], 0, 64); e == nil {
						cur.GotLo = v
					}
				}
			}
			continue
		}
	}

	type item struct {
		PltAddr string `json:"plt"`
		GotAddr string `json:"got"`
		Symbol  string `json:"symbol"`
	}
	var items []item
	for _, s := range stubs {
		if s.Page == 0 {
			continue
		}
		got := s.Page
		if s.GotHi != 0 {
			got += s.GotHi
		} else {
			got += s.GotLo
		}
		sym, ok := got2sym[got]
		if !ok {
			continue
		}
		items = append(items, item{
			PltAddr: fmt.Sprintf("0x%x", s.Addr),
			GotAddr: fmt.Sprintf("0x%x", got),
			Symbol:  sym,
		})
		if len(items) >= limit {
			break
		}
	}
	return jsonString(map[string]any{
		"path": p, "count": len(items), "plt": items,
		"tip": "plt=桩地址 got=GOT 地址 symbol=目标函数 ✓ 做 hook 时一般 hook symbol 或改 GOT ✓",
	}), false
}

func init() {
	reg(&Tool{Name: "elf_dynamic", Description: "ELF/SO 依赖信息：NEEDED/SONAME/RPATH/INIT/FINI（判断这个 so 依赖谁）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
	), Handler: toolElfDynamic})

	reg(&Tool{Name: "elf_imports", Description: "ELF/SO 导入表：这个 so 调用了哪些外部函数（判断功能的最快线索）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
		prop("limit", "最多返回，默认300", false),
		prop("filter", "关键字过滤（如 socket）", false),
		prop("undefined", "true=只看导入(默认) false=连导出一起看", false),
	), Handler: toolElfImports})

	reg(&Tool{Name: "elf_relocs", Description: "ELF/SO 重定位表（JUMP_SLOT=外部调用点 / RELATIVE=基址无关地址）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
		prop("type", "只看某类：JUMP_SLOT|GLOB_DAT|RELATIVE", false),
		prop("limit", "最多返回，默认200", false),
	), Handler: toolElfRelocs})

	reg(&Tool{Name: "elf_plt", Description: "PLT 桩 → 目标函数 映射（做 hook 时看哪个桩调哪个函数）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
		prop("limit", "最多返回，默认200", false),
	), Handler: toolElfPlt})
}

// soSectionData 取某个段的原始内容（供 bin_strings 只扫指定段用 ✓）
func soSectionData(path, name string) ([]byte, bool) {
	addr, size, ok := soFindSection(path, name)
	if !ok || size == 0 || size > 64<<20 {
		return nil, false
	}
	// 用 llvm-objcopy 抽段最省事；没有就退回 dd 按文件偏移读
	out := "/data/local/tmp/_sec_" + strconv.FormatInt(time.Now().Unix(), 36) + ".bin"
	defer os.Remove(out)
	r := soRun("llvm-objcopy --dump-section " + shq(name+"="+out) + " " + shq(path) + " 2>&1")
	_ = addr
	if b, err := os.ReadFile(out); err == nil && len(b) > 0 {
		return b, true
	}
	// 退回：用 readelf 找文件偏移再 dd
	_ = r
	offOut := soReadelf(path, "-S")
	for _, ln := range strings.Split(offOut, "\n") {
		if !strings.Contains(ln, " "+name+" ") {
			continue
		}
		f := strings.Fields(ln)
		for i, tok := range f {
			if tok == name && i+4 < len(f) {
				if off, err := strconv.ParseUint(f[i+3], 16, 64); err == nil {
					if b, err2 := soReadAt(path, off, size); err2 == nil {
						return b, true
					}
				}
			}
		}
	}
	return nil, false
}

// soTrunc 截断字符串（避免超长错误信息）
func soTrunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// soReadAt 按文件偏移读一段（section 兜底用 ✓）
func soReadAt(path string, off, size uint64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, size)
	n, err := f.ReadAt(buf, int64(off))
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}
