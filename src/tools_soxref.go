package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ============================================================================
// so_xref：交叉引用 —— 找"谁引用了这个字符串/这个地址"
//
// 为什么重要：分析一个 so 时最常问的就是
//   「哪个函数用了这个字符串？」「谁访问了这个全局变量？」
// arm64 定位这类目标的固定套路是 ADRP + ADD/LDR 指令对 ✓
//   ① 直接解码 ARM64 机器码（比解析 objdump 文本快几十倍 ✓ 也不用担心输出被截断 ✗）
//   ② 只扫 .text 段 ✓
// ============================================================================

// 取段的文件偏移（readelf -S 里有 addr / off / size）
func soFindSectionFull(path, name string) (addr, off, size uint64, ok bool) {
	out := soReadelf(path, "-S")
	for _, ln := range strings.Split(out, "\n") {
		if !strings.Contains(ln, " "+name+" ") {
			continue
		}
		f := strings.Fields(ln)
		for i, tok := range f {
			if tok == name && i+4 < len(f) {
				a, e1 := strconv.ParseUint(f[i+2], 16, 64)
				o, e2 := strconv.ParseUint(f[i+3], 16, 64)
				s, e3 := strconv.ParseUint(f[i+4], 16, 64)
				if e1 == nil && e2 == nil && e3 == nil {
					return a, o, s, true
				}
			}
		}
	}
	return 0, 0, 0, false
}

// arm64 指令解码：只认 ADR / ADRP / ADD(imm) / LDR(imm) 这几条 ✓
func a64Decode(ins uint32, pc uint64) (kind int, rd, rn int, imm uint64) {
	// kind: 0=无关 1=ADR 2=ADRP 3=ADD(imm) 4=LDR(imm) 5=MOV(MOVZ/MOVN 近似忽略)
	// ADRP: 1 immlo(2) 10000 immhi(19) Rd(5)   mask: 0x9F000000 == 0x90000000
	if ins&0x9F000000 == 0x90000000 {
		immlo := uint64((ins >> 29) & 3)
		immhi := uint64((ins >> 5) & 0x7FFFF)
		val := (immhi << 2) | immlo
		// 21 位有符号 → 扩展到 33 位，再左移 12 得到页基址
		if val&(1<<20) != 0 {
			val -= 1 << 21
		}
		page := (pc &^ 0xFFF) + (val << 12)
		return 2, int(ins & 0x1F), 0, page
	}
	// ADR: 0 immlo(2) 10000 immhi(19) Rd(5)    mask: 0x9F000000 == 0x10000000
	if ins&0x9F000000 == 0x10000000 {
		immlo := uint64((ins >> 29) & 3)
		immhi := uint64((ins >> 5) & 0x7FFFF)
		val := (immhi << 2) | immlo
		if val&(1<<20) != 0 {
			val -= 1 << 21
		}
		return 1, int(ins & 0x1F), 0, pc + val
	}
	// ADD (immediate) 64位: sf=1 op=0 S=0 100010 sh imm12 Rn Rd
	// 0x91000000 mask 0xFF800000
	if ins&0xFF800000 == 0x91000000 {
		imm := uint64((ins >> 10) & 0xFFF)
		if (ins>>22)&1 == 1 {
			imm <<= 12
		}
		return 3, int(ins & 0x1F), int((ins >> 5) & 0x1F), imm
	}
	// LDR (unsigned offset) 64位: 0xF9400000 mask 0xFFC00000
	if ins&0xFFC00000 == 0xF9400000 {
		imm := uint64((ins>>10)&0xFFF) * 8
		return 4, int(ins & 0x1F), int((ins >> 5) & 0x1F), imm
	}
	// LDR (unsigned offset) 32位: 0xB9400000 mask 0xFFC00000
	if ins&0xFFC00000 == 0xB9400000 {
		imm := uint64((ins>>10)&0xFFF) * 4
		return 4, int(ins & 0x1F), int((ins >> 5) & 0x1F), imm
	}
	return 0, 0, 0, 0
}

// soXrefScan 在 .text 里找引用目标地址的指令
func soXrefScan(path string, want uint64, maxHit int) ([]map[string]any, int, bool) {
	addr, off, size, ok := soFindSectionFull(path, ".text")
	if !ok || size == 0 {
		return nil, 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, false
	}
	defer f.Close()
	const chunk uint64 = 1 << 20   // 1MB 一块
	hits := []map[string]any{}
	// 每 31 号寄存器单独记 pending ADRP/ADR 结果
	var pending [32]uint64
	var pendOK [32]bool
	scanned := 0
	for base := uint64(0); base < size; base += chunk {
		n := chunk
		if base+n > size {
			n = size - base
		}
		buf := make([]byte, n)
		if _, err := f.ReadAt(buf, int64(off+base)); err != nil && len(buf) == 0 {
			break
		}
		for i := 0; i+4 <= len(buf); i += 4 {
			pc := addr + base + uint64(i)
			ins := binary.LittleEndian.Uint32(buf[i:])
			kind, rd, rn, imm := a64Decode(ins, pc)
			switch kind {
			case 1, 2: // ADR / ADRP
				pending[rd] = imm
				pendOK[rd] = true
			case 3: // ADD Rd, Rn, #imm
				if pendOK[rn] {
					tgt := pending[rn] + imm
					if tgt == want {
						hits = append(hits, map[string]any{
							"at":   fmt.Sprintf("0x%x", pc),
							"kind": "ADD",
						})
						pendOK[rd] = false
					}
				}
			case 4: // LDR Rt, [Rn, #imm]
				if pendOK[rn] {
					tgt := pending[rn] + imm
					if tgt == want {
						hits = append(hits, map[string]any{
							"at":   fmt.Sprintf("0x%x", pc),
							"kind": "LDR",
						})
					}
				}
			}
			scanned++
			if len(hits) >= maxHit {
				return hits, scanned, true
			}
		}
	}
	return hits, scanned, true
}

// soNearestSym 找 addr 之前最近的导出符号（给交叉引用定位到函数用 ✓）
func soNearestSym(path string, addr uint64) string {
	out := soReadelf(path, "--dyn-syms")
	re := regexp.MustCompile("^\\s*\\d+:\\s+([0-9a-f]+)\\s+\\d+\\s+\\S+\\s+\\S+\\s+\\S+\\s+\\S+\\s*(.*)$")
	bestAddr, bestName := uint64(0), ""
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		a, err := strconv.ParseUint(m[1], 16, 64)
		if err != nil || a == 0 || a > addr {
			continue
		}
		nm := strings.TrimSpace(m[2])
		if nm == "" || strings.Contains(nm, "UND") {
			continue
		}
		if a > bestAddr {
			bestAddr, bestName = a, nm
		}
	}
	if bestName == "" {
		return ""
	}
	return fmt.Sprintf("%s+0x%x", bestName, addr-bestAddr)
}

// ---------- 工具：so_xref ----------

func toolSoXref(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	maxHit := argInt(args, "limit", 50)
	if maxHit <= 0 || maxHit > 500 {
		maxHit = 50
	}
	var want uint64
	var how string

	if s := argString(args, "string"); s != "" {
		// 先在 .rodata 里找这个字符串的地址
		a, _, _, ok := soFindSectionFull(p, ".rodata")
		if !ok {
			return jsonString(map[string]any{"error": "找不到 .rodata 段"}), true
		}
		off, _, sz, _ := soFindSectionFull(p, ".rodata")
		f, err := os.Open(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		defer f.Close()
		buf := make([]byte, sz)
		_, _ = f.ReadAt(buf, int64(off))
		idx := strings.Index(string(buf), s)
		if idx < 0 {
			return jsonString(map[string]any{
				"error": "在 .rodata 里找不到字符串 " + s,
				"tip":   "可以先用 bin_strings 加 section=\".rodata\" 确认字符串存在 ✓",
			}), true
		}
		want = a + uint64(idx)
		how = "string"
	} else if a := argString(args, "addr"); a != "" {
		v, ok := parseAddr(a)
		if !ok {
			return jsonString(map[string]any{"error": "addr 格式不对（示例 0x1234 或 4660）"}), true
		}
		want = v
		how = "addr"
	} else {
		return jsonString(map[string]any{"error": "需要 string=字符串 或 addr=目标地址"}), true
	}

	hits, scanned, ok := soXrefScan(p, want, maxHit)
	// 再补上「数据指针」这一类引用 ✓（很多目标是被指针表引用的，不是被代码引用的）
	if dph := soXrefDataPtrs(p, want); len(dph) > 0 {
		hits = append(hits, dph...)
	}
	if !ok {
		return jsonString(map[string]any{"error": "找不到 .text 段或读取失败"}), true
	}
	// 给每个命中点标注它落在哪个函数附近（有导出符号时 ✓）
	for _, h := range hits {
		if k, _ := h["kind"].(string); k == "ADD" || k == "LDR" || k == "ADR" {
		if at, ok := h["at"].(string); ok {
			if v, err := strconv.ParseUint(strings.TrimPrefix(at, "0x"), 16, 64); err == nil {
				if fn := soNearestSym(p, v); fn != "" {
					h["near"] = fn
				}
			}
		}
	}
	}
	sort.Slice(hits, func(i, j int) bool {
		return fmt.Sprint(hits[i]["at"]) < fmt.Sprint(hits[j]["at"])
	})
	res := map[string]any{
		"path":    p,
		"target":  fmt.Sprintf("0x%x", want),
		"by":      how,
		"hitCount": len(hits),
		"hits":    hits,
		"scanned": scanned,
		"tip":     "hits[].at = 引用发生的位置 ✓ near = 它大致属于哪个导出函数 ✓",
	}
	if v := argString(args, "string"); v != "" {
		res["string"] = v
	}
	return jsonString(res), false
}

// ============================================================================
// il2cpp 相关（诚实版）
//
// 说明：global-metadata.dat 的格式随 Unity 版本变化很大 ✗
//      硬写一个"看起来对"的解析器风险很高 ✗ 容易给出错误结果 ✗（不如不给）
//      所以这里提供两件**可靠**且真正有用的事：
//        ① il2cpp_api  —— 列出 libil2cpp.so 导出的 il2cpp_* 接口 + 地址/RVA
//                         （知道有哪些接口 + 在哪 = 后续用 mem_* 干活的基础 ✓）
//        ② il2cpp_info —— 识别 global-metadata.dat 的版本（魔数/版本号）
//                         并告诉你该用哪个版本的工具去 dump ✓
// ============================================================================

// 常用 il2cpp 接口速查（给出用途，方便 AI/用户接着用 mem_* 干活）
var il2cppCheat = map[string]string{
	"il2cpp_domain_get":            "拿 il2cpp 域（很多接口的入口）",
	"il2cpp_domain_get_assemblies": "枚举所有程序集",
	"il2cpp_assembly_get_image":    "程序集 → 镜像",
	"il2cpp_class_from_name":       "按 命名空间+类名 找类",
	"il2cpp_class_get_methods":     "枚举类的方法（配合 il2cpp_method_get_name）",
	"il2cpp_method_get_name":       "取方法名",
	"il2cpp_method_get_param_count": "取参数个数（区分重载）",
	"il2cpp_class_get_fields":      "枚举字段",
	"il2cpp_field_get_offset":      "取字段偏移（改内存时用）",
	"il2cpp_field_get_name":        "取字段名",
	"il2cpp_string_new":            "新建字符串对象",
	"il2cpp_object_new":            "按类新建对象",
	"il2cpp_runtime_invoke":        "调用方法（改状态最稳的方式）",
	"il2cpp_thread_attach":         "临时线程必须先 attach 才能调 il2cpp",
	"il2cpp_resolve_icall":         "解析内部调用",
}

func toolIl2cppApi(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		p = "/data/app" // 占位
	}
	// 允许直接给 so 路径；也允许给"包名/目录"自动找
	soPath := p
	if !strings.HasSuffix(strings.ToLower(p), ".so") {
		// 自动找 libil2cpp.so
		r := tmRun("find /data/app /storage/emulated/0 /data/local/tmp -name libil2cpp.so -maxdepth 6 2>/dev/null | head -5", 60)
		lines := []string{}
		for _, ln := range strings.Split(r.Stdout, "\n") {
			if s := strings.TrimSpace(ln); s != "" {
				lines = append(lines, s)
			}
		}
		if len(lines) == 0 {
			return jsonString(map[string]any{
				"error": "没找到 libil2cpp.so",
				"tip":   "可以直接把 so 路径传进来：path=/路径/libil2cpp.so ✓",
			}), true
		}
		soPath = lines[0]
	}
	limit := argInt(args, "limit", 400)
	if limit <= 0 || limit > 5000 {
		limit = 400
	}
	// 从导出符号里挑 il2cpp_ 开头的
	out := soReadelf(soPath, "--dyn-syms")
	re := regexp.MustCompile("^\\s*\\d+:\\s+([0-9a-f]+)\\s+(\\d+)\\s+\\S+\\s+\\S+\\s+\\S+\\s+([0-9A-Fa-f]+)\\s+(\\S+)")
	type api struct {
		Name string `json:"name"`
		Addr string `json:"addr"`
		Note string `json:"note,omitempty"`
	}
	var list []api
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		nm := strings.TrimSpace(m[4])
		if !strings.HasPrefix(nm, "il2cpp_") {
			continue
		}
		if len(list) >= limit {
			break
		}
		a := api{Name: nm, Addr: "0x" + strings.TrimLeft(m[1], "0")}
		if a.Addr == "0x" {
			a.Addr = "0x0"
		}
		if note, ok := il2cppCheat[nm]; ok {
			a.Note = note
		}
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return jsonString(map[string]any{
		"path": soPath, "count": len(list), "api": list,
		"tip": "addr 是该接口在 so 内的偏移（RVA）✓ 实际调用地址 = so 加载基址 + RVA ✓ 用 mem_modules 拿基址、mem_read 验证 ✓",
	}), false
}

func toolIl2cppInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path（global-metadata.dat 路径）"}), true
	}
	f, err := os.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	fi, _ := f.Stat()
	var hdr [16]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return jsonString(map[string]any{"error": "读取失败"}), true
	}
	magic := binary.LittleEndian.Uint32(hdr[0:4])
	ver := binary.LittleEndian.Uint32(hdr[4:8])
	res := map[string]any{
		"path":   p,
		"size":   fi.Size(),
		"magic":  fmt.Sprintf("0x%08X", magic),
		"version": ver,
	}
	if magic != 0xFAB11BAF {
		res["error"] = "魔数不对：这看起来不是 global-metadata.dat"
		res["expected"] = "0xFAB11BAF"
		return jsonString(res), true
	}
	res["ok"] = true
	res["versionNote"] = "这是 il2cpp 元数据文件 ✓ 版本号决定用哪个版本的 dump 工具"
	switch {
	case ver >= 31:
		res["tool"] = "建议用 Il2CppDumper（支持 v31）或 Zygisk-Il2CppDumper（设备端直接 dump）"
	case ver >= 27:
		res["tool"] = "建议用 Il2CppDumper v6.x（支持 v27~v29）"
	default:
		res["tool"] = "版本较老，用 Il2CppDumper 对应版本，或设备端 dump 工具"
	}
	res["why"] = "该格式随 Unity 版本大幅变化 ✗ 硬解析风险高 ✗ 所以本工具只做「识别 + 指路」 ✓ 保证结果可靠 ✓"
	res["next"] = "也可以用 il2cpp_api 列出 libil2cpp.so 导出的接口 ✓ 再用 mem_* 在运行时枚举（不依赖元数据解析 ✓）"
	return jsonString(res), false
}

func init() {
	reg(&Tool{Name: "so_xref", Description: "交叉引用：找谁引用了这个字符串/这个地址（ARM64 ADRP+ADD/LDR 扫描）", InputSchema: obj(
		prop("path", "ELF/SO 路径", true),
		prop("string", "要查的字符串（二选一）", false),
		prop("addr", "要查的目标地址 0x...（二选一）", false),
		prop("limit", "最多返回，默认50", false),
	), Handler: toolSoXref})

	reg(&Tool{Name: "il2cpp_api", Description: "列出 libil2cpp.so 导出的 il2cpp_* 接口 + 偏移（RVA）+ 用途说明", InputSchema: obj(
		prop("path", "libil2cpp.so 路径（留空则自动查找）", false),
		prop("limit", "最多返回，默认400", false),
	), Handler: toolIl2cppApi})

	reg(&Tool{Name: "il2cpp_info", Description: "识别 global-metadata.dat 的版本并指路（不硬解析格式，保证结果可靠）", InputSchema: obj(
		prop("path", "global-metadata.dat 路径", true),
	), Handler: toolIl2cppInfo})
}

// soXrefDataPtrs 找"数据指针引用"：.rela.dyn 里 addend == target 的 RELATIVE 重定位
// 现实里很多字符串/函数不是被代码直接引用 ✗ 而是被**指针表**引用 ✓
// （比如 libedit 的终端能力名表 ✓）这类引用在文件里是 0 ✗ 加载时才填 ✗
// 所以只能从重定位表反查 ✓
func soXrefDataPtrs(path string, want uint64) []map[string]any {
	out := soReadelf(path, "-r")
	// 形如: 00000000000326e0  0000000000000403 R_AARCH64_RELATIVE   e158
	re := regexp.MustCompile("^([0-9a-f]{6,})\\s+([0-9a-f]+)\\s+(\\S*RELATIVE\\S*)\\s+([0-9a-f]+)")
	var hits []map[string]any
	for _, ln := range strings.Split(out, "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(ln))
		if m == nil {
			continue
		}
		add, err := strconv.ParseUint(m[4], 16, 64)
		if err != nil || add != want {
			continue
		}
		hits = append(hits, map[string]any{
			"at":   "0x" + strings.TrimLeft(m[1], "0"),
			"kind": "DATA_POINTER",
			"note": "这里存放了一个指向目标的指针（加载时由 RELATIVE 重定位填入）",
		})
	}
	return hits
}
