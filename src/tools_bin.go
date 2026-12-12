package main

import (
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "elf_info", Description: "解析 ELF 文件（架构/类型/入口/段/依赖库/符号）", InputSchema: obj(
		prop("path", "ELF 文件路径", true),
		prop("symbols", "是否列出符号，默认 false", false),
	), Handler: toolElfInfo})
	reg(&Tool{Name: "bin_info", Description: "识别文件类型(ELF/sh/zip/dex/apk…)并计算熵值(判断是否加密/加壳)", InputSchema: obj(
		prop("path", "文件路径", true),
	), Handler: toolBinInfo})
	reg(&Tool{Name: "bin_strings", Description: "提取文件中的可打印字符串", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("minLen", "最小长度，默认 4", false),
		prop("limit", "最多返回条数，默认 300", false),
		prop("raw", "true=保留全部噪声（默认自动过滤机器码噪声）", false),
		prop("section", "只扫某个段（如 .rodata）——噪声归零，强烈推荐", false),
	), Handler: toolBinStrings})
	reg(&Tool{Name: "bin_hex", Description: "十六进制查看文件内容", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("offset", "起始偏移（十进制或0x十六进制）", false),
		prop("length", "读取长度，默认 256，上限 65536", false),
	), Handler: toolBinHex})
	reg(&Tool{Name: "bin_patch", Description: "修改文件指定偏移的字节（十六进制）", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("offset", "偏移", true),
		prop("data", "十六进制字节串", true),
	), Handler: toolBinPatch})
	reg(&Tool{Name: "bin_decode", Description: "常见解码：base64|hex|url|rot13|xor（可对文本或文件）", InputSchema: obj(
		prop("mode", "base64|hex|url|rot13|xor", true),
		prop("data", "要解码的文本（与 path 二选一）", false),
		prop("path", "要解码的文件路径（与 data 二选一）", false),
		prop("key", "xor 的密钥（十进制/0x十六进制/字符串）", false),
	), Handler: toolBinDecode})
	reg(&Tool{Name: "bin_xor_brute", Description: "单字节 XOR 暴力破解（返回最可能的密钥与明文预览）", InputSchema: obj(
		prop("path", "文件路径（与 data 二选一）", false),
		prop("data", "十六进制字节串（与 path 二选一）", false),
	), Handler: toolXorBrute})
	reg(&Tool{Name: "bin_exec", Description: "给 ELF/脚本加执行权限并运行，返回输出", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("args", "命令行参数（空格分隔）", false),
		prop("timeout", "超时秒数，默认 30", false),
	), Handler: toolBinExec})
}

func fileMagic(p string) (string, []byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	head := make([]byte, 16)
	n, _ := f.Read(head)
	head = head[:n]
	desc := "unknown"
	switch {
	case n >= 4 && string(head[:4]) == "\x7fELF":
		desc = "ELF 可执行/共享库"
	case n >= 2 && string(head[:2]) == "#!":
		desc = "Shell/脚本 (shebang)"
	case n >= 2 && string(head[:2]) == "PK":
		desc = "ZIP/APK/JAR"
	case n >= 4 && string(head[:4]) == "dex\n":
		desc = "Dalvik DEX"
	case n >= 4 && string(head[:4]) == deob("C/YWM4ZcWYIpRtoJDh4DFB1JI54="):
		desc = "DEX(可能)"
	}
	return desc, head, nil
}

func entropyOf(p string, maxLen int64) float64 {
	f, err := os.Open(p)
	if err != nil {
		return -1
	}
	defer f.Close()
	buf := make([]byte, maxLen)
	n, _ := f.Read(buf)
	buf = buf[:n]
	if n == 0 {
		return -1
	}
	var counts [256]int
	for _, b := range buf {
		counts[b]++
	}
	var e float64
	total := float64(n)
	for _, c := range counts {
		if c == 0 {
			continue
		}
		pr := float64(c) / total
		e -= pr * math.Log2(pr)
	}
	return e
}

func toolElfInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	f, err := elf.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": "不是有效的 ELF: " + err.Error()}), true
	}
	defer f.Close()

	libs, _ := f.DynString(elf.DT_NEEDED)
	interp, _ := f.DynString(elf.DT_SONAME)

	secs := []string{}
	for _, s := range f.Sections {
		secs = append(secs, fmt.Sprintf("%-18s addr=0x%x size=%d", s.Name, s.Addr, s.Size))
	}

	out := map[string]any{
		"path":        p,
		"class":       f.Class.String(),
		"machine":     f.Machine.String(),
		"type":        f.Type.String(),
		"entry":       fmt.Sprintf("0x%x", f.Entry),
		"neededLibs":  libs,
		"soname":      interp,
		"sections":    secs,
	}

	if argBool(args, "symbols", false) {
		syms, _ := f.ImportedSymbols()
		lim := 200
		if len(syms) < lim {
			lim = len(syms)
		}
		out["importedSymbols"] = syms[:lim]
	}
	return jsonString(out), false
}

func toolBinInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	fi, err := os.Stat(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	desc, head, _ := fileMagic(p)
	ent := entropyOf(p, 1<<20)
	verdict := "熵正常（未见加壳/压缩迹象）"
	if ent >= 7.5 {
		verdict = "高度疑似加密/压缩/加壳（熵接近8）"
	} else if ent >= 6.5 {
		verdict = "可能含压缩/加密段（编译型二进制属正常现象）"
	}
	return jsonString(map[string]any{
		"path":    p,
		"size":    fi.Size(),
		"type":    desc,
		"magic":   hex.EncodeToString(head),
		"entropy": fmt.Sprintf("%.4f", ent),
		"verdict": verdict,
	}), false
}

// looksLikeString 判断"像不像真正的字符串"：
//  ① 可打印字符占比 ≥95%
//  ② 字母数字占比 ≥55%
//  ③ 至少有一段连续的纯字母 ≥4（real strings 一定有：linker、system、Content…）
//     —— 这一条专门干掉机器码噪声，比如 "H(NBh(N"、"he8eh$8_@"、"jij8hih8"
//        它们字母数字交替出现，永远凑不出 4 个连续字母
func looksLikeString(s string) bool {
	if s == "" {
		return false
	}
	n, good, alnum, run, best := 0, 0, 0, 0, 0
	for _, r := range s {
		n++
		if r >= 32 && r <= 126 {
			good++
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				run++
				if run > best {
					best = run
				}
			} else {
				run = 0
			}
		} else {
			run = 0
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			alnum++
		}
	}
	if n == 0 {
		return false
	}
	if good*100/n < 95 {
		return false
	}
	if alnum*100/n < 55 {
		return false
	}
	if best < 4 {
		return false
	}
	return true
}

func toolBinStrings(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	minLen := argInt(args, "minLen", 4)
	limit := argInt(args, "limit", 300)
	rawMode := argBool(args, "raw", false)   // raw=true 时不过滤噪声
	enc := strings.ToLower(argString(args, "encoding"))
	if enc == "" {
		enc = "ascii"
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if sec := argString(args, "section"); sec != "" {
		if d2, ok := soSectionData(p, sec); ok {
			data = d2
		} else {
			return jsonString(map[string]any{"error": "找不到段 " + sec}), true
		}
	}
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	out := []string{}
	seen := map[string]bool{}
	// ★ 2026-10-24：加了截断标记（用户反馈：被截断时没有任何提示 ✗
	//   AI 会把"前 300 条"当成"全部" ✗）
	truncated := false
	add := func(s string) {
		if !rawMode && !looksLikeString(s) { return }   // 过滤二进制噪声
		if len(out) >= limit {
			truncated = true
			return
		}
		if s == "" {
			return
		}
		if len([]rune(s)) < minLen || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	if enc == "ascii" || enc == "both" {
		var cur []byte
		flush := func() {
			if len(cur) >= minLen {
				add(string(cur))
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
	}
	if enc == "utf16le" || enc == "both" {
		scanUTF16Strings(data, true, minLen, add)
	}
	if enc == "utf16be" || enc == "both" {
		scanUTF16Strings(data, false, minLen, add)
	}
	res := map[string]any{"path": p, "encoding": enc, "count": len(out), "strings": out}
	res["truncated"] = truncated
	if truncated {
		res["note"] = "已截断：只返回前 " + strconv.Itoa(limit) + " 条（文件里还有更多）。调大 limit，或用 min_len / section / enc 缩小范围"
	}
	return jsonString(res), false
}

func scanUTF16Strings(data []byte, le bool, minLen int, add func(string)) {
	var runes []rune
	flush := func() {
		if len(runes) >= minLen {
			add(string(runes))
		}
		runes = runes[:0]
	}
	for i := 0; i+1 < len(data); i += 2 {
		var u uint16
		if le {
			u = uint16(data[i]) | uint16(data[i+1])<<8
		} else {
			u = uint16(data[i])<<8 | uint16(data[i+1])
		}
		if u == 0 {
			flush()
			continue
		}
		r := rune(u)
		if r >= 32 || r > 127 {
			runes = append(runes, r)
		} else {
			flush()
		}
	}
	flush()
}

func parseOff(s string) int64 {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		if v, err := strconv.ParseInt(s[2:], 16, 64); err == nil {
			return v
		}
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func toolBinHex(args Args) (string, bool) {
	p := argString(args, "path")
	off := parseOff(argString(args, "offset"))
	length := argInt(args, "length", 256)
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	if length <= 0 || length > 65536 {
		length = 256
	}
	f, err := os.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	buf := make([]byte, length)
	n, _ := f.ReadAt(buf, off)
	buf = buf[:n]

	lines := []string{}
	for i := 0; i < len(buf); i += 16 {
		end := i + 16
		if end > len(buf) {
			end = len(buf)
		}
		chunk := buf[i:end]
		hx := hex.EncodeToString(chunk)
		var ascii strings.Builder
		for _, b := range chunk {
			if b >= 32 && b <= 126 {
				ascii.WriteByte(b)
			} else {
				ascii.WriteByte('.')
			}
		}
		lines = append(lines, fmt.Sprintf("%08x  %-32s  %s", off+int64(i), hx, ascii.String()))
	}
	return jsonString(map[string]any{"path": p, "offset": off, "bytes": n, "dump": lines}), false
}

func toolBinPatch(args Args) (string, bool) {
	p := argString(args, "path")
	off := parseOff(argString(args, "offset"))
	dataHex := strings.ReplaceAll(argString(args, "data"), " ", "")
	if p == "" || dataHex == "" {
		return jsonString(map[string]any{"error": "需要 path 与 data"}), true
	}
	data, err := hex.DecodeString(dataHex)
	if err != nil {
		return jsonString(map[string]any{"error": "data 需为十六进制: " + err.Error()}), true
	}
	// 备份
	if b, e := os.ReadFile(p); e == nil {
		os.WriteFile(p+".bak", b, 0o644)
	}
	f, err := os.OpenFile(p, os.O_WRONLY, 0)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	n, err := f.WriteAt(data, off)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": p, "offset": off, "written": n, "backup": p + ".bak"}), false
}

func readInputBytes(args Args) ([]byte, error) {
	if p := argString(args, "path"); p != "" {
		return os.ReadFile(p)
	}
	if d := argString(args, "data"); d != "" {
		if b, err := hex.DecodeString(strings.ReplaceAll(d, " ", "")); err == nil {
			return b, nil
		}
		return []byte(d), nil
	}
	return nil, fmt.Errorf("%s", "需要 path 或 data")
}

func toolBinDecode(args Args) (string, bool) {
	mode := strings.ToLower(argString(args, "mode"))
	src := argString(args, "data")
	if src == "" {
		p := argString(args, "path")
		if p == "" {
			return jsonString(map[string]any{"error": "需要 data 或 path"}), true
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		src = string(b)
	}
	var res []byte
	switch mode {
	case "base64":
		// ★★ 2026-10-24 修（用户实测：1.5KB 的 PNG base64 写不进去 ✗
		//   报 "illegal base64 data at input byte 3820"，还说不出是哪个字符 ✗）
		//   根因：StdEncoding 不容忍「空格」和 URL-safe 字母表 ✗
		//        而用户/模型粘进来的 base64 常带换行、空格、data: 前缀、-_ 字母 ✗
		b, err := decodeBase64Lenient(src)
		if err != nil {
			return jsonString(map[string]any{"error": "base64 解码失败：" + err.Error()}), true
		}
		res = b
	case "hex":
		b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(src), " ", ""))
		if err != nil {
			return jsonString(map[string]any{"error": "hex 解码失败: " + err.Error()}), true
		}
		res = b
	case "url":
		res = []byte(urlUnescape(src))
	case "rot13":
		out := []byte(src)
		for i, c := range out {
			switch {
			case c >= 'a' && c <= 'z':
				out[i] = 'a' + (c-'a'+13)%26
			case c >= 'A' && c <= 'Z':
				out[i] = 'A' + (c-'A'+13)%26
			}
		}
		res = out
	case "xor":
		key := parseKey(argString(args, "key"))
		if len(key) == 0 {
			return jsonString(map[string]any{"error": "xor 需要 key"}), true
		}
		srcB := []byte(src)
		if b, err := hex.DecodeString(strings.ReplaceAll(src, " ", "")); err == nil && argString(args, "key") != "" {
			// 若 src 是十六进制则用字节
			if len(b) > 0 {
				srcB = b
			}
		}
		res = make([]byte, len(srcB))
		for i := range srcB {
			res[i] = srcB[i] ^ key[i%len(key)]
		}
	default:
		return jsonString(map[string]any{"error": "mode 必须是 base64|hex|url|rot13|xor"}), true
	}
	return jsonString(map[string]any{
		"mode": mode,
		"size": len(res),
		"text": string(res),
		"hex":  hex.EncodeToString(res),
	}), false
}

func parseKey(s string) []byte {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		if v, err := strconv.ParseInt(s[2:], 16, 64); err == nil {
			return []byte{byte(v)}
		}
	}
	if v, err := strconv.Atoi(s); err == nil {
		return []byte{byte(v)}
	}
	return []byte(s)
}

func urlUnescape(s string) string {
	out := []byte{}
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseInt(s[i+1:i+3], 16, 16); err == nil {
				out = append(out, byte(v))
				i += 2
				continue
			}
		}
		if s[i] == '+' {
			out = append(out, ' ')
		} else {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func printableRatio(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	c := 0
	for _, x := range b {
		if (x >= 32 && x <= 126) || x == 9 || x == 10 || x == 13 {
			c++
		}
	}
	return float64(c) / float64(len(b))
}

func toolXorBrute(args Args) (string, bool) {
	data, err := readInputBytes(args)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if len(data) > 8192 {
		data = data[:8192]
	}
	type cand struct {
		Key     int
		Score   float64
		Preview string
	}
	best := []cand{}
	for k := 1; k < 256; k++ {
		dec := make([]byte, len(data))
		for i := range data {
			dec[i] = data[i] ^ byte(k)
		}
		sc := textScore(dec)
		pv := string(dec)
		if len(pv) > 60 {
			pv = pv[:60]
		}
		best = append(best, cand{k, sc, pv})
	}
	// 取前5
	for i := 0; i < len(best); i++ {
		for j := i + 1; j < len(best); j++ {
			if best[j].Score > best[i].Score {
				best[i], best[j] = best[j], best[i]
			}
		}
	}
	out := []string{}
	for i := 0; i < 5 && i < len(best); i++ {
		out = append(out, fmt.Sprintf("key=0x%02x(%d) 可打印率=%.2f 预览=%q", best[i].Key, best[i].Key, best[i].Score, best[i].Preview))
	}
	return jsonString(map[string]any{"candidates": out}), false
}

func toolBinExec(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	timeoutSec := argInt(args, "timeout", 30)
	if err := os.Chmod(p, 0o755); err != nil {
		return jsonString(map[string]any{"error": "chmod 失败: " + err.Error()}), true
	}
	var argv []string
	if a := strings.TrimSpace(argString(args, "args")); a != "" {
		argv = strings.Fields(a)
	}
	desc, head, _ := fileMagic(p)
	var cmd *exec.Cmd
	if len(head) >= 4 && string(head[:4]) == "\x7fELF" {
		cmd = exec.Command(p, argv...)
	} else if len(head) >= 2 && string(head[:2]) == "#!" {
		cmd = exec.Command(p, argv...)
	} else {
		cmd = exec.Command("/system/bin/sh", append([]string{p}, argv...)...)
	}
	if strings.HasPrefix(p, tmPrefixNow()) {
		cmd.Env = append(sanitizedEnv(), "LD_LIBRARY_PATH="+tmPrefixNow()+"/lib")
	} else {
		cmd.Env = sanitizedEnv()
	}
	done := make(chan struct{})
	var so, se strings.Builder
	cmd.Stdout = &so
	cmd.Stderr = &se
	cmd.Start()
	if cmd.Process == nil {
		return jsonString(map[string]any{"error": "启动失败"}), true
	}
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Duration(timeoutSec) * time.Second):
		cmd.Process.Kill()
	}
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return jsonString(map[string]any{
		"path": p, "type": desc,
		"stdout": so.String(), "stderr": se.String(), "exitCode": code,
	}), false
}

// textScore 按“像不像文本”打分，用于 XOR 暴破排序
func textScore(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var s float64
	for _, c := range b {
		switch {
		case c == ' ':
			s += 4
		case c >= 'a' && c <= 'z':
			s += 3
		case c >= 'A' && c <= 'Z':
			s += 3
		case c >= '0' && c <= '9':
			s += 2
		case c == '\n' || c == '\r' || c == '\t':
			s += 1
		case c >= 32 && c <= 126:
			s += 0.5
		case c < 32:
			s -= 3
		default:
			s -= 1
		}
	}
	return s / float64(len(b))
}

// ---------------------------------------------------------------------------
// 2026-10-24 新增：宽松 base64 解码
//   用户实测：1.5KB PNG 的 base64 报 "illegal base64 data at input byte 3820" ✗
//            换 175B 的能过 ✓ 并且报错不说哪个字符错、原始多长 ✗ 没法排查 ✓
//   根因：标准解码器只容忍 \r\n，不容忍空格 ✗ 还不认 URL-safe 的 -_ ✗
//        真实场景里粘进来的 base64 往往带空格/换行/data: 前缀/缺 padding ✗
//   本函数做四件事：① 去 data:...;base64, 前缀 ② 去所有空白（含全角空格/BOM）
//                   ③ 把 -_ 换成 +/ ④ 补齐 padding
//   仍然失败时，明确告诉用户「第几个字符不对 / 原始多长」✓
// ---------------------------------------------------------------------------
func decodeBase64Lenient(s string) ([]byte, error) {
	orig := len(s)
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "base64,"); i >= 0 && i <= 80 {
		s = s[i+len("base64,"):]
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n', '\u00a0', '\ufeff', '\u3000':
			continue
		case '-':
			b.WriteByte('+')
		case '_':
			b.WriteByte('/')
		default:
			b.WriteRune(r)
		}
	}
	clean := b.String()
	if m := len(clean) % 4; m != 0 {
		clean += strings.Repeat("=", 4-m)
	}
	out, err := base64.StdEncoding.DecodeString(clean)
	if err != nil {
		if e, ok := err.(base64.CorruptInputError); ok {
			pos := int(e)
			ch := "?"
			if pos >= 0 && pos < len(clean) {
				ch = string(clean[pos])
			}
			return nil, fmt.Errorf("第 %d 个字符 %q 不是合法 base64（原始 %d 字符，清洗后 %d）；也可能是内容被截断了",
				pos+1, ch, orig, len(clean))
		}
		return nil, fmt.Errorf("解码失败：%v（原始 %d 字符）", err, orig)
	}
	return out, nil
}