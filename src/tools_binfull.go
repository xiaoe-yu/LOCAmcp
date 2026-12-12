package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rc4"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "elf_disasm", Description: "反汇编 ELF/so（arm64 汇编），可按符号或地址范围", InputSchema: obj(
		prop("path", "ELF 文件路径", true),
		prop("symbol", "函数符号名（可选）", false),
		prop("addr", "起始地址(可选，十六进制)", false),
		prop("count", "最多输出行数，默认200", false),
	), Handler: toolElfDisasmEx})
	reg(&Tool{Name: "bin_disasm", Description: "反汇编裸数据/指定偏移（按架构）", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("offset", "起始偏移", true),
		prop("length", "长度字节，默认64，上限1024", false),
		prop("arch", "架构：aarch64(默认)|armv7a|thumbv7a|x86_64", false),
		prop("base", "地址基准(用于显示地址，可选)", false),
	), Handler: toolBinDisasm})
	reg(&Tool{Name: "elf_symbols", Description: "导出 ELF 符号表（函数/变量名）", InputSchema: obj(
		prop("path", "ELF 路径", true),
		prop("dynamic", "只列动态符号(默认true)", false),
		prop("filter", "关键字过滤", false),
		prop("limit", "最多返回，默认200", false),
	), Handler: toolElfSymbols})
	reg(&Tool{Name: "asm_to_bytes", Description: "汇编指令 → 机器码（配合 bin_patch 做指令级修改）", InputSchema: obj(
		prop("asm", "汇编指令，如 mov x0,#1\\nret", true),
		prop("arch", "架构：aarch64(默认)|armv7a|x86_64", false),
	), Handler: toolAsmToBytes})
	reg(&Tool{Name: "file_aob", Description: "文件内特征码搜索（支持 ?? 与半字节 4? 通配）", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("pattern", "特征码，如 F0 48 ?? 4? 12", true),
		prop("maxResults", "最多返回，默认50", false),
	), Handler: toolFileAob})
	reg(&Tool{Name: "bin_entropy_map", Description: "分段熵图：找出加密/压缩/加壳段", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("blockSize", "块大小，默认4096", false),
		prop("top", "显示熵最高的N块，默认15", false),
	), Handler: toolEntropyMap})
	reg(&Tool{Name: "bin_diff", Description: "两文件差异对比（版本对比/找改动）", InputSchema: obj(
		prop("pathA", "文件A", true), prop("pathB", "文件B", true),
		prop("maxDiffs", "最多差异区段，默认50", false),
	), Handler: toolBinDiff})
	reg(&Tool{Name: "file_type", Description: "识别文件格式（ELF/PE/Mach-O/DEX/APK/压缩包/图片…）", InputSchema: obj(
		prop("path", "文件路径", true),
	), Handler: toolFileType})
	reg(&Tool{Name: "bin_codec", Description: "编解码：gzip/zlib/zstd/base64/hex/url/rot13", InputSchema: obj(
		prop("action", "gzip|gunzip|zlib|inflate|zstd|unzstd|base64e|base64d|hexe|hexd|url|rot13", true),
		prop("data", "文本或十六进制(与 path 二选一)", false),
		prop("path", "文件路径(与 data 二选一)", false),
		prop("out", "输出文件(可选)", false),
	), Handler: toolBinCodec})
	reg(&Tool{Name: "bin_crypto", Description: "对称解密：aes-ecb/aes-cbc/rc4/xor（需给密钥）", InputSchema: obj(
		prop("algo", "aes-cbc|aes-ecb|rc4|xor", true),
		prop("key", "密钥（十六进制或字符串）", true),
		prop("iv", "AES-CBC 的 IV", false),
		prop("data", "十六进制密文(与 path 二选一)", false),
		prop("path", "密文文件(与 data 二选一)", false),
		prop("pkcs7", "是否去 PKCS7 填充，默认false", false),
		prop("out", "输出文件(可选)", false),
		prop("keyEncoding", "密钥/IV 按什么解析：auto（默认 ✓ 按长度自动判断）/ utf8 / hex ✓ AES 密钥直接写 16 个可见字符就行 ✓", false),
	), Handler: toolBinCrypto})
	reg(&Tool{Name: "elf_section", Description: "ELF 段：列出/提取/替换", InputSchema: obj(
		prop("path", "ELF 路径", true),
		prop("action", "list|extract|replace", true),
		prop("name", "段名，如 .text", false),
		prop("file", "replace 时的数据文件", false),
		prop("out", "extract 的输出文件", false),
	), Handler: toolElfSection})
	reg(&Tool{Name: "bin_hash_ext", Description: "扩展校验和：crc32/crc32c/adler32", InputSchema: obj(
		prop("path", "文件路径", true),
		prop("algo", "crc32|crc32c|adler32", false),
	), Handler: toolBinHashExt})
}

// ---------- 反汇编 ----------
func toolElfDisasm(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	count := argInt(args, "count", 200)
	if count <= 0 || count > 5000 {
		count = 200
	}
	cmd := "llvm-objdump -d "
	if sym := argString(args, "symbol"); sym != "" {
		cmd += "--disassemble-symbols=" + shq(sym) + " "
	} else if a := argString(args, "addr"); a != "" {
		if v, ok := parseAddr(a); ok {
			cmd += fmt.Sprintf("--start-address=0x%x --stop-address=0x%x ", v, v+uint64(count*4))
		}
	}
	cmd += shq(p) + " 2>&1 | tail -n " + itoa(count+5)
	r := tmRun(cmd, 120)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	if out == "" {
		return jsonString(map[string]any{"error": "反汇编无输出（可能不是 ELF 或工具缺失）"}), true
	}
	return jsonString(map[string]any{"path": p, "output": out}), false
}

func toolBinDisasm(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	off := parseOff(argString(args, "offset"))
	length := argInt(args, "length", 64)
	if length <= 0 {
		length = 64
	}
	if length > 1024 {
		length = 1024
	}
	arch := argString(args, "arch")
	if arch == "" {
		arch = "aarch64"
	}
	f, err := os.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	buf := make([]byte, length)
	n, _ := f.ReadAt(buf, off)
	buf = buf[:n]
	if len(buf) == 0 {
		return jsonString(map[string]any{"error": "读取为空（偏移越界？）"}), true
	}
	parts := make([]string, len(buf))
	for i, b := range buf {
		parts[i] = fmt.Sprintf("0x%02x", b)
	}
	cmd := "printf '%s' " + shq(strings.Join(parts, " ")) + " | llvm-mc --disassemble --triple=" + shq(arch) + " 2>&1"
	r := tmRun(cmd, 60)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	return jsonString(map[string]any{
		"path": p, "offset": off, "bytes": len(buf), "arch": arch,
		"hex": hex.EncodeToString(buf), "asm": out,
	}), out == ""
}

func toolElfSymbols(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	dyn := argBool(args, "dynamic", true)
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	cmd := "nm "
	if dyn {
		cmd += "-D --defined-only "
	}
	cmd += shq(p) + " 2>&1"
	r := tmRun(cmd, 120)
	out := r.Stdout + r.Stderr
	var syms []string
	// ★ 2026-10-24：截断标记（用户反馈：被截断时没有任何提示 ✗）
	truncated := false
	filter := argString(args, "filter")
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.Contains(ln, "no symbols") || strings.Contains(ln, "error") {
			continue
		}
		if filter != "" && !strings.Contains(ln, filter) {
			continue
		}
		syms = append(syms, ln)
		if len(syms) >= limit {
			// ★ 2026-10-24：截断要有明确标记（否则 AI 会把"前 N 条"当全部 ✗）
			truncated = true
			break
		}
	}
	res := map[string]any{"path": p,
		"dynamic": dyn,
		"count":      len(syms),
		"symbols": syms,
		"truncated": truncated}
	if truncated {
		res["note"] = "已截断：只返回前 " + strconv.Itoa(limit) + " 条符号（还有更多）。调大 limit 或用 filter 缩小范围"
	}
	return jsonString(res), false
}

func toolAsmToBytes(args Args) (string, bool) {
	asm := argString(args, "asm")
	if asm == "" {
		return jsonString(map[string]any{"error": "缺少 asm"}), true
	}
	arch := argString(args, "arch")
	dir := filepath.Join(os.TempDir(), "asm_"+itoa(int(time.Now().UnixNano())))
	os.MkdirAll(dir, 0o755)
	defer os.RemoveAll(dir)
	sFile := filepath.Join(dir, "a.s")
	oFile := filepath.Join(dir, "a.o")
	bFile := filepath.Join(dir, "a.bin")
	if err := os.WriteFile(sFile, []byte(".text\n"+asm+"\n"), 0o644); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	target := ""
	switch arch {
	case "armv7a":
		target = "-target armv7a-linux-androideabi21"
	case "x86_64":
		target = "-target x86_64-linux-android21"
	case "", "aarch64":
		target = ""
	}
	r1 := tmRun("clang "+target+" -c -o "+shq(oFile)+" "+shq(sFile)+" 2>&1", 120)
	if r1.ExitCode != 0 {
		return jsonString(map[string]any{"error": "汇编失败", "output": strings.TrimSpace(r1.Stdout + r1.Stderr)}), true
	}
	tmRun("llvm-objcopy -O binary --only-section=.text "+shq(oFile)+" "+shq(bFile)+" 2>&1", 60)
	data, err := os.ReadFile(bFile)
	if err != nil || len(data) == 0 {
		return jsonString(map[string]any{"error": "提取机器码失败"}), true
	}
	return jsonString(map[string]any{
		"asm": asm, "arch": func() string {
			if arch == "" {
				return "aarch64"
			}
			return arch
		}(),
		"bytes": len(data), "hex": hex.EncodeToString(data),
		"hexColon": strings.ToUpper(hex.EncodeToString(data)),
	}), false
}

// ---------- 特征码搜索 ----------
func parseAobPattern(pat string) ([]byte, []byte, error) {
	pat = strings.ReplaceAll(pat, ",", " ")
	tokens := strings.Fields(pat)
	if len(tokens) == 0 {
		return nil, nil, fmt.Errorf("%s", "特征码为空")
	}
	vals := make([]byte, 0, len(tokens))
	keep := make([]byte, 0, len(tokens))
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		if t == "?" || t == "??" || t == "*" {
			vals = append(vals, 0)
			keep = append(keep, 0x00)
			continue
		}
		if len(t) != 2 {
			return nil, nil, fmt.Errorf("字节需2位: %s", t)
		}
		var v, k byte
		for i := 0; i < 2; i++ {
			c := t[i]
			shift := 4
			if i == 1 {
				shift = 0
			}
			switch {
			case c == '?':
				// 该半字节通配
			case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
				nib := byte(0)
				if c >= '0' && c <= '9' {
					nib = c - '0'
				} else {
					nib = byte(strings.ToLower(string(c))[0]-'a') + 10
				}
				v |= nib << uint(shift)
				k |= 0xF << uint(shift)
			default:
				return nil, nil, fmt.Errorf("非法字符: %s", t)
			}
		}
		vals = append(vals, v)
		keep = append(keep, k)
	}
	return vals, keep, nil
}

func toolFileAob(args Args) (string, bool) {
	p := argString(args, "path")
	pat := argString(args, "pattern")
	if p == "" || pat == "" {
		return jsonString(map[string]any{"error": "需要 path 与 pattern"}), true
	}
	maxRes := argInt(args, "maxResults", 50)
	if maxRes <= 0 || maxRes > 2000 {
		maxRes = 50
	}
	vals, keep, err := parseAobPattern(pat)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	start := time.Now()
	hits := []string{}
	n := len(vals)
	for i := 0; i+n <= len(data); i++ {
		ok := true
		for j := 0; j < n; j++ {
			if data[i+j]&keep[j] != vals[j]&keep[j] {
				ok = false
				break
			}
		}
		if ok {
			hits = append(hits, fmt.Sprintf("0x%x", i))
			if len(hits) >= maxRes {
				break
			}
		}
	}
	return jsonString(map[string]any{
		"path": p, "pattern": pat, "matches": len(hits), "offsets": hits,
		"elapsedMs": time.Since(start).Milliseconds(),
	}), false
}

// ---------- 熵图 ----------
func blockEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var cnt [256]int
	for _, x := range b {
		cnt[x]++
	}
	var e float64
	tot := float64(len(b))
	for _, c := range cnt {
		if c == 0 {
			continue
		}
		p := float64(c) / tot
		e -= p * math.Log2(p)
	}
	return e
}

func toolEntropyMap(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	bs := argInt(args, "blockSize", 4096)
	if bs < 256 {
		bs = 256
	}
	topN := argInt(args, "top", 15)
	if topN <= 0 || topN > 200 {
		topN = 15
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	type blk struct {
		Off string  `json:"offset"`
		Ent float64 `json:"entropy"`
	}
	var blocks []blk
	hi := 0
	for off := 0; off < len(data); off += bs {
		end := off + bs
		if end > len(data) {
			end = len(data)
		}
		e := blockEntropy(data[off:end])
		if e >= 7.5 {
			hi++
		}
		blocks = append(blocks, blk{fmt.Sprintf("0x%x", off), math.Round(e*1000) / 1000})
	}
	// 取熵最高的 topN
	sorted := append([]blk(nil), blocks...)
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			if sorted[j].Ent > sorted[i].Ent {
				sorted[i], sorted[j] = sorted[j], sorted[i]
			}
		}
	}
	if len(sorted) > topN {
		sorted = sorted[:topN]
	}
	return jsonString(map[string]any{
		"path": p, "size": len(data), "blockSize": bs,
		"blocks": len(blocks), "highEntropyBlocks": hi,
		"overallEntropy": math.Round(blockEntropy(data)*1000) / 1000,
		"verdict": func() string {
			if hi > len(blocks)/4 {
				return "大量高熵段：疑似加密/加壳/压缩"
			} else if hi > 0 {
				return "存在部分高熵段：可能含压缩或加密数据"
			}
			return "整体熵正常，未见明显加壳"
		}(),
		"topBlocks": sorted,
	}), false
}

// ---------- 差异 ----------
func toolBinDiff(args Args) (string, bool) {
	a := argString(args, "pathA")
	b := argString(args, "pathB")
	if a == "" || b == "" {
		return jsonString(map[string]any{"error": "需要 pathA 与 pathB"}), true
	}
	da, err := os.ReadFile(a)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	db, err := os.ReadFile(b)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	maxDiffs := argInt(args, "maxDiffs", 50)
	if maxDiffs <= 0 || maxDiffs > 1000 {
		maxDiffs = 50
	}
	n := len(da)
	if len(db) < n {
		n = len(db)
	}
	type diff struct {
		Offset string `json:"offset"`
		A      string `json:"a"`
		B      string `json:"b"`
	}
	diffs := []diff{}
	i := 0
	for i < n {
		if da[i] != db[i] {
			j := i
			for j < n && da[j] != db[j] && j-i < 32 {
				j++
			}
			diffs = append(diffs, diff{
				Offset: fmt.Sprintf("0x%x", i),
				A:      hex.EncodeToString(da[i:j]),
				B:      hex.EncodeToString(db[i:j]),
			})
			i = j
			if len(diffs) >= maxDiffs {
				break
			}
		} else {
			i++
		}
	}
	return jsonString(map[string]any{
		"pathA": a, "pathB": b,
		"sizeA": len(da), "sizeB": len(db),
		"sameSize": len(da) == len(db),
		"diffCount": len(diffs), "diffs": diffs,
	}), false
}

// ---------- 文件类型 ----------
func toolFileType(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	head := data
	if len(head) > 16 {
		head = head[:16]
	}
	res := map[string]any{"path": p, "size": len(data), "magic": hex.EncodeToString(head)}
	desc := "未知"

	switch {
	case len(data) >= 4 && string(data[:4]) == "\x7fELF":
		desc = "ELF"
		if f, err := elf.Open(p); err == nil {
			res["elf"] = map[string]any{"class": f.Class.String(), "machine": f.Machine.String(), "type": f.Type.String()}
			f.Close()
		}
	case len(data) >= 2 && string(data[:2]) == "MZ":
		desc = "PE/EXE"
		if f, err := pe.Open(p); err == nil {
			res["pe"] = map[string]any{"machine": fmt.Sprintf("%x", f.FileHeader.Machine)}
			f.Close()
		}
	case len(data) >= 4 && string(data[:4]) == "dex\n":
		desc = "DEX"
	case len(data) >= 4 && (binary.BigEndian.Uint32(data[:4]) == 0xFEEDFACE || binary.BigEndian.Uint32(data[:4]) == 0xFEEDFACF || binary.BigEndian.Uint32(data[:4]) == 0xCAFEBABE):
		desc = "Mach-O/Java"
		if f, err := macho.Open(p); err == nil {
			res["macho"] = map[string]any{"cpu": f.Cpu.String()}
			f.Close()
		}
	case len(data) >= 4 && string(data[:4]) == deob("UP6OePkNbqp/u2e2ISWmFg25WBI="):
		desc = "ZIP"
		if zr, err := zip.OpenReader(p); err == nil {
			for _, f := range zr.File {
				if f.Name == "AndroidManifest.xml" {
					desc = "APK"
				}
				if f.Name == "resources.arsc" && desc == "ZIP" {
					desc = "ZIP(含资源表，可能是APK/AAB)"
				}
			}
			zr.Close()
		}
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		desc = "GZIP"
	case len(data) >= 4 && string(data[:4]) == "(\xb5/\xfd":
		desc = "ZSTD"
	case len(data) >= 6 && string(data[:6]) == deob("mMxy/vHjLTWqY/0lMV5jM+nrH/K9Cw=="):
		desc = "XZ"
	case len(data) >= 3 && string(data[:3]) == "BZh":
		desc = "BZIP2"
	case len(data) >= 6 && string(data[:6]) == "7z\xbc\xaf'\x1c":
		desc = "7Z"
	case len(data) >= 4 && string(data[:4]) == "Rar!":
		desc = "RAR"
	case len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n":
		desc = "PNG"
	case len(data) >= 3 && string(data[:3]) == "\xff\xd8\xff":
		desc = "JPEG"
	case len(data) >= 12 && string(data[4:12]) == "ftypheic":
		desc = "HEIC"
	case len(data) >= 12 && string(data[4:12]) == "ftypisom":
		desc = "MP4/ISOBMFF"
	case len(data) >= 4 && string(data[:4]) == "%PDF":
		desc = "PDF"
	case len(data) >= 2 && string(data[:2]) == "#!":
		desc = "脚本(shebang)"
	case looksText(data):
		desc = "文本"
	}
	res["type"] = desc
	if out := tmRun("file "+shq(p)+" 2>/dev/null", 30); strings.TrimSpace(out.Stdout) != "" {
		res["fileCmd"] = strings.TrimSpace(out.Stdout)
	}
	return jsonString(res), false
}

func looksText(d []byte) bool {
	if len(d) == 0 {
		return false
	}
	n := len(d)
	if n > 4096 {
		n = 4096
	}
	ok := 0
	for i := 0; i < n; i++ {
		b := d[i]
		if b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127) {
			ok++
		}
	}
	return float64(ok)/float64(n) > 0.9
}


// ---------- 编解码 ----------
func toolBinCodec(args Args) (string, bool) {
	action := strings.ToLower(argString(args, "action"))
	src := argString(args, "data")
	var raw []byte
	if p := argString(args, "path"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		raw = b
	} else if src != "" {
		if b, err := hex.DecodeString(strings.ReplaceAll(src, " ", "")); err == nil {
			raw = b
		} else {
			raw = []byte(src)
		}
	} else {
		return jsonString(map[string]any{"error": "需要 data 或 path"}), true
	}
	var out []byte
	switch action {
	case "gzip":
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		w.Write(raw)
		w.Close()
		out = buf.Bytes()
	case "gunzip":
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return jsonString(map[string]any{"error": "gunzip 失败: " + err.Error()}), true
		}
		out, _ = io.ReadAll(r)
	case "zlib":
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		w.Write(raw)
		w.Close()
		out = buf.Bytes()
	case "inflate":
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return jsonString(map[string]any{"error": "inflate 失败: " + err.Error()}), true
		}
		out, _ = io.ReadAll(r)
	case "zstd":
		o := tmRun("printf '%s' "+shq(hex.EncodeToString(raw))+" | xxd -r -p | zstd -c 2>&1", 60)
		out = []byte(o.Stdout)
	case "unzstd":
		tmp := filepath.Join(os.TempDir(), "zstd_"+itoa(int(time.Now().UnixNano())))
		os.WriteFile(tmp, raw, 0o600)
		o := tmRun("zstd -d -c "+shq(tmp)+" 2>&1", 60)
		os.Remove(tmp)
		out = []byte(o.Stdout)
	case "base64e":
		out = []byte(base64.StdEncoding.EncodeToString(raw))
	case "base64d":
		s := strings.TrimSpace(string(raw))
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(s)
		}
		if err != nil {
			return jsonString(map[string]any{"error": "base64 解码失败"}), true
		}
		out = b
	case "hexe":
		out = []byte(hex.EncodeToString(raw))
	case "hexd":
		s := strings.ReplaceAll(strings.TrimSpace(string(raw)), " ", "")
		b, err := hex.DecodeString(s)
		if err != nil {
			return jsonString(map[string]any{"error": "hex 解码失败"}), true
		}
		out = b
	case "url":
		out = []byte(urlUnescape(string(raw)))
	case "rot13":
		b := append([]byte(nil), raw...)
		for i, c := range b {
			switch {
			case c >= 'a' && c <= 'z':
				b[i] = 'a' + (c-'a'+13)%26
			case c >= 'A' && c <= 'Z':
				b[i] = 'A' + (c-'A'+13)%26
			}
		}
		out = b
	default:
		return jsonString(map[string]any{"error": "不支持的 action"}), true
	}
	res := map[string]any{"action": action, "outBytes": len(out)}
	if p := argString(args, "out"); p != "" {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, out, 0o644); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		res["out"] = p
	}
	if looksText(out) {
		t := string(out)
		if len(t) > 20000 {
			t = t[:20000]
		}
		res["text"] = t
	} else {
		res["hex"] = hex.EncodeToString(out)
		if len(out) > 2000 {
			res["hex"] = hex.EncodeToString(out[:1000]) + "...(截断)"
		}
	}
	return jsonString(res), false
}

// ---------- 解密 ----------
func toolBinCrypto(args Args) (string, bool) {
	algo := strings.ToLower(argString(args, "algo"))
	keyS := argString(args, "key")
	if algo == "" || keyS == "" {
		return jsonString(map[string]any{"error": "需要 algo 与 key"}), true
	}
	var raw []byte
	if p := argString(args, "path"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		raw = b
	} else if d := argString(args, "data"); d != "" {
		b, err := hex.DecodeString(strings.ReplaceAll(d, " ", ""))
		if err != nil {
			raw = []byte(d)
		} else {
			raw = b
		}
	} else {
		return jsonString(map[string]any{"error": "需要 data 或 path"}), true
	}

	// ★★ 2026-10-25 修（P2-6）：密钥解析原来"看着像 hex 就按 hex" ✗
	//   key="1234567890123456"（16 个可见字符）被当成 16 个 hex 字符 → 8 字节 ✗
	//   → AES 直接报 invalid key size 8 ✗ 而 RC4 用同一个串却正常（它不挑长度）✗
	//   现在：AES 分支优先看【字符数】是不是 16/24/32 ✓ 是就按 UTF-8 ✓
	//   真 hex 串（32/48/64 个 hex 字符）还是走 hex ✓ 也能用 keyEncoding 强制指定 ✓
	aesECB := "aes-ecb"
	aesCBC := "aes-cbc"
	isAES := algo == aesECB || algo == aesCBC
	keyEncArg := strings.ToLower(strings.TrimSpace(argString(args, "keyEncoding")))
	key, keyEnc := decodeKeyMode(keyS, keyEncArg, isAES)
	var out []byte
	switch algo {
	case "xor":
		if len(key) == 0 {
			return jsonString(map[string]any{"error": "key 为空"}), true
		}
		out = make([]byte, len(raw))
		for i := range raw {
			out[i] = raw[i] ^ key[i%len(key)]
		}
	case "rc4":
		c, err := rc4.NewCipher(key)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		out = make([]byte, len(raw))
		c.XORKeyStream(out, raw)
	case "aes-ecb", "aes-cbc":
		block, err := aes.NewCipher(key)
		if err != nil {
			return jsonString(map[string]any{
				"error": fmt.Sprintf("AES 密钥长度不对：按 %s 解析出 %d 字节 ✗（AES 只收 16/24/32 字节 ✓ 16 个可见字符的密钥会自动按 UTF-8 处理 ✓ 也可以传 keyEncoding=\"hex\" / \"utf8\" 强制指定 ✓）", keyEnc, len(key)),
				"keyEncoding": keyEnc, "keyBytes": len(key),
			}), true
		}
		if len(raw)%aes.BlockSize != 0 {
			return jsonString(map[string]any{"error": "密文长度必须是 16 的倍数"}), true
		}
		out = make([]byte, len(raw))
		if algo == "aes-ecb" {
			for i := 0; i < len(raw); i += aes.BlockSize {
				block.Decrypt(out[i:i+aes.BlockSize], raw[i:i+aes.BlockSize])
			}
		} else {
			// ★ IV 也是同一个坑 ✗ "1234567890123456" 被当 hex → 8 字节 → 「需要 16 字节 IV」✗
			iv, ivEnc := decodeKeyMode(argString(args, "iv"), keyEncArg, true)
			if len(iv) != aes.BlockSize {
				return jsonString(map[string]any{"error": fmt.Sprintf("AES-CBC 的 IV 要 16 字节 ✗ 现在按 %s 解析出 %d 字节 ✓（传 16 个可见字符 ✓ 或 32 个 hex 字符 ✓）", ivEnc, len(iv)),
					"ivEncoding": ivEnc, "ivBytes": len(iv)}), true
			}
			cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, raw)
		}
		if argBool(args, "pkcs7", false) {
			if n := len(out); n > 0 {
				pad := int(out[n-1])
				if pad > 0 && pad <= aes.BlockSize && pad <= n {
					out = out[:n-pad]
				}
			}
		}
	default:
		return jsonString(map[string]any{"error": "algo 必须是 aes-cbc|aes-ecb|rc4|xor"}), true
	}
	res := map[string]any{"algo": algo, "outBytes": len(out),
		"keyEncoding": keyEnc, "keyBytes": len(key)}
	if p := argString(args, "out"); p != "" {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, out, 0o644); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		res["out"] = p
	}
	if looksText(out) {
		t := string(out)
		if len(t) > 20000 {
			t = t[:20000]
		}
		res["text"] = t
	} else {
		if len(out) > 1000 {
			res["hex"] = hex.EncodeToString(out[:1000]) + "...(截断)"
		} else {
			res["hex"] = hex.EncodeToString(out)
		}
	}
	return jsonString(res), false
}

// decodeKey 旧行为：看起来像 hex 就按 hex 解 ✗（rc4/xor 保持这个语义 ✓ 免得改了老用法出差异 ✓）
func decodeKey(s string) []byte {
	b, _ := decodeKeyMode(s, "", false)
	return b
}

// decodeKeyMode 解析密钥/IV 文本 ✓ 返回（字节, 实际用的编码）
//   enc  = ""、auto    → 自动判断 ✓
//   enc  = hex         → 强制按 hex（会去掉空格 / 冒号 / 横线 / 下划线 ✓）
//   enc  = utf8/text   → 强制按 UTF-8 原样 ✓
//   也可以直接写前缀："hex:3132…" / "utf8:abc" ✓
// ★ aesSized=true 时按 P2-6 的规则：字符数正好 16/24/32 → 优先 UTF-8 ✓
//   否则真 hex 串（解出 16/24/32 字节）走 hex ✓ 都不合法时退回旧逻辑 ✓
func decodeKeyMode(s, enc string, aesSized bool) ([]byte, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, "empty"
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "hex:") {
		if b, ok := hexKeyBytes(s[4:], true); ok {
			return b, "hex"
		}
		return []byte(strings.TrimSpace(s[4:])), "utf8"
	}
	if strings.HasPrefix(low, "utf8:") || strings.HasPrefix(low, "utf-8:") {
		return []byte(strings.TrimSpace(s[strings.Index(s, ":")+1:])), "utf8"
	}
	switch enc {
	case "hex":
		if b, ok := hexKeyBytes(s, true); ok {
			return b, "hex"
		}
		return []byte(s), "utf8"
	case "utf8", "utf-8", "text", "raw":
		return []byte(s), "utf8"
	}
	raw := []byte(s)
	hx, hxOK := hexKeyBytes(s, false)
	if !aesSized {
		if hxOK {
			return hx, "hex"
		}
		return raw, "utf8"
	}
	// AES 只认 16/24/32 字节 ✓ 按"哪个能解出合法长度"来选 ✓
	if hxOK && aesKeyLen(hx) && !aesKeyLen(raw) {
		return hx, "hex"
	}
	if aesKeyLen(raw) && !(hxOK && aesKeyLen(hx)) {
		return raw, "utf8"
	}
	if hxOK && aesKeyLen(hx) {
		// 两边都合法（比如 32 个 hex 字符）：沿用旧行为走 hex ✓
		// 想按 UTF-8 就传 keyEncoding="utf8" ✓
		return hx, "hex"
	}
	if hxOK {
		return hx, "hex"
	}
	return raw, "utf8"
}

func aesKeyLen(b []byte) bool {
	n := len(b)
	return n == 16 || n == 24 || n == 32
}

// hexKeyBytes 尝试把文本当 hex 解 ✓（sep=true 时容忍 空格/冒号/横线/下划线 ✓）
func hexKeyBytes(s string, sep bool) ([]byte, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		if sep && (r == ':' || r == '-' || r == '_') {
			return -1
		}
		return r
	}, s)
	if clean == "" || len(clean)%2 != 0 {
		return nil, false
	}
	if strings.IndexFunc(clean, func(r rune) bool {
		return !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'))
	}) != -1 {
		return nil, false
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, false
	}
	return b, true
}

// ---------- ELF 段 ----------
func toolElfSection(args Args) (string, bool) {
	p := argString(args, "path")
	action := strings.ToLower(argString(args, "action"))
	if p == "" || action == "" {
		return jsonString(map[string]any{"error": "需要 path 与 action"}), true
	}
	f, err := elf.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": "不是有效 ELF: " + err.Error()}), true
	}
	defer f.Close()
	switch action {
	case "list":
		out := []map[string]any{}
		for _, s := range f.Sections {
			out = append(out, map[string]any{
				"name": s.Name, "addr": fmt.Sprintf("0x%x", s.Addr),
				"offset": s.Offset, "size": s.Size, "type": s.Type.String(),
			})
		}
		return jsonString(map[string]any{"path": p, "count": len(out), "sections": out}), false
	case "extract":
		name := argString(args, "name")
		if name == "" {
			return jsonString(map[string]any{"error": "extract 需要 name"}), true
		}
		sec := f.Section(name)
		if sec == nil {
			return jsonString(map[string]any{"error": "未找到段: " + name}), true
		}
		data, err := sec.Data()
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		outFile := argString(args, "out")
		if outFile == "" {
			outFile = filepath.Join(workDir(), "sections", filepath.Base(p)+"."+strings.TrimPrefix(name, ".")+".bin")
		}
		os.MkdirAll(filepath.Dir(outFile), 0o755)
		if err := os.WriteFile(outFile, data, 0o644); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "section": name, "out": outFile, "bytes": len(data)}), false
	case "replace":
		name := argString(args, "name")
		src := argString(args, "file")
		if name == "" || src == "" {
			return jsonString(map[string]any{"error": "replace 需要 name 与 file"}), true
		}
		sec := f.Section(name)
		if sec == nil {
			return jsonString(map[string]any{"error": "未找到段: " + name}), true
		}
		newData, err := os.ReadFile(src)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		if uint64(len(newData)) > sec.Size {
			return jsonString(map[string]any{"error": fmt.Sprintf("新数据(%d) 超过原段大小(%d)，会破坏结构", len(newData), sec.Size)}), true
		}
		orig, _ := os.ReadFile(p)
		os.WriteFile(p+".bak", orig, 0o644)
		fh, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		defer fh.Close()
		if _, err := fh.WriteAt(newData, int64(sec.Offset)); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{
			"ok": true, "section": name, "written": len(newData),
			"backup": p + ".bak",
			"note":   "只替换了前 N 字节；若长度不一致可能导致文件损坏",
		}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 list|extract|replace"}), true
}

// ---------- 扩展哈希 ----------
func toolBinHashExt(args Args) (string, bool) {
	p := argString(args, "path")
	algo := strings.ToLower(argString(args, "algo"))
	if algo == "" {
		algo = "crc32"
	}
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	var val string
	switch algo {
	case "crc32":
		val = fmt.Sprintf("%08x", crc32.ChecksumIEEE(data))
	case "crc32c":
		val = fmt.Sprintf("%08x", crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	case "adler32":
		val = fmt.Sprintf("%08x", adler32.Checksum(data))
	default:
		return jsonString(map[string]any{"error": "algo 必须是 crc32|crc32c|adler32"}), true
	}
	return jsonString(map[string]any{"path": p, "algo": algo, "value": val, "bytes": len(data)}), false
}
