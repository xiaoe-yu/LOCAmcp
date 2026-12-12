package main

// ============================================================================
// tools_deobf.go —— ★ 字符串反混淆助手（2026-10-11 新增）
// ------------------------------------------------------------
// 解决什么问题：
//   DEX / SO / 脚本里的字符串被混淆是加固的标配 ✗ 现有工具不够用：
//     · bin_xor_brute  只支持【单字节】XOR ✗
//     · bin_crypto     要你【先给出密钥】✗（可你正是不知道密钥才要解 ✗）
//     · dex_strings    只能列出字符串池，不会尝试还原 ✗
//
// 本工具的做法（关键在"全局密钥投票"✓）：
//   1) 取出候选字符串
//        · 输入是 DEX → 直接解析 string_ids 字符串池 ✓（准确、无噪声 ✓）
//        · 其它文件   → 抽取可打印串 ✓
//        · 也可直接传一段文本 ✓
//   2) 单字节 XOR：0x01..0xFF 全试一遍，**统计每个密钥能把多少条解成像人话的文本**
//      真密钥会让【几十上百条】同时变可读 ✓ 而瞎猜的密钥只碰巧解对一两条 ✗
//      → 这就是"投票"：从一堆候选里挑出真正的那把钥匙 ✓
//   3) 滚动密钥 XOR：形如 out[i] = in[i] ^ (i*k + b)  （常见 k=31,b=7 ✓）
//      同样按"命中条数"投票 ✓
//   4) base64 / hex 先解一层，再对解出来的字节重跑 2)、3)
//      （"base64 后再 XOR"是很常见的一层套一层 ✓）
//
// 用法：
//   str_deobfuscate(path="/sdcard/x.dex")
//   str_deobfuscate(text="ZlY1COrBoJSWcVNzEenWtg==")
//   str_deobfuscate(path="x.so", minLen=8, topN=30)
// ============================================================================

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

func init() {
	reg(&Tool{
		Name:        "str_deobfuscate",
		Description: "★★ 字符串反混淆：自动试出 XOR 密钥（单字节/滚动）并还原字符串 ✓ 支持 DEX 字符串池 / SO / 任意文件 ✓ 不用你给密钥 ✓",
		InputSchema: obj(
			prop("path", "要分析的文件（DEX/SO/任意二进制）✓ 与 text 二选一", false),
			prop("text", "直接给一段文本或一条密文 ✓ 与 path 二选一", false),
			prop("minLen", "候选串最小长度（默认 6 ✓）", false),
			prop("maxStr", "最多分析多少条候选（默认 4000 ✓ 太多会慢 ✓）", false),
			prop("topN", "每类最多返回多少条示例（默认 20 ✓）", false),
			prop("out", "把完整结果写到这个文件（可选 ✓ 结果多时不刷屏 ✓）", false),
		),
		Handler: toolStrDeobf,
	})
}

type deobHit struct {
	raw   string
	plain string
	how   string
}

// ---- 文本可读性打分 ----

// looksLikeText 判断一段字节像不像"人话"
// 这是整个工具的核心判据：真密钥解出来的东西才像话 ✓
func looksLikeText(s string) bool {
	if len(s) < 3 || len(s) > 4096 {
		return false
	}
	if !utf8.ValidString(s) {
		return false
	}
	total := 0
	good := 0
	letters := 0
	for _, r := range s {
		total++
		if r == '\n' || r == '\r' || r == '\t' {
			good++
			continue
		}
		if unicode.IsPrint(r) {
			good++
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	if total == 0 {
		return false
	}
	// 可打印比例要高，且必须有足够多的字母/汉字
	if float64(good)/float64(total) < 0.92 {
		return false
	}
	return letters*100/total >= 40
}

// deobTextScore 给解出来的明文打分（越高越像真明文）
func deobTextScore(s string) int {
	if !looksLikeText(s) {
		return -1
	}
	score := 0
	// 有空格/标点 → 像句子 ✓
	for _, r := range s {
		switch {
		case r == ' ':
			score += 3
		case r == '.' || r == ',' || r == ':' || r == '/' || r == '_' || r == '-':
			score += 2
		case unicode.Is(unicode.Han, r):
			score += 2
		case unicode.IsLetter(r):
			score += 1
		}
	}
	return score
}

// ---- 候选字符串收集 ----

// dexStringPool 解析 DEX 字符串池（比盲扫准确得多 ✓）
func dexStringPool(b []byte) ([]string, bool) {
	if len(b) < 0x70 || !strings.HasPrefix(string(b[:4]), "dex\n") {
		return nil, false
	}
	size := binary.LittleEndian.Uint32(b[0x38:0x3c])
	off := binary.LittleEndian.Uint32(b[0x3c:0x40])
	if size == 0 || size > 2_000_000 || int(off)+int(size)*4 > len(b) {
		return nil, false
	}
	out := make([]string, 0, size)
	for i := uint32(0); i < size; i++ {
		p := int(off) + int(i)*4
		dataOff := binary.LittleEndian.Uint32(b[p : p+4])
		if int(dataOff) >= len(b) {
			continue
		}
		// uleb128 长度（MUTF-8 的字符数，这里只用来跳过）
		q := int(dataOff)
		n := 0
		shift := uint(0)
		for q < len(b) && n < 5 {
			c := b[q]
			q++
			n++
			if c&0x80 == 0 {
				break
			}
			shift += 7
		}
		// 读到 \0 为止
		end := q
		for end < len(b) && b[end] != 0 {
			end++
		}
		if end > q {
			out = append(out, string(b[q:end]))
		}
	}
	return out, len(out) > 0
}

// printableStrings 从原始字节里抽可打印串（非 DEX 时用 ✓）
func printableStrings(b []byte, minLen int) []string {
	out := []string{}
	start := -1
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 0x20 && c < 0x7f {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			if i-start >= minLen {
				out = append(out, string(b[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(b)-start >= minLen {
		out = append(out, string(b[start:]))
	}
	return out
}

// ---- 各种解码尝试 ----

func xorBytes(b []byte, k byte) []byte {
	o := make([]byte, len(b))
	for i, c := range b {
		o[i] = c ^ k
	}
	return o
}

func rollXorBytes(b []byte, k, base int) []byte {
	o := make([]byte, len(b))
	for i, c := range b {
		o[i] = c ^ byte((i*k+base)&0xff)
	}
	return o
}

// tryBase64 / tryHex：先解一层，若能解出可读文本就直接算命中
func tryBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s)%4 != 0 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if dec, err := enc.DecodeString(s); err == nil && len(dec) > 0 {
			t := string(dec)
			if looksLikeText(t) {
				return t, true
			}
		}
	}
	return "", false
}

func tryHex(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 8 || len(s)%2 != 0 {
		return "", false
	}
	if dec, err := hex.DecodeString(s); err == nil && len(dec) > 0 {
		t := string(dec)
		if looksLikeText(t) {
			return t, true
		}
	}
	return "", false
}

type keyVote struct {
	k     byte
	hits  int
	score int
}

type rollVote struct {
	k     int
	base  int
	hits  int
	score int
}

func toolStrDeobf(args Args) (string, bool) {
	pathIn := strings.TrimSpace(argString(args, "path"))
	textIn := argString(args, "text")
	minLen := siteInt(args, "minLen", 6)
	maxStr := siteInt(args, "maxStr", 4000)
	topN := siteInt(args, "topN", 20)
	outFile := strings.TrimSpace(argString(args, "out"))
	if minLen < 3 {
		minLen = 3
	}
	if maxStr <= 0 || maxStr > 200000 {
		maxStr = 4000
	}
	if topN <= 0 || topN > 200 {
		topN = 20
	}

	// ---- 1) 取候选 ----
	var cands []string
	source := ""
	switch {
	case strings.TrimSpace(textIn) != "":
		source = "文本输入"
		if looksLikeText(textIn) {
			cands = append(cands, strings.TrimSpace(textIn))
		} else {
			cands = append(cands, strings.Fields(textIn)...)
		}
	case pathIn != "":
		b, err := os.ReadFile(pathIn)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
		}
		if pool, ok := dexStringPool(b); ok {
			source = "DEX 字符串池"
			cands = pool
		} else {
			source = "可打印串扫描"
			cands = printableStrings(b, minLen)
		}
	default:
		return jsonString(map[string]any{"ok": false, "error": "要给定 path 或 text 之一 ✓"}), true
	}
	if len(cands) > maxStr {
		cands = cands[:maxStr]
	}
	// 过滤：太短的、纯数字的，没意义
	filtered := cands[:0]
	for _, c := range cands {
		if len(c) < minLen {
			continue
		}
		digits := 0
		for i := 0; i < len(c); i++ {
			if c[i] >= '0' && c[i] <= '9' {
				digits++
			}
		}
		if digits == len(c) {
			continue
		}
		filtered = append(filtered, c)
	}
	cands = filtered

	hits := []deobHit{}
	// 已还原的原文集合，避免重复尝试
	decoded := map[string]bool{}

	// ---- 2) 单字节 XOR 全局投票 ----
	votes := make([]keyVote, 0, 255)
	for k := 1; k < 256; k++ {
		h := 0
		sc := 0
		for _, c := range cands {
			if s := deobTextScore(string(xorBytes([]byte(c), byte(k)))); s > 0 {
				h++
				sc += s
			}
		}
		if h >= 3 { // 至少命中 3 条才值得看 ✓
			votes = append(votes, keyVote{k: byte(k), hits: h, score: sc})
		}
	}
	sort.Slice(votes, func(i, j int) bool {
		if votes[i].hits != votes[j].hits {
			return votes[i].hits > votes[j].hits
		}
		return votes[i].score > votes[j].score
	})
	topKeys := []map[string]any{}
	for i, v := range votes {
		if i >= 5 {
			break
		}
		topKeys = append(topKeys, map[string]any{
			"密钥":   fmt.Sprintf("0x%02x", v.k),
			"命中条数": v.hits,
		})
		for _, c := range cands {
			if decoded[c] {
				continue
			}
			p := string(xorBytes([]byte(c), v.k))
			if looksLikeText(p) {
				decoded[c] = true
				hits = append(hits, deobHit{raw: c, plain: p, how: fmt.Sprintf("单字节 XOR 0x%02x", v.k)})
			}
		}
	}

	// ---- 3) 滚动密钥 XOR 投票（out[i] = in[i] ^ (i*k + b)）----
	rollVotes := []rollVote{}
	for k := 1; k <= 64; k++ {
		for base := 0; base < 256; base++ {
			h := 0
			sc := 0
			for _, c := range cands {
				if s := deobTextScore(string(rollXorBytes([]byte(c), k, base))); s > 0 {
					h++
					sc += s
				}
			}
			if h >= 3 {
				rollVotes = append(rollVotes, rollVote{k: k, base: base, hits: h, score: sc})
			}
		}
	}
	sort.Slice(rollVotes, func(i, j int) bool {
		if rollVotes[i].hits != rollVotes[j].hits {
			return rollVotes[i].hits > rollVotes[j].hits
		}
		return rollVotes[i].score > rollVotes[j].score
	})
	topRolls := []map[string]any{}
	for i, v := range rollVotes {
		if i >= 3 {
			break
		}
		topRolls = append(topRolls, map[string]any{
			"公式":   fmt.Sprintf("out[i] = in[i] ^ ((i*%d + %d) & 0xff)", v.k, v.base),
			"命中条数": v.hits,
		})
		for _, c := range cands {
			if decoded[c] {
				continue
			}
			p := string(rollXorBytes([]byte(c), v.k, v.base))
			if looksLikeText(p) {
				decoded[c] = true
				hits = append(hits, deobHit{
					raw:   c,
					plain: p,
					how:   fmt.Sprintf("滚动 XOR (i*%d+%d)", v.k, v.base),
				})
			}
		}
	}

	// ---- 4) base64 / hex 一层 ----
	for _, c := range cands {
		if decoded[c] {
			continue
		}
		if p, ok := tryBase64(c); ok {
			decoded[c] = true
			hits = append(hits, deobHit{raw: c, plain: p, how: "base64"})
			continue
		}
		if p, ok := tryHex(c); ok {
			decoded[c] = true
			hits = append(hits, deobHit{raw: c, plain: p, how: "hex"})
		}
	}

	// base64 → 再 XOR（"先解码再异或"是很常见的两层 ✓）
	for _, c := range cands {
		if decoded[c] {
			continue
		}
		var raw []byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if d, err := enc.DecodeString(strings.TrimSpace(c)); err == nil && len(d) > 0 {
				raw = d
				break
			}
		}
		if raw == nil {
			continue
		}
		for _, v := range votes {
			if len(hits) > 0 {
				break
			}
			p := string(xorBytes(raw, v.k))
			if looksLikeText(p) {
				decoded[c] = true
				hits = append(hits, deobHit{
					raw:   c,
					plain: p,
					how:   fmt.Sprintf("base64 + 单字节 XOR 0x%02x", v.k),
				})
				break
			}
		}
		for _, v := range rollVotes {
			if decoded[c] {
				break
			}
			p := string(rollXorBytes(raw, v.k, v.base))
			if looksLikeText(p) {
				decoded[c] = true
				hits = append(hits, deobHit{
					raw:   c,
					plain: p,
					how:   fmt.Sprintf("base64 + 滚动 XOR (i*%d+%d)", v.k, v.base),
				})
			}
		}
	}

	// ---- 汇总 ----
	samples := []map[string]any{}
	limit := topN
	if len(hits) < limit {
		limit = len(hits)
	}
	for i := 0; i < limit; i++ {
		h := hits[i]
		samples = append(samples, map[string]any{
			"原文": h.raw,
			"明文": h.plain,
			"方法": h.how,
		})
	}

	res := map[string]any{
		"ok":     true,
		"来源":     source,
		"候选条数":   len(cands),
		"还原条数":   len(hits),
		"疑似单字节密钥": topKeys,
		"疑似滚动密钥":  topRolls,
		"示例":     samples,
	}
	if len(hits) == 0 {
		res["ok"] = false
		res["提示"] = "没试出来。可能：① 用的是 AES/RC4 等带密钥算法（用 bin_crypto，需先找到密钥）" +
			"② 多层嵌套（先解一层再对结果重跑本工具 ✓）③ 密钥不是「单字节/滚动」这两种形态（可先用 bin_entropy_map 看哪些段是高熵加密段 ✓）"
	}
	if outFile != "" && len(hits) > 0 {
		var sb strings.Builder
		sb.WriteString("# 字符串反混淆结果\n")
		sb.WriteString(fmt.Sprintf("来源: %s   候选: %d   还原: %d\n\n", source, len(cands), len(hits)))
		for _, h := range hits {
			sb.WriteString(fmt.Sprintf("[%s]\n  原文: %s\n  明文: %s\n\n", h.how, h.raw, h.plain))
		}
		if err := os.WriteFile(outFile, []byte(sb.String()), 0o644); err == nil {
			res["完整结果"] = outFile
		}
	}
	return jsonString(res), len(hits) == 0
}
