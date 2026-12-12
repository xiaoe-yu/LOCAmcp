package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"archive/zip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "apk_info", Description: "分析 APK：包名/版本/SDK/权限 + 内容统计", InputSchema: obj(
		prop("path", "APK 路径", true)), Handler: toolApkInfo})
	reg(&Tool{Name: "apk_list", Description: "列出 APK 内所有条目", InputSchema: obj(
		prop("path", "APK 路径", true),
		prop("filter", "关键字过滤", false)), Handler: toolApkList})
	reg(&Tool{Name: "axml_dump", Description: "解析二进制 XML(AXML)，如 AndroidManifest.xml", InputSchema: obj(
		prop("path", "APK 路径 或 axml 文件", true),
		prop("entry", "APK 内条目，默认 AndroidManifest.xml", false),
		prop("limit", "最多元素数，默认200", false)), Handler: toolAxmlDump})

	reg(&Tool{Name: "dex_info", Description: "快速分析 DEX：版本/字符串/类/方法数量", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "APK 内第几个 dex，默认0(classes.dex)", false)), Handler: toolDexInfo})
	reg(&Tool{Name: "dex_classes", Description: "列出 DEX 中的类（支持分页/过滤，速度快）", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("offset", "起始下标", false),
		prop("limit", "返回数量，默认50", false),
		prop("filter", "类名关键字过滤", false)), Handler: toolDexClasses})
	reg(&Tool{Name: "dex_strings", Description: "列出/过滤 DEX 字符串池", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("offset", "起始下标", false),
		prop("limit", "返回数量，默认100", false),
		prop("filter", "关键字过滤", false)), Handler: toolDexStrings})
	reg(&Tool{Name: "dex_search", Description: "在 DEX 中快速搜索字符串/类名（返回命中与耗时）", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("keyword", "关键字", true),
		prop("limit", "最多返回，默认50", false)), Handler: toolDexSearch})
	reg(&Tool{Name: "dex_methods", Description: "列出某个类的方法名", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("class", "类名，如 Lcom/foo/Bar;", true),
		prop("limit", "最多返回，默认100", false)), Handler: toolDexMethods})

	reg(&Tool{Name: "apk_unzip", Description: "解包 APK 到目录", InputSchema: obj(
		prop("path", "APK 路径", true), prop("dest", "目标目录(可选)", false)), Handler: toolApkUnzip})
	reg(&Tool{Name: "apk_repack", Description: "把目录重新打包成 APK(zip，未签名)", InputSchema: obj(
		prop("dir", "源目录", true), prop("out", "输出 APK", true)), Handler: toolApkRepack})
	reg(&Tool{Name: "apk_replace", Description: "替换 APK 内某个文件（重写 zip，未签名）", InputSchema: obj(
		prop("apk", "APK 路径", true), prop("entry", "APK 内条目", true),
		prop("file", "替换用本地文件", true), prop("out", "输出(可选)", false)), Handler: toolApkReplace})
}

// ---------------- zip 公共 ----------------
func readZipEntryAll(zr *zip.ReadCloser, name string) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(rc)
		}
	}
	return nil, fmt.Errorf("未找到 %s", name)
}

func listDexNames(zr *zip.ReadCloser) []string {
	var names []string
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "classes") && strings.HasSuffix(f.Name, ".dex") {
			names = append(names, f.Name)
		}
	}
	sort.Strings(names)
	return names
}

// ---------------- APK ----------------
func toolApkInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	zr, err := zip.OpenReader(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer zr.Close()
	dex, so, res := 0, 0, 0
	var soList []string
	var total uint64
	for _, f := range zr.File {
		total += f.UncompressedSize64
		n := f.Name
		if strings.HasPrefix(n, "classes") && strings.HasSuffix(n, ".dex") {
			dex++
		} else if strings.HasSuffix(n, ".so") {
			so++
			if len(soList) < 15 {
				soList = append(soList, n)
			}
		} else if strings.HasPrefix(n, "res/") || strings.HasSuffix(n, ".arsc") {
			res++
		}
	}
	res0 := map[string]any{
		"path": p, "entries": len(zr.File), "uncompressedBytes": total,
		"dexCount": dex, "soCount": so, "soList": soList, "resourceEntries": res,
		"v1Signed": hasEntry(zr, "META-INF/MANIFEST.MF"),
	}
	// 签名信息：v1 证书文件摘要 + v2/v3 签名块检测（文件尾部魔数）
	sig := map[string]any{"v1Signed": res0["v1Signed"]}
	for _, zf := range zr.File {
		up := strings.ToUpper(zf.Name)
		if strings.HasPrefix(up, "META-INF/") && (strings.HasSuffix(up, ".RSA") || strings.HasSuffix(up, ".DSA") || strings.HasSuffix(up, ".EC")) {
			if b, err := readZipEntryAll(zr, zf.Name); err == nil && len(b) > 0 {
				h := sha256.Sum256(b)
				sig["v1CertFile"] = zf.Name
				sig["v1CertSha256"] = hex.EncodeToString(h[:])
			}
			break
		}
	}
	if fp, err := os.Open(p); err == nil {
		if fi, e := fp.Stat(); e == nil {
			tail := int64(1 << 20)
			if fi.Size() < tail {
				tail = fi.Size()
			}
			buf := make([]byte, tail)
			if _, e2 := fp.ReadAt(buf, fi.Size()-tail); e2 == nil || e2 == io.EOF {
				sig["v2orV3Signed"] = bytes.Contains(buf, []byte("APK Sig Block 42"))
			}
		}
		fp.Close()
	}
	res0["signature"] = sig

	if mf, err := readZipEntryAll(zr, "AndroidManifest.xml"); err == nil {
		if info, err2 := parseManifestInfo(mf); err2 == nil {
			res0["manifest"] = info
		}
	}
	return jsonString(res0), false
}

func hasEntry(zr *zip.ReadCloser, name string) bool {
	for _, f := range zr.File {
		if f.Name == name {
			return true
		}
	}
	return false
}

func toolApkList(args Args) (string, bool) {
	p := argString(args, "path")
	filter := argString(args, "filter")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	zr, err := zip.OpenReader(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer zr.Close()
	out := []string{}
	for _, f := range zr.File {
		if filter != "" && !strings.Contains(f.Name, filter) {
			continue
		}
		out = append(out, fmt.Sprintf("%-60s %d", f.Name, f.UncompressedSize64))
	}
	return jsonString(map[string]any{"count": len(out), "entries": out}), false
}

// ---------------- AXML ----------------
type axmlAttr struct {
	Name  string
	Value string
}
type axmlElem struct {
	Name  string
	Attrs []axmlAttr
}

func u16le(b []byte, o int) uint16 { return binary.LittleEndian.Uint16(b[o:]) }
func u32le(b []byte, o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }

func decodeLen8(b []byte, o int) (int, int) {
	v := int(b[o])
	if v&0x80 != 0 {
		return ((v & 0x7f) << 8) | int(b[o+1]), 2
	}
	return v, 1
}

func parseAXML(data []byte) ([]axmlElem, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("%s", "太小")
	}
	var strs []string
	els := []axmlElem{}
	off := 8
	for off+8 <= len(data) {
		ct := u16le(data, off)
		size := int(u32le(data, off+4))
		if size < 8 || off+size > len(data) {
			break
		}
		if ct == 0x0001 {
			headerSize := int(u16le(data, off+2))
			count := int(u32le(data, off+8))
			flags := u32le(data, off+16)
			strStart := int(u32le(data, off+20))
			utf8 := flags&0x100 != 0
			base := off + strStart
			strs = make([]string, count)
			for i := 0; i < count; i++ {
				so := int(u32le(data, off+headerSize+i*4))
				pos := base + so
				if pos >= len(data) {
					continue
				}
				if utf8 {
					_, n1 := decodeLen8(data, pos)
					blen, n2 := decodeLen8(data, pos+n1)
					s := pos + n1 + n2
					if s+blen <= len(data) {
						strs[i] = string(data[s : s+blen])
					}
				} else {
					l := int(u16le(data, pos))
					s := pos + 2
					if s+l*2 <= len(data) {
						runes := make([]rune, l)
						for j := 0; j < l; j++ {
							runes[j] = rune(u16le(data, s+j*2))
						}
						strs[i] = string(runes)
					}
				}
			}
		} else if ct == 0x0102 {
			nameIdx := u32le(data, off+20)
			attrStart := int(u16le(data, off+24))
			attrSize := int(u16le(data, off+26))
			attrCount := int(u16le(data, off+28))
			name := ""
			if int(nameIdx) < len(strs) {
				name = strs[nameIdx]
			}
			el := axmlElem{Name: name}
			ao := off + 16 + attrStart
			for i := 0; i < attrCount; i++ {
				a := ao + i*attrSize
				if a+20 > len(data) {
					break
				}
				ni := u32le(data, a+4)
				an := ""
				if int(ni) < len(strs) {
					an = strs[ni]
				}
				raw := u32le(data, a+8)
				val := ""
				if raw != 0xFFFFFFFF && int(raw) < len(strs) {
					val = strs[raw]
				} else {
					dt := data[a+15]
					dv := u32le(data, a+16)
					switch dt {
					case 0x03:
						if int(dv) < len(strs) {
							val = strs[dv]
						}
					case 0x10:
						val = fmt.Sprintf("%d", int32(dv))
					case 0x11:
						val = fmt.Sprintf("0x%x", dv)
					case 0x12:
						if dv != 0 {
							val = "true"
						} else {
							val = "false"
						}
					case 0x01:
						val = fmt.Sprintf("@0x%08x", dv)
					default:
						val = fmt.Sprintf("0x%x", dv)
					}
				}
				el.Attrs = append(el.Attrs, axmlAttr{an, val})
			}
			els = append(els, el)
		}
		off += size
	}
	return els, nil
}

func toolAxmlDump(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	var data []byte
	low := strings.ToLower(p)
	if strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".zip") {
		entry := argString(args, "entry")
		if entry == "" {
			entry = "AndroidManifest.xml"
		}
		zr, err := zip.OpenReader(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		defer zr.Close()
		d, err := readZipEntryAll(zr, entry)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		data = d
	} else {
		d, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		data = d
	}
	els, err := parseAXML(data)
	if err != nil {
		return jsonString(map[string]any{"error": "AXML 解析失败(可能是纯文本XML): " + err.Error()}), true
	}
	limit := argInt(args, "limit", 200)
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	out := []string{}
	for i, e := range els {
		if i >= limit {
			out = append(out, fmt.Sprintf("...共 %d 元素", len(els)))
			break
		}
		line := "<" + e.Name
		for _, a := range e.Attrs {
			line += " " + a.Name + "=\"" + a.Value + "\""
		}
		out = append(out, line+">")
	}
	return jsonString(map[string]any{"elements": len(els), "list": out}), false
}

func parseManifestInfo(data []byte) (map[string]any, error) {
	els, err := parseAXML(data)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	perms := []string{}
	for _, e := range els {
		get := func(k string) string {
			for _, a := range e.Attrs {
				if a.Name == k {
					return a.Value
				}
			}
			return ""
		}
		switch e.Name {
		case "manifest":
			out["package"] = get("package")
			out["versionName"] = get("versionName")
			out["versionCode"] = get("versionCode")
		case "uses-sdk":
			out["minSdk"] = get("minSdkVersion")
			out["targetSdk"] = get("targetSdkVersion")
		case "uses-permission", "permission":
			if n := get("name"); n != "" {
				perms = append(perms, n)
			}
		}
	}
	out["permissions"] = perms
	return out, nil
}

// ---------------- DEX（索引化，快速） ----------------
type dexFile struct {
	data []byte
	strN uint32
	strOff uint32
	typeN uint32
	typeOff uint32
	classN uint32
	classOff uint32
	methodN uint32
	methodOff uint32
	protoN    uint32
	protoOff  uint32
	fieldN    uint32
	fieldOff  uint32
}

func loadDex(path string, idx int) (*dexFile, string, error) {
	low := strings.ToLower(path)
	var data []byte
	name := filepath.Base(path)
	if strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".zip") {
		zr, err := zip.OpenReader(path)
		if err != nil {
			return nil, "", err
		}
		defer zr.Close()
		names := listDexNames(zr)
		if len(names) == 0 {
			return nil, "", fmt.Errorf("%s", "APK 内无 dex")
		}
		if idx < 0 || idx >= len(names) {
			idx = 0
		}
		name = names[idx]
		d, err := readZipEntryAll(zr, names[idx])
		if err != nil {
			return nil, "", err
		}
		data = d
	} else {
		d, err := os.ReadFile(path)
		if err != nil {
			return nil, "", err
		}
		data = d
	}
	if len(data) < 0x70 || string(data[:4]) != "dex\n" {
		return nil, "", fmt.Errorf("%s", "不是有效的 DEX")
	}
	df := &dexFile{data: data}
	df.strN = u32le(data, 0x38)
	df.strOff = u32le(data, 0x3c)
	df.typeN = u32le(data, 0x40)
	df.typeOff = u32le(data, 0x44)
	df.methodN = u32le(data, 0x58)
	df.methodOff = u32le(data, 0x5c)
	df.protoN = u32le(data, 0x48)
	df.protoOff = u32le(data, 0x4c)
	df.fieldN = u32le(data, 0x50)
	df.fieldOff = u32le(data, 0x54)
	df.classN = u32le(data, 0x60)
	df.classOff = u32le(data, 0x64)
	return df, name, nil
}

func (d *dexFile) readString(idx uint32) string {
	if idx >= d.strN {
		return ""
	}
	o := d.strOff + idx*4
	if int(o+4) > len(d.data) {
		return ""
	}
	// ★★ 2026-10-11 修 bug：原来把 string_data_item 的 uleb128 当作【字节长度】来读 ✗
	//   但那是【UTF-16 码元数】✗
	//     · 纯 ASCII 时两者相等 → 一直发现不了 ✗
	//     · 含中文/emoji 时就会【截断】✗
	//   实测（RikkaHub classes3.dex，36163 个串）：744 个被截断，
	//     且这 744 个【全部】含非 ASCII 字符 ✓ 100% 吻合 ✓
	//   影响最大的是 dex_search：搜中文会漏 ✗
	//   → 改用 dexStringAt（跳过 uleb128 后读到 0x00 为止 + MUTF-8 解码 ✓）
	//     MUTF-8 保证串内不出现裸 0x00，所以用 0x00 定串尾是安全的 ✓
	return dexStringAt(d.data, int(u32le(d.data, int(o))))
}

func (d *dexFile) typeName(typeIdx uint32) string {
	if typeIdx >= d.typeN {
		return ""
	}
	o := d.typeOff + typeIdx*4
	if int(o+4) > len(d.data) {
		return ""
	}
	return d.readString(u32le(d.data, int(o)))
}

func toolDexInfo(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	start := time.Now()
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	res := map[string]any{
		"file": name, "version": strings.TrimRight(string(df.data[4:7]), deob("IW3wXjZ4ZOwGi2Yy/OlZqLo=")),
		"stringIds": df.strN, "typeIds": df.typeN, "classDefs": df.classN, "methodIds": df.methodN,
		"sizeBytes": len(df.data),
		"elapsedMs": time.Since(start).Milliseconds(),
	}
	return jsonString(res), false
}

func toolDexClasses(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	start := time.Now()
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	filter := argString(args, "filter")
	off := argInt(args, "offset", 0)
	limit := argInt(args, "limit", 50)
	if limit <= 0 || limit > 5000 {
		limit = 50
	}
	// ★ 2026-10-25 修（P2-7 / P2-8）：
	//   ① 类数口径和 dex_xref 对齐 ✓ 两个工具都报 class_defs ✓ 类型数单独给一个字段 ✓
	//      （dex_xref 原来报的是 type_ids，比 class_defs 大 2~3 倍 ✗ 两个数打架 ✗）
	//   ② 命中数/截断标记补上 ✓ 原来只给"返回了几条"，被截断了也看不出来 ✗
	total := 0
	out := []string{}
	for i := uint32(0); i < df.classN; i++ {
		o := df.classOff + i*32
		if int(o+32) > len(df.data) {
			break
		}
		cname := df.typeName(u32le(df.data, int(o)))
		if filter != "" && !strings.Contains(cname, filter) {
			continue
		}
		total++
		if total <= off {
			continue
		}
		if len(out) < limit {
			out = append(out, cname)
		}
	}
	truncated := total-off > len(out)
	res := dexClassesOut{
		File: name, TotalClasses: df.classN, TypeIDs: df.typeN,
		Matched: total, Returned: len(out), Truncated: truncated,
		Offset: off, Limit: limit, Classes: out,
		ElapsedMs: time.Since(start).Milliseconds(),
		Explain:   "类数 = class_defs ✓（和 dex_xref 的统计口径一致 ✓）类型数 = type_ids 表大小 ✓（含被引用到的外部类型，所以比类数大得多，这是正常的 ✓）",
	}
	if truncated {
		res.Note = fmt.Sprintf("结果已截断：共匹配 %d 个类，这里从第 %d 个开始只给了 %d 个 ✓（调大 limit ✓ 或用 offset 翻页 ✓）", total, off, len(out))
	}
	return jsonString(res), false
}

// dexClassesOut dex_classes 的输出（struct 保证顺序 ✓ 计数与截断标记在前 ✓）
type dexClassesOut struct {
	File         string   `json:"file"`
	TotalClasses uint32   `json:"totalClasses"`
	TypeIDs      uint32   `json:"类型数"`
	Matched      int      `json:"匹配类数"`
	Returned     int      `json:"returned"`
	Truncated    bool     `json:"truncated"`
	Note         string   `json:"note,omitempty"`
	Explain      string   `json:"说明"`
	Offset       int      `json:"offset"`
	Limit        int      `json:"limit"`
	Classes      []string `json:"classes"`
	ElapsedMs    int64    `json:"elapsedMs"`
}

func toolDexStrings(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	start := time.Now()
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	filter := argString(args, "filter")
	off := argInt(args, "offset", 0)
	limit := argInt(args, "limit", 100)
	if limit <= 0 || limit > 10000 {
		limit = 100
	}
	// ★ 2026-10-25 修（P2-8）：补 匹配数 / 截断标记 ✓ 原来被截断了完全看不出来 ✗
	total := 0
	out := []string{}
	for i := uint32(0); i < df.strN; i++ {
		s := df.readString(i)
		if filter != "" && !strings.Contains(s, filter) {
			continue
		}
		total++
		if total <= off {
			continue
		}
		if len(out) < limit {
			out = append(out, s)
		}
	}
	truncated := total-off > len(out)
	res := dexStringsOut{
		File: name, TotalStrings: df.strN, Matched: total,
		Returned: len(out), Truncated: truncated,
		Offset: off, Limit: limit, Strings: out,
		ElapsedMs: time.Since(start).Milliseconds(),
	}
	if truncated {
		res.Note = fmt.Sprintf("结果已截断：共匹配 %d 条字符串，这里从第 %d 条开始只给了 %d 条 ✓（调大 limit ✓ 或用 offset 翻页 ✓ 想看具体关键词就直接加 filter ✓）", total, off, len(out))
	}
	return jsonString(res), false
}

// dexStringsOut dex_strings 的输出（struct 保证顺序 ✓ 截断提示紧跟计数 ✓）
type dexStringsOut struct {
	File         string   `json:"file"`
	TotalStrings uint32   `json:"totalStrings"`
	Matched      int      `json:"匹配数"`
	Returned     int      `json:"returned"`
	Truncated    bool     `json:"truncated"`
	Note         string   `json:"note,omitempty"`
	Offset       int      `json:"offset"`
	Limit        int      `json:"limit"`
	Strings      []string `json:"strings"`
	ElapsedMs    int64    `json:"elapsedMs"`
}

func toolDexSearch(args Args) (string, bool) {
	p := argString(args, "path")
	kw := argString(args, "keyword")
	if p == "" || kw == "" {
		return jsonString(map[string]any{"error": "需要 path 与 keyword"}), true
	}
	start := time.Now()
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	limit := argInt(args, "limit", 50)
	if limit <= 0 || limit > 2000 {
		limit = 50
	}
	strHits := []string{}
	// 字符串池搜索
	for i := uint32(0); i < df.strN; i++ {
		if len(strHits) >= limit {
			break
		}
		s := df.readString(i)
		if strings.Contains(s, kw) {
			strHits = append(strHits, s)
		}
	}
	// 类名搜索
	classHits := []string{}
	for i := uint32(0); i < df.classN; i++ {
		if len(classHits) >= limit {
			break
		}
		o := df.classOff + i*32
		cname := df.typeName(u32le(df.data, int(o)))
		if strings.Contains(cname, kw) {
			classHits = append(classHits, cname)
		}
	}
	return jsonString(map[string]any{
		"file": name, "keyword": kw,
		"stringHits": len(strHits), "classHits": len(classHits),
		"strings": strHits, "classes": classHits,
		"elapsedMs": time.Since(start).Milliseconds(),
	}), false
}

func readUleb128(b []byte, pos int) (uint32, int) {
	var v uint32
	shift := 0
	for pos < len(b) {
		c := b[pos]
		pos++
		v |= uint32(c&0x7f) << shift
		if c&0x80 == 0 {
			break
		}
		shift += 7
	}
	return v, pos
}

func toolDexMethods(args Args) (string, bool) {
	p := argString(args, "path")
	cls := argString(args, "class")
	if p == "" || cls == "" {
		return jsonString(map[string]any{"error": "需要 path 与 class"}), true
	}
	start := time.Now()
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	limit := argInt(args, "limit", 100)
	// 找类
	for i := uint32(0); i < df.classN; i++ {
		o := df.classOff + i*32
		if int(o+32) > len(df.data) {
			break
		}
		cname := df.typeName(u32le(df.data, int(o)))
		if cname != cls && !strings.Contains(cname, cls) {
			continue
		}
		classDataOff := u32le(df.data, int(o+24))
		if classDataOff == 0 {
			return jsonString(map[string]any{"file": name, "class": cname, "methods": []string{}, "note": "该类无方法数据"}), false
		}
		pos := int(classDataOff)
		staticFields, pos := readUleb128(df.data, pos)
		instFields, pos := readUleb128(df.data, pos)
		directMethods, pos := readUleb128(df.data, pos)
		virtualMethods, pos := readUleb128(df.data, pos)
		// 跳过字段
		for i := uint32(0); i < staticFields+instFields; i++ {
			_, pos = readUleb128(df.data, pos)
			_, pos = readUleb128(df.data, pos)
		}
		methods := []string{}
		var cur uint32
		for i := uint32(0); i < directMethods+virtualMethods; i++ {
			// ★★ 2026-10-11 修 bug：direct_methods 与 virtual_methods 是
			//   【两条独立的差值链】✗ 进入 virtual 时必须把累加值归零 ✓
			//   原实现接着 direct 的累加值往下加 ✗
			//   实测影响（RikkaHub 三个 dex，用"方法所属的类是否等于正在遍历的类"判定）：
			//     classes.dex   虚方法 20432 个 → 87.2% 名字错 ✗
			//     classes2.dex  虚方法 34780 个 → 92.9% 名字错 ✗
			//     classes3.dex  虚方法 12142 个 → 93.9% 名字错 ✗
			//   也就是说：问"某个类有哪些方法"，虚方法部分基本全是错的 ✓
			if i == directMethods {
				cur = 0
			}
			diff, p2 := readUleb128(df.data, pos)
			_, pos = readUleb128(df.data, p2)
			_, pos = readUleb128(df.data, pos) // code_off
			cur += diff
			// method_ids: class u16, proto u16, name u32
			mo := df.methodOff + cur*8
			if int(mo+8) <= len(df.data) {
				nm := df.readString(u32le(df.data, int(mo+4)))
				methods = append(methods, nm)
			}
			if len(methods) >= limit {
				break
			}
		}
		return jsonString(map[string]any{"file": name, "class": cname, "direct": directMethods, "virtual": virtualMethods, "methodsShown": len(methods), "methods": methods, "elapsedMs": time.Since(start).Milliseconds()}), false
	}
	return jsonString(map[string]any{"error": "未找到类: " + cls}), true
}

// ---------------- 解包/打包/替换 ----------------
func toolApkUnzip(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	dest := argString(args, "dest")
	if dest == "" {
		dest = filepath.Join(workDir(), "apk_out", strings.TrimSuffix(filepath.Base(p), ".apk"))
	}
	zr, err := zip.OpenReader(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer zr.Close()
	count := 0
	for _, f := range zr.File {
		target := filepath.Join(dest, f.Name)
		if f.FileInfo().IsDir() {
			os.MkdirAll(target, 0o755)
			continue
		}
		os.MkdirAll(filepath.Dir(target), 0o755)
		rc, err := f.Open()
		if err != nil {
			continue
		}
		out, err := os.Create(target)
		if err != nil {
			rc.Close()
			continue
		}
		io.Copy(out, rc)
		out.Close()
		rc.Close()
		count++
	}
	return jsonString(map[string]any{"ok": true, "dest": dest, "files": count}), false
}

func toolApkRepack(args Args) (string, bool) {
	dir := argString(args, "dir")
	out := argString(args, "out")
	if dir == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 dir 与 out"}), true
	}
	f, err := os.Create(out)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	zw := zip.NewWriter(f)
	count := 0
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		w, err := zw.Create(rel)
		if err != nil {
			return nil
		}
		in, err := os.Open(path)
		if err != nil {
			return nil
		}
		io.Copy(w, in)
		in.Close()
		count++
		return nil
	})
	zw.Close()
	f.Close()
	return jsonString(map[string]any{"ok": true, "out": out, "files": count, "note": "未签名，安装前需重新签名(Android7+ 建议 v2)"}), false
}

func toolApkReplace(args Args) (string, bool) {
	apk := argString(args, "apk")
	entry := argString(args, "entry")
	file := argString(args, "file")
	out := argString(args, "out")
	if apk == "" || entry == "" || file == "" {
		return jsonString(map[string]any{"error": "需要 apk、entry、file"}), true
	}
	if out == "" {
		out = strings.TrimSuffix(apk, ".apk") + ".mod.apk"
	}
	repl, err := os.ReadFile(file)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	zr, err := zip.OpenReader(apk)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer zr.Close()
	of, err := os.Create(out)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	zw := zip.NewWriter(of)
	found := false
	for _, f := range zr.File {
		w, err := zw.Create(f.Name)
		if err != nil {
			continue
		}
		if f.Name == entry {
			w.Write(repl)
			found = true
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		io.Copy(w, rc)
		rc.Close()
	}
	zw.Close()
	of.Close()
	return jsonString(map[string]any{"ok": true, "out": out, "replaced": found, "note": "未签名，需重新签名后才能安装"}), false
}
