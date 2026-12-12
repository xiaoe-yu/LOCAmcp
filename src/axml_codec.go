package main

// ============================================================================
// axml_codec.go —— ★ AXML 编解码：二进制 AXML ⇄ 标准文本 XML（2026-10-11 新增）
// ------------------------------------------------------------
// 解决什么问题：
//   · 改 AndroidManifest.xml 原来只能走 apktool 全量解码（慢，且有时会失败）✗
//   · 原有 axml_dump 输出是【扁平的有损预览】✗ 没法回编译 ✗
//   · 现在：axml_decode 出标准 XML → 你改 → axml_build 编回二进制 ✓
//
// ★★ 写 AXML 最容易错的地方（已用真实清单逐条验证 ✓ 见 08-逆向解析踩坑记录.txt）：
//   ① 资源映射表 resourceIds[i] 与字符串池下标 i 【一一对应】✗ 不是"按ID升序随便放" ✗
//      实测真实清单：string[0]="theme" ↔ 0x01010000、string[3]="name" ↔ 0x01010003 ✓
//      所以写的时候必须：
//        · 把"有资源 ID 的属性名"按 ID 升序放到字符串池【最前面】✓
//        · resourceIds[i] 与 string[i] 严格对齐 ✓
//   ② 属性光有名字不够 ✗ 系统是按【资源 ID】识别属性的 ✗
//      而 AXML 里属性的 name 字段是【字符串池下标】，所以才有资源映射表这一层 ✓
//   ③ 命名空间要显式发 START_NAMESPACE / END_NAMESPACE 块 ✗
//      而且所有 START_NAMESPACE 必须集中在【所有元素之前】✓
//   ④ 字符串池用 UTF-8 时，长度写两个：先 UTF-16 码元数、再字节数 ✗ 少一个就全乱 ✗
// ============================================================================

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ---- 常量 ----
const (
	axmlTypeXML        = 0x0003
	axmlTypeStringPool = 0x0001
	axmlTypeResMap     = 0x0180
	axmlTypeStartNS    = 0x0100
	axmlTypeEndNS      = 0x0101
	axmlTypeStartEl    = 0x0102
	axmlTypeEndEl      = 0x0103
	axmlTypeCData      = 0x0104

	// Res_value 数据类型
	dtNull          = 0x00
	dtReference     = 0x01
	dtString        = 0x03
	dtFloat         = 0x04
	dtIntDec        = 0x10
	dtIntHex        = 0x11
	dtIntBoolean    = 0x12
	dtIntColorARGB8 = 0x1C
)

// ---- 数据模型 ----

type axAttr struct {
	ns       string // 命名空间 URI（android: 属性就是 android 的 URI）
	name     string
	rawValue string // 原始文本值（可能为空）
	dataType uint8
	data     uint32
	strValue string // 当 data 指向字符串池时的解析值
}

type axNode struct {
	name     string
	ns       string
	attrs    []axAttr
	children []*axNode
	text     string
	isText   bool
}

func init() {
	reg(&Tool{
		Name:        "axml_decode",
		Description: "★ 二进制 AndroidManifest.xml（AXML）→ 标准文本 XML ✓ 可以直接改，改完用 axml_build 编回去 ✓ 比 axml_dump 完整（保留嵌套结构/命名空间/属性类型 ✓）",
		InputSchema: obj(
			prop("path", "APK 路径，或直接的 AXML 文件路径", true),
			prop("entry", "APK 里的条目名（默认 AndroidManifest.xml ✓）", false),
			prop("out", "输出文本 XML 路径（不填只返回内容 ✓）", false),
			prop("limit", "返回的 XML 最多多少字符（默认 6000 ✓ 要全文就调大，或传 out 落盘拿完整文件 ✓）", false),
		),
		Handler: toolAxmlDecode,
	})
	reg(&Tool{
		Name:        "axml_build",
		Description: "★★ 标准文本 XML → 二进制 AXML（写回 APK 用 ✓）内置 1599 个 android 属性 ID（实测自 android.jar ✓）改完清单后：axml_build → apk_replace → apk_zipalign → apk_sign_v2 ✓",
		InputSchema: obj(
			prop("xml", "文本 XML 路径（一般是 axml_decode 出来的，或自己写的 ✓）", true),
			prop("out", "输出的二进制 AXML 路径", true),
			prop("ref", "参考用的原 AXML（可选 ✓ 给了就用它的属性→ID 映射，更保险 ✓）", false),
		),
		Handler: toolAxmlBuild,
	})
}

// ============================================================================
// 一、二进制 AXML → 树
// ============================================================================

func axmlDecodeLen8(b []byte, o int) (int, int) {
	if o >= len(b) {
		return 0, 0
	}
	v := int(b[o])
	if v&0x80 != 0 {
		if o+1 >= len(b) {
			return 0, 1
		}
		return ((v & 0x7f) << 8) | int(b[o+1]), 2
	}
	return v, 1
}

// axmlReadStringPool 解析 ResStringPool，返回所有字符串
func axmlReadStringPool(data []byte, off int) []string {
	if off+28 > len(data) {
		return nil
	}
	hdrSize := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
	count := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
	flags := binary.LittleEndian.Uint32(data[off+16 : off+20])
	strStart := int(binary.LittleEndian.Uint32(data[off+20 : off+24]))
	utf8 := flags&0x100 != 0
	base := off + strStart
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		p := off + hdrSize + i*4
		if p+4 > len(data) {
			out = append(out, "")
			continue
		}
		pos := base + int(binary.LittleEndian.Uint32(data[p:p+4]))
		if pos < 0 || pos >= len(data) {
			out = append(out, "")
			continue
		}
		if utf8 {
			_, n1 := axmlDecodeLen8(data, pos)
			pos += n1
			bl, n2 := axmlDecodeLen8(data, pos)
			pos += n2
			end := pos + bl
			if end > len(data) {
				end = len(data)
			}
			out = append(out, string(data[pos:end]))
		} else {
			if pos+2 > len(data) {
				out = append(out, "")
				continue
			}
			n := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if n&0x8000 != 0 {
				if pos+2 > len(data) {
					out = append(out, "")
					continue
				}
				n = ((n & 0x7fff) << 16) | int(binary.LittleEndian.Uint16(data[pos:pos+2]))
				pos += 2
			}
			end := pos + n*2
			if end > len(data) {
				end = len(data)
			}
			var u16s []uint16
			for i := pos; i+1 < end; i += 2 {
				u16s = append(u16s, binary.LittleEndian.Uint16(data[i:i+2]))
			}
			out = append(out, string(utf16.Decode(u16s)))
		}
	}
	return out
}

// axmlParse 解析二进制 AXML 成树；同时把命名空间前缀→URI 一起带出来
func axmlParse(data []byte) (root *axNode, prefixes map[string]string, err error) {
	if len(data) < 8 || binary.LittleEndian.Uint16(data[0:2]) != axmlTypeXML {
		return nil, nil, fmt.Errorf("不是 AXML ✗（头 2 字节应为 0x0003）")
	}
	prefixes = map[string]string{}
	prefixToURI := map[string]string{}
	strOf := func(i uint32) string { return "" }

	var stack []*axNode
	var top *axNode

	off := 8
	for off+8 <= len(data) {
		ct := binary.LittleEndian.Uint16(data[off : off+2])
		hdrSize := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		size := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if size < 8 || off+size > len(data) {
			break
		}
		switch ct {
		case axmlTypeStringPool:
			pool := axmlReadStringPool(data, off)
			strOf = func(i uint32) string {
				if int(i) < len(pool) {
					return pool[i]
				}
				return ""
			}
		case axmlTypeResMap:
			// 资源映射表：本条工具解码时用不到（属性名靠字符串池就够了 ✓）
		case axmlTypeStartNS:
			if hdrSize+8 <= size {
				pre := strOf(binary.LittleEndian.Uint32(data[off+hdrSize+4 : off+hdrSize+8]))
				uri := strOf(binary.LittleEndian.Uint32(data[off+hdrSize+8 : off+hdrSize+12]))
				prefixToURI[pre] = uri
			}
		case axmlTypeStartEl:
			if hdrSize+20 > size {
				break
			}
			ns := strOf(binary.LittleEndian.Uint32(data[off+hdrSize : off+hdrSize+4]))
			name := strOf(binary.LittleEndian.Uint32(data[off+hdrSize+4 : off+hdrSize+8]))
			attrStart := int(binary.LittleEndian.Uint16(data[off+hdrSize+8 : off+hdrSize+10]))
			attrSize := int(binary.LittleEndian.Uint16(data[off+hdrSize+10 : off+hdrSize+12]))
			attrCount := int(binary.LittleEndian.Uint16(data[off+hdrSize+12 : off+hdrSize+14]))
			if attrSize <= 0 {
				attrSize = 20
			}
			n := &axNode{name: name, ns: ns}
			ap := off + hdrSize + attrStart
			for i := 0; i < attrCount; i++ {
				p := ap + i*attrSize
				if p+20 > off+size || p+20 > len(data) {
					break
				}
				a := axAttr{
					ns:       strOf(binary.LittleEndian.Uint32(data[p : p+4])),
					name:     strOf(binary.LittleEndian.Uint32(data[p+4 : p+8])),
					rawValue: "",
				}
				rv := binary.LittleEndian.Uint32(data[p+8 : p+12])
				if rv != 0xFFFFFFFF {
					a.rawValue = strOf(rv)
				}
				a.dataType = data[p+15]
				a.data = binary.LittleEndian.Uint32(data[p+16 : p+20])
				if a.dataType == dtString && a.data != 0xFFFFFFFF {
					a.strValue = strOf(a.data)
				}
				n.attrs = append(n.attrs, a)
			}
			if len(stack) == 0 {
				if root == nil {
					root = n
				}
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
			top = n
			_ = top
		case axmlTypeEndEl:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case axmlTypeCData:
			if hdrSize+8 <= size && len(stack) > 0 {
				t := strOf(binary.LittleEndian.Uint32(data[off+hdrSize+4 : off+hdrSize+8]))
				if strings.TrimSpace(t) != "" {
					n := &axNode{isText: true, text: t}
					p := stack[len(stack)-1]
					p.children = append(p.children, n)
				}
			}
		}
		off += size
	}
	if root == nil {
		return nil, nil, fmt.Errorf("没解析出任何元素 ✗")
	}
	for k, v := range prefixToURI {
		prefixes[k] = v
	}
	return root, prefixes, nil
}

// ============================================================================
// 二、树 → 文本 XML
// ============================================================================

func axmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}

// axmlAttrValueText 把属性的类型化值还原成文本
func axmlAttrValueText(a axAttr) string {
	switch a.dataType {
	case dtString:
		if a.strValue != "" {
			return a.strValue
		}
		return a.rawValue
	case dtIntBoolean:
		if a.data != 0 {
			return "true"
		}
		return "false"
	case dtIntDec:
		return strconv.FormatInt(int64(int32(a.data)), 10)
	case dtIntHex:
		return fmt.Sprintf("0x%x", a.data)
	case dtReference:
		return fmt.Sprintf("@0x%08x", a.data)
	case dtFloat:
		// ★ AXML 的浮点存的是【原始 IEEE754 位】✗ 不是 16.16 定点数 ✗
		//   我第一版按定点算（int32(data)/65536）→ 解出来全是错值 ✗（实测踩过 ✓）
		return strconv.FormatFloat(float64(math.Float32frombits(a.data)), 'g', -1, 32)
	case dtIntColorARGB8:
		return fmt.Sprintf("#%08x", a.data)
	case dtNull:
		return ""
	}
	if a.rawValue != "" {
		return a.rawValue
	}
	return fmt.Sprintf("0x%x", a.data)
}

func axmlRender(n *axNode, prefixToURI map[string]string, uriToPrefix map[string]string, sb *strings.Builder, depth int) {
	ind := strings.Repeat("  ", depth)
	if n.isText {
		sb.WriteString(ind + axmlEscape(n.text) + "\n")
		return
	}
	sb.WriteString(ind + "<" + n.name)
	// 本节点新引入的命名空间声明
	declared := []string{}
	for _, a := range n.attrs {
		if a.ns == "http://www.w3.org/2000/xmlns/" || a.name == "xmlns" {
			// 这类属性在解码时一般不会作为普通属性出现，兜底处理
			continue
		}
	}
	_ = declared
	for _, a := range n.attrs {
		pre := ""
		if a.ns != "" {
			if p, ok := uriToPrefix[a.ns]; ok {
				pre = p + ":"
			}
		}
		val := axmlAttrValueText(a)
		// 有 rawValue 且与类型化值不同时，优先用 rawValue（更贴近原意 ✓）
		if a.rawValue != "" && a.dataType == dtString {
			val = a.rawValue
		}
		sb.WriteString(fmt.Sprintf(" %s%s=%q", pre, a.name, axmlEscape(val)))
	}
	if len(n.children) == 0 {
		sb.WriteString("/>\n")
		return
	}
	sb.WriteString(">\n")
	for _, c := range n.children {
		axmlRender(c, prefixToURI, uriToPrefix, sb, depth+1)
	}
	sb.WriteString(ind + "</" + n.name + ">\n")
}

// axmlToText 二进制 AXML → 文本 XML
func axmlToText(data []byte) (string, error) {
	root, prefixes, err := axmlParse(data)
	if err != nil {
		return "", err
	}
	// 反查 URI → 前缀
	uriToPrefix := map[string]string{}
	for p, u := range prefixes {
		if u != "" {
			uriToPrefix[u] = p
		}
	}
	// 保证 android 命名空间有前缀（真实清单都用 android ✓）
	var androidURI = "http://schemas.android.com/apk/res/android"
	nsDecls := []string{}
	seen := map[string]bool{}
	for _, a := range root.attrs {
		if a.ns != "" && !seen[a.ns] {
			seen[a.ns] = true
		}
	}
	// 收集整棵树用到的命名空间
	var collect func(n *axNode)
	collect = func(n *axNode) {
		for _, a := range n.attrs {
			if a.ns != "" && !seen[a.ns] {
				seen[a.ns] = true
			}
		}
		for _, c := range n.children {
			collect(c)
		}
	}
	collect(root)
	for u := range seen {
		p, ok := uriToPrefix[u]
		if !ok || p == "" {
			if u == androidURI {
				p = "android"
			} else {
				p = "ns"
			}
		}
		nsDecls = append(nsDecls, fmt.Sprintf("xmlns:%s=%q", p, u))
		uriToPrefix[u] = p
	}
	sort.Strings(nsDecls)

	var sb strings.Builder
	sb.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
	// 根元素的命名空间声明手工拼进去
	if len(nsDecls) == 0 {
		axmlRender(root, prefixes, uriToPrefix, &sb, 0)
	} else {
		sb.WriteString("<" + root.name)
		for _, d := range nsDecls {
			sb.WriteString(" " + d)
		}
		for _, a := range root.attrs {
			pre := ""
			if a.ns != "" {
				if p, ok := uriToPrefix[a.ns]; ok {
					pre = p + ":"
				}
			}
			val := axmlAttrValueText(a)
			if a.rawValue != "" && a.dataType == dtString {
				val = a.rawValue
			}
			sb.WriteString(fmt.Sprintf(" %s%s=%q", pre, a.name, axmlEscape(val)))
		}
		if len(root.children) == 0 {
			sb.WriteString("/>\n")
		} else {
			sb.WriteString(">\n")
			for _, c := range root.children {
				axmlRender(c, prefixes, uriToPrefix, &sb, 1)
			}
			sb.WriteString("</" + root.name + ">\n")
		}
	}
	return sb.String(), nil
}

// ============================================================================
// 三、文本 XML → 树
// ============================================================================

func axmlParseText(text string) (*axNode, map[string]string, error) {
	dec := xml.NewDecoder(strings.NewReader(text))
	var root *axNode
	var stack []*axNode
	nsURI := map[string]string{} // prefix → URI
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &axNode{name: t.Name.Local, ns: t.Name.Space}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" {
					nsURI[a.Name.Local] = a.Value
					continue
				}
				if a.Name.Space == "" && a.Name.Local == "xmlns" {
					nsURI[""] = a.Value
					continue
				}
				n.attrs = append(n.attrs, axAttr{
					ns:       a.Name.Space,
					name:     a.Name.Local,
					rawValue: a.Value,
				})
			}
			if len(stack) == 0 {
				if root == nil {
					root = n
				}
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			s := strings.TrimSpace(string(t))
			if s != "" && len(stack) > 0 {
				p := stack[len(stack)-1]
				p.children = append(p.children, &axNode{isText: true, text: s})
			}
		}
	}
	if root == nil {
		return nil, nil, fmt.Errorf("文本 XML 里没解析出根元素 ✗")
	}
	return root, nsURI, nil
}

// axDataForType 按【指定的类型】把文本算成 Res_value 的 data 字段
// ★ 用途：ref 指定了类型（尤其 float/reference/color）时，必须按该类型重算 ✗
//   不能沿用"猜类型"阶段算出来的值 ✗（实测：float 会被当成整数 ✓）
func axDataForType(v string, dt uint8) uint32 {
	switch dt {
	case dtFloat:
		if f, err := strconv.ParseFloat(v, 32); err == nil {
			return math.Float32bits(float32(f))
		}
	case dtIntDec:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return uint32(int32(n))
		}
	case dtIntHex:
		h := strings.TrimPrefix(strings.TrimPrefix(v, "0x"), "0X")
		if n, err := strconv.ParseUint(h, 16, 32); err == nil {
			return uint32(n)
		}
	case dtIntBoolean:
		if v == "true" {
			return 0xFFFFFFFF
		}
		return 0
	case dtReference:
		h := strings.TrimPrefix(strings.TrimPrefix(v, "@0x"), "@0X")
		h = strings.TrimPrefix(h, "@")
		if n, err := strconv.ParseUint(h, 16, 32); err == nil {
			return uint32(n)
		}
	case dtIntColorARGB8:
		if n, err := strconv.ParseUint(strings.TrimPrefix(v, "#"), 16, 32); err == nil {
			return uint32(n)
		}
	}
	return 0
}

// axInferTyped 根据文本猜 Res_value 的类型与数据
func axInferTyped(v string) (uint8, uint32) {
	switch v {
	case "true":
		return dtIntBoolean, 0xFFFFFFFF
	case "false":
		return dtIntBoolean, 0
	}
	if strings.HasPrefix(v, "@0x") || strings.HasPrefix(v, "@0X") {
		if n, err := strconv.ParseUint(v[3:], 16, 32); err == nil {
			return dtReference, uint32(n)
		}
	}
	if strings.HasPrefix(v, "#") && (len(v) == 7 || len(v) == 9) {
		if n, err := strconv.ParseUint(v[1:], 16, 32); err == nil {
			return dtIntColorARGB8, uint32(n)
		}
	}
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X") {
		if n, err := strconv.ParseUint(v[2:], 16, 32); err == nil {
			return dtIntHex, uint32(n)
		}
	}
	if len(v) > 0 && (v[0] == '-' || (v[0] >= '0' && v[0] <= '9')) {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= -2147483648 && n <= 2147483647 {
			return dtIntDec, uint32(int32(n))
		}
	}
	return dtString, 0xFFFFFFFF
}

// ============================================================================
// 四、树 → 二进制 AXML
// ============================================================================

type axPoolWriter struct {
	list   []string
	idx    map[string]int
	newIdx []int // 每个字符串是否"带资源 ID"（用于资源映射表）
	ids    []uint32
}

func newPoolWriter() *axPoolWriter {
	return &axPoolWriter{idx: map[string]int{}, newIdx: nil, ids: nil}
}

func (p *axPoolWriter) add(s string) int {
	if i, ok := p.idx[s]; ok {
		return i
	}
	i := len(p.list)
	p.list = append(p.list, s)
	p.idx[s] = i
	return i
}

// axmlBuild 文本 → 二进制 AXML
// refMap：可选的"属性名 → 资源 ID"映射（来自参考 AXML 或内置表 ✓）
func axmlBuild(text string, refMap map[string]uint32, refTypes map[string][]uint8) ([]byte, error) {
	root, nsURI, err := axmlParseText(text)
	if err != nil {
		return nil, err
	}

	// ---- 1) 收集"有资源 ID 的属性名"，按 ID 升序放到最前面 ✓ ----
	type idName struct {
		name string
		id   uint32
	}
	var withID []idName
	seenName := map[string]bool{}
	var walkAttrs func(n *axNode)
	walkAttrs = func(n *axNode) {
		if n.isText {
			return
		}
		for _, a := range n.attrs {
			if seenName[a.name] {
				continue
			}
			seenName[a.name] = true
			if id, ok := refMap[a.name]; ok {
				withID = append(withID, idName{a.name, id})
			}
		}
		for _, c := range n.children {
			walkAttrs(c)
		}
	}
	walkAttrs(root)
	sort.Slice(withID, func(i, j int) bool { return withID[i].id < withID[j].id })

	pool := newPoolWriter()
	// 先把带 ID 的属性名按 ID 升序放进池子 ✓ 保证 resourceIds[i] 与 string[i] 对齐 ✓
	for _, e := range withID {
		pool.add(e.name)
	}
	resIDs := make([]uint32, 0, len(withID))
	for _, e := range withID {
		resIDs = append(resIDs, e.id)
	}

	// ---- 2) 收集其余字符串 ----
	uriIdx := map[string]int{}
	// 命名空间 URI
	for _, u := range nsURI {
		if u == "" {
			continue
		}
		if _, ok := uriIdx[u]; !ok {
			uriIdx[u] = pool.add(u)
		}
	}
	var collect func(n *axNode)
	collect = func(n *axNode) {
		if n.isText {
			pool.add(n.text)
			return
		}
		pool.add(n.name)
		if n.ns != "" {
			if _, ok := uriIdx[n.ns]; !ok {
				uriIdx[n.ns] = pool.add(n.ns)
			}
		}
		for _, a := range n.attrs {
			pool.add(a.name)
			// ★★ 属性值也必须在这里就登记 ✗
			//   我第一版是在"发射节点"时才 pool.add(值) ✗
			//   但字符串池块【早就序列化完了】✗ → 池子里没有这个值 → 取到空串 ✗
			//   表现：aapt2 dump 出来 versionName="" package="" 全是空 ✓
			if a.rawValue != "" {
				pool.add(a.rawValue)
			}
			if a.ns != "" {
				if _, ok := uriIdx[a.ns]; !ok {
					uriIdx[a.ns] = pool.add(a.ns)
				}
			}
		}
		for _, c := range n.children {
			collect(c)
		}
	}
	collect(root)

	// ---- 2b) 命名空间前缀也要先登记 ✗（同一个坑：晚加 = 池子里没有 = 前缀变空串 ✓）----
	uriToPrefix := map[string]string{}
	for p, u := range nsURI {
		if u != "" {
			uriToPrefix[u] = p
		}
	}
	for u := range uriIdx {
		pre := uriToPrefix[u]
		if pre == "" {
			if u == "http://schemas.android.com/apk/res/android" {
				pre = "android"
			} else {
				pre = "ns"
			}
			uriToPrefix[u] = pre
		}
		pool.add(pre)
	}

	// ---- 3) 字符串池块（★ 必须在所有字符串都登记完之后再造 ✗）----
	poolChunk := axmlBuildPoolChunk(pool.list)

	// ---- 4) 资源映射表块 ----
	var resMapChunk []byte
	if len(resIDs) > 0 {
		resMapChunk = make([]byte, 8+len(resIDs)*4)
		binary.LittleEndian.PutUint16(resMapChunk[0:2], axmlTypeResMap)
		binary.LittleEndian.PutUint16(resMapChunk[2:4], 8)
		binary.LittleEndian.PutUint32(resMapChunk[4:8], uint32(len(resMapChunk)))
		for i, id := range resIDs {
			binary.LittleEndian.PutUint32(resMapChunk[8+i*4:], id)
		}
	}

	// ---- 5) 节点块 ----
	var body bytes.Buffer
	// 命名空间：全部集中在最前面 ✓
	// （uriToPrefix 已在上面算好并用进字符串池了 ✓ 这里不再重复声明 ✗）
	var uris []string
	for u := range uriIdx {
		uris = append(uris, u)
	}
	sort.Strings(uris)
	for _, u := range uris {
		pre := uriToPrefix[u]
		if pre == "" {
			if u == "http://schemas.android.com/apk/res/android" {
				pre = "android"
			} else {
				pre = "ns"
			}
		}
		body.Write(axmlNodeChunk(axmlTypeStartNS, 16, 24, 24, func(b []byte) {
			binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF) // lineNumber
			binary.LittleEndian.PutUint32(b[4:8], 0xFFFFFFFF) // comment
			binary.LittleEndian.PutUint32(b[8:12], uint32(pool.add(pre)))
			binary.LittleEndian.PutUint32(b[12:16], uint32(uriIdx[u]))
		}))
	}
	attrSeq := map[string]int{} // 同名属性出现次数计数（用于与 ref 的类型按序对齐 ✓）
	var emit func(n *axNode)
	emit = func(n *axNode) {
		if n.isText {
			body.Write(axmlNodeChunk(axmlTypeCData, 16, 28, 28, func(b []byte) {
				binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF)
				binary.LittleEndian.PutUint32(b[4:8], 0xFFFFFFFF)
				binary.LittleEndian.PutUint32(b[8:12], uint32(pool.add(n.text)))
				// typedValue（8 字节）：size=8, res0=0, dataType=STRING, data=字符串下标
				binary.LittleEndian.PutUint16(b[12:14], 8)
				b[14] = 0
				b[15] = dtString
				binary.LittleEndian.PutUint32(b[16:20], uint32(pool.add(n.text)))
			}))
			return
		}
		// START_ELEMENT
		// ★ 只分配 36 字节的「真头」，但声明大小写成 36+20N ✗
		//   属性紧跟其后单独写出 ✓ 这样声明的范围刚好覆盖「头 + 属性」✓
		attrCount := len(n.attrs)
		el := axmlNodeChunk(axmlTypeStartEl, 16, 36, 36+attrCount*20, func(b []byte) {
			binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF)
			binary.LittleEndian.PutUint32(b[4:8], 0xFFFFFFFF)
			nsI := uint32(0xFFFFFFFF)
			if n.ns != "" {
				nsI = uint32(uriIdx[n.ns])
			}
			binary.LittleEndian.PutUint32(b[8:12], nsI)
			binary.LittleEndian.PutUint32(b[12:16], uint32(pool.add(n.name)))
			binary.LittleEndian.PutUint16(b[16:18], 0x14) // attributeStart（相对扩展区起点 ✓）
			binary.LittleEndian.PutUint16(b[18:20], 0x14) // attributeSize
			binary.LittleEndian.PutUint16(b[20:22], uint16(attrCount))
			binary.LittleEndian.PutUint16(b[22:24], 0) // idIndex
			binary.LittleEndian.PutUint16(b[24:26], 0) // classIndex
			binary.LittleEndian.PutUint16(b[26:28], 0) // styleIndex
		})
		body.Write(el)
		// 属性
		for _, a := range n.attrs {
			dt, data := axInferTyped(a.rawValue)
			// ★ 参考 AXML 的类型：按【同名属性第几次出现】对齐 ✗ 不能只看第一次 ✓
			//   这样 decode → 编辑 → build(ref=原文件) 能做到完全一致 ✓
			if refTypes != nil {
				if lst, ok := refTypes[a.name]; ok {
					k := attrSeq[a.name]
					attrSeq[a.name] = k + 1
					if k < len(lst) && lst[k] != dt {
						dt = lst[k]
						// ★ 类型变了，data 也必须按新类型【重算】✗
						//   否则会留下按旧类型算的值（例如把浮点当整数）✗
						//   实测踩过：android:value 原来是 float，结果编成了整数 4 ✓
						data = axDataForType(a.rawValue, dt)
					}
				}
			}
			rawIdx := uint32(0xFFFFFFFF)
			if dt == dtString {
				// 字符串类型：data 与 rawValue 都指向同一个字符串 ✓
				data = uint32(pool.add(a.rawValue))
				rawIdx = data
			}
			// ★ 非字符串类型（int/bool/reference/color）的 rawValue 要留空（-1）✗
			//   我第一版正好写反了：给非字符串设了 rawValue、给字符串留了空 ✗
			//   表现：aapt2 dump 里 versionCode 多出 (Raw:"191")、versionName 反而没有 ✓
			//   备注：aapt2 对个别属性（如 minSdkVersion）会额外保留 raw，
			//        那属于编译器的取舍，对平台行为没有影响 ✓（平台读的是类型化值 ✓）
			nsI := uint32(0xFFFFFFFF)
			if a.ns != "" {
				if i, ok := uriIdx[a.ns]; ok {
					nsI = uint32(i)
				}
			}
			attr := make([]byte, 20)
			binary.LittleEndian.PutUint32(attr[0:4], nsI)
			binary.LittleEndian.PutUint32(attr[4:8], uint32(pool.add(a.name)))
			binary.LittleEndian.PutUint32(attr[8:12], rawIdx)
			binary.LittleEndian.PutUint16(attr[12:14], 8) // size
			attr[14] = 0                                  // res0
			attr[15] = dt
			binary.LittleEndian.PutUint32(attr[16:20], data)
			body.Write(attr)
		}
		for _, c := range n.children {
			emit(c)
		}
		// END_ELEMENT
		body.Write(axmlNodeChunk(axmlTypeEndEl, 16, 24, 24, func(b []byte) {
			binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF)
			binary.LittleEndian.PutUint32(b[4:8], 0xFFFFFFFF)
			nsI := uint32(0xFFFFFFFF)
			if n.ns != "" {
				nsI = uint32(uriIdx[n.ns])
			}
			binary.LittleEndian.PutUint32(b[8:12], nsI)
			binary.LittleEndian.PutUint32(b[12:16], uint32(pool.add(n.name)))
		}))
	}
	emit(root)
	// 命名空间结束块
	for i := len(uris) - 1; i >= 0; i-- {
		u := uris[i]
		pre := uriToPrefix[u]
		if pre == "" {
			if u == "http://schemas.android.com/apk/res/android" {
				pre = "android"
			} else {
				pre = "ns"
			}
		}
		body.Write(axmlNodeChunk(axmlTypeEndNS, 16, 24, 24, func(b []byte) {
			binary.LittleEndian.PutUint32(b[0:4], 0xFFFFFFFF)
			binary.LittleEndian.PutUint32(b[4:8], 0xFFFFFFFF)
			binary.LittleEndian.PutUint32(b[8:12], uint32(pool.add(pre)))
			binary.LittleEndian.PutUint32(b[12:16], uint32(uriIdx[u]))
		}))
	}

	// ---- 6) 拼总文件 ----
	total := 8 + len(poolChunk) + len(resMapChunk) + body.Len()
	out := make([]byte, 0, total)
	hdr := make([]byte, 8)
	binary.LittleEndian.PutUint16(hdr[0:2], axmlTypeXML)
	binary.LittleEndian.PutUint16(hdr[2:4], 8)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(total))
	out = append(out, hdr...)
	out = append(out, poolChunk...)
	out = append(out, resMapChunk...)
	out = append(out, body.Bytes()...)
	return out, nil
}

// axmlNodeChunk 造一个 XML 节点块的头（三个大小参数必须分开 ✗ 这里踩过两个坑 ✓）
//
//	headerSizeDecl：写进块头的 headerSize 字段 —— XML 节点【统一是 16】✓
//	                （★ 它不是"头部实占多少字节" ✗ 混用会导致解析器算错可用空间 ✓
//	                  表现：aapt2 报 "node attributes use 0xNN bytes, only have 0xNN bytes"）
//	hdrBytes      ：本函数实际分配的头部字节数（元素 36 / 命名空间 24 / 元素结束 24 / CDATA 28）
//	declaredSize  ：块的总字节数（元素必须【含属性】✓）
//
// ★ 另一个坑：元素块的属性是随后单独写出去的 ✗
//   若按 declaredSize 一次性分配再 fill，中间那 20N 字节会是【零】✗ 属性又被追加在后 ✗
//   → 每个元素块里插一段零字节垃圾 ✗ 表现："header size 0x0000 is too small" ✓
func axmlNodeChunk(typ uint16, headerSizeDecl, hdrBytes, declaredSize int, fill func(b []byte)) []byte {
	b := make([]byte, hdrBytes)
	binary.LittleEndian.PutUint16(b[0:2], typ)
	binary.LittleEndian.PutUint16(b[2:4], uint16(headerSizeDecl))
	binary.LittleEndian.PutUint32(b[4:8], uint32(declaredSize))
	fill(b[8:])
	return b
}

// axmlBuildPoolChunk 造字符串池块（UTF-8 ✓ 长度写两个：UTF-16 码元数 + 字节数 ✗）
func axmlBuildPoolChunk(strs []string) []byte {
	var dataBuf bytes.Buffer
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(dataBuf.Len())
		utf16Len := len(utf16.Encode([]rune(s)))
		b := []byte(s)
		// UTF-16 长度：>= 0x80 用两字节（高位 1 标记 ✓）
		if utf16Len >= 0x80 {
			dataBuf.WriteByte(byte(utf16Len>>8) | 0x80)
			dataBuf.WriteByte(byte(utf16Len))
		} else {
			dataBuf.WriteByte(byte(utf16Len))
		}
		// 字节长度：同理
		if len(b) >= 0x80 {
			dataBuf.WriteByte(byte(len(b)>>8) | 0x80)
			dataBuf.WriteByte(byte(len(b)))
		} else {
			dataBuf.WriteByte(byte(len(b)))
		}
		dataBuf.Write(b)
		dataBuf.WriteByte(0)
	}
	const hdrSize = 0x1C
	strStart := hdrSize + len(strs)*4
	total := strStart + dataBuf.Len()
	// ★★ 字符串池块必须【4 字节对齐】✗ 否则 ResXMLTree 初始化直接失败 ✗
	//   报错是 "failed to initialize ResXMLTree"，完全看不出是字符串池的问题 ✓
	//   实测：release 清单碰巧对齐（1244 % 4 == 0）所以能用 ✓
	//         debug 清单 8421 % 4 == 1 → 直接失败 ✗
	//   → 这也说明【只测一个样本是不够的】✗ 必须多找几个包跑泛化 ✓
	if pad := total % 4; pad != 0 {
		total += 4 - pad
	}
	b := make([]byte, total)
	binary.LittleEndian.PutUint16(b[0:2], axmlTypeStringPool)
	binary.LittleEndian.PutUint16(b[2:4], hdrSize)
	binary.LittleEndian.PutUint32(b[4:8], uint32(total))
	binary.LittleEndian.PutUint32(b[8:12], uint32(len(strs)))
	binary.LittleEndian.PutUint32(b[12:16], 0) // styleCount
	binary.LittleEndian.PutUint32(b[16:20], 0x100) // flags = UTF8_FLAG
	binary.LittleEndian.PutUint32(b[20:24], uint32(strStart))
	binary.LittleEndian.PutUint32(b[24:28], 0) // stylesStart
	for i, o := range offsets {
		binary.LittleEndian.PutUint32(b[hdrSize+i*4:], o)
	}
	copy(b[strStart:], dataBuf.Bytes())
	return b
}

// axmlRefTypeMap 从参考 AXML 里提「属性名 → 各次出现的数据类型（按文档顺序）」
//
// ★ 为什么需要：文本 XML 里 "17" 看不出该是【字符串】还是【数字】✗
//   而且 "@0x7f0b000a" 这种值有【两种可能】✗
//     · 资源引用（类型 0x01）
//     · 就是一段字符串字面量（类型 0x03，真实清单里 meta-data 的 value 就可能长这样 ✓）
//   实测踩过：原清单里 android:value="@0x7f0b000a" 是【字符串】，
//   我按引用编 → aapt2 dump 出来少了引号 ✗
//
// ★ 按【出现顺序】记录，而不是只记第一次 ✗
//   因为同名属性在不同位置类型可能不同（比如 value 有的是数字、有的是字符串 ✓）
//   第 N 次出现的属性 ↔ ref 里第 N 次出现的同名属性 ✓ 这样往返才精确 ✓
func axmlRefTypeMap(data []byte) map[string][]uint8 {
	out := map[string][]uint8{}
	root, _, err := axmlParse(data)
	if err != nil || root == nil {
		return out
	}
	var walk func(n *axNode)
	walk = func(n *axNode) {
		if n.isText {
			return
		}
		for _, a := range n.attrs {
			out[a.name] = append(out[a.name], a.dataType)
		}
		for _, c := range n.children {
			walk(c)
		}
	}
	walk(root)
	return out
}

// axmlRefMapFromBinary 从参考 AXML 里提"属性名 → 资源 ID"映射
// ★ 原理：resourceIds[i] 与字符串池下标 i 一一对应 ✓（已用真实清单验证 ✓）
func axmlRefMapFromBinary(data []byte) map[string]uint32 {
	out := map[string]uint32{}
	var pool []string
	var ids []uint32
	off := 8
	for off+8 <= len(data) {
		ct := binary.LittleEndian.Uint16(data[off : off+2])
		size := int(binary.LittleEndian.Uint32(data[off+4 : off+8]))
		if size < 8 || off+size > len(data) {
			break
		}
		switch ct {
		case axmlTypeStringPool:
			pool = axmlReadStringPool(data, off)
		case axmlTypeResMap:
			n := (size - 8) / 4
			for i := 0; i < n; i++ {
				ids = append(ids, binary.LittleEndian.Uint32(data[off+8+i*4:]))
			}
		}
		if len(pool) > 0 && len(ids) > 0 {
			break
		}
		off += size
	}
	for i, id := range ids {
		if i < len(pool) && pool[i] != "" {
			out[pool[i]] = id
		}
	}
	return out
}

// ============================================================================
// 五、工具入口
// ============================================================================

// zipEntryBytes 从 APK/ZIP 里取某个条目的全部字节
func zipEntryBytes(path, name string) ([]byte, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("打开 APK 失败：%v", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("读取 %s 失败：%v", name, err)
			}
			defer rc.Close()
			b, err := io.ReadAll(rc)
			if err != nil {
				return nil, fmt.Errorf("读取 %s 失败：%v", name, err)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("APK 里没有 %s ✗", name)
}

func toolAxmlDecode(args Args) (string, bool) {
	p := strings.TrimSpace(argString(args, "path"))
	if p == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 path ✓"}), true
	}
	var data []byte
	if strings.HasSuffix(strings.ToLower(p), ".apk") || strings.HasSuffix(strings.ToLower(p), ".zip") {
		entry := strings.TrimSpace(argString(args, "entry"))
		if entry == "" {
			entry = "AndroidManifest.xml"
		}
		d, err := zipEntryBytes(p, entry)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
		}
		data = d
	} else {
		d, err := os.ReadFile(p)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
		}
		data = d
	}
	text, err := axmlToText(data)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error() + "（如果是纯文本 XML，直接用编辑器改就行，不用本工具 ✓）"}), true
	}
	// ★ 2026-10-25 修（P2-8）：原来直接把整段 XML（5.6 万字符）塞回去 ✗
	//   客户端只显示前 2000 字符 ✗ 而且【没有任何截断提示】✗
	//   → AI 会把前面一段当成"全部 manifest"✗ 结论就错了 ✗
	//   现在：默认截到 6000 字符 ✓ 明确给 truncated / note / 总字符数 ✓
	//   要全文就 ① 调大 limit ✓ 或 ② 传 out 落盘（落盘永远是【完整】的 ✓）
	maxChars := argInt(args, "limit", 6000)
	if maxChars <= 0 {
		maxChars = 6000
	}
	if maxChars > 400000 {
		maxChars = 400000
	}
	shown, truncated, totalChars := capText(text, maxChars)
	out := strings.TrimSpace(argString(args, "out"))
	saved := ""
	if out != "" {
		if err := os.WriteFile(out, []byte(text), 0o644); err != nil {
			return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), true
		}
		saved = out
	}
	res := axmlDecodeOut{
		OK: true, File: p, AXMLSize: len(data),
		Lines: strings.Count(text, "\n"),
		Chars: totalChars, Returned: len(shown), Truncated: truncated,
		Saved: saved, XML: shown,
	}
	if truncated {
		hint := "要看全文：把 limit 调大 ✓"
		if saved != "" {
			hint = fmt.Sprintf("完整内容已写到 %s ✓（那个文件是全文 ✓ 这里只显示前 %d 字符）", saved, maxChars)
		}
		res.Note = fmt.Sprintf("结果已截断：共 %d 字符，这里只给前 %d 字符 ✓ %s", totalChars, len(shown), hint)
	}
	return jsonString(res), false
}

// axmlDecodeOut axml_decode 的输出（struct 保证字段顺序 ✓ 计数和截断提示在最前 ✓）
type axmlDecodeOut struct {
	OK        bool   `json:"ok"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note,omitempty"`
	Chars     int    `json:"总字符数"`
	Returned  int    `json:"返回字符数"`
	Lines     int    `json:"行数"`
	File      string `json:"文件"`
	AXMLSize  int    `json:"axml大小"`
	Saved     string `json:"已保存,omitempty"`
	XML       string `json:"xml"`
}

func toolAxmlBuild(args Args) (string, bool) {
	xmlPath := strings.TrimSpace(argString(args, "xml"))
	outPath := strings.TrimSpace(argString(args, "out"))
	if xmlPath == "" || outPath == "" {
		return jsonString(map[string]any{"ok": false, "error": "xml 和 out 都要给 ✓"}), true
	}
	raw, err := os.ReadFile(xmlPath)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读 XML 失败：" + err.Error()}), true
	}
	// 去掉可能存在的 BOM ✗（Windows 记事本会加 ✓ 会直接把 XML 解析搞坏 ✓）
	text := strings.TrimPrefix(string(raw), "\ufeff")

	// 属性映射：内置表 + （可选）参考 AXML ✓
	refMap := map[string]uint32{}
	for k, v := range androidAttrTable {
		refMap[k] = v
	}
	refUsed := ""
	refTypes := map[string][]uint8{} // 属性名 → 各次出现的数据类型（按顺序 ✓）
	if rp := strings.TrimSpace(argString(args, "ref")); rp != "" {
		var rd []byte
		if strings.HasSuffix(strings.ToLower(rp), ".apk") {
			rd, err = zipEntryBytes(rp, "AndroidManifest.xml")
		} else {
			rd, err = os.ReadFile(rp)
		}
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "读参考 AXML 失败：" + err.Error()}), true
		}
		m := axmlRefMapFromBinary(rd)
		for k, v := range m {
			refMap[k] = v
		}
		refTypes = axmlRefTypeMap(rd)
		refUsed = fmt.Sprintf("%s（提供了 %d 条属性映射、%d 条类型信息 ✓）", rp, len(m), len(refTypes))
	}

	bin, err := axmlBuild(text, refMap, refTypes)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "编译失败：" + err.Error()}), true
	}
	if err := os.WriteFile(outPath, bin, 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), true
	}
	// 自检：立刻解回来一遍，确认能被解析 ✓
	back, derr := axmlToText(bin)
	selfOK := derr == nil && strings.Contains(back, "<")
	res := map[string]any{
		"ok":     selfOK,
		"输入":     xmlPath,
		"输出":     outPath,
		"大小":     len(bin),
		"属性表":    fmt.Sprintf("内置 %d 条 android 属性 ID ✓", len(androidAttrTable)),
		"自检":     "已把产物解回来验证过 ✓",
		"下一步":    "apk_replace 把 AndroidManifest.xml 换进去 → apk_zipalign → apk_sign_v2 ✓（顺序别反 ✗）",
	}
	if !selfOK {
		res["ok"] = false
		res["自检"] = "✗ 产物解不回来：" + fmt.Sprint(derr)
	}
	if refUsed != "" {
		res["参考AXML"] = refUsed
	}
	return jsonString(res), !selfOK
}
