package main

import (
	"fmt"
	"strings"
)

// ---------- Dalvik 指令表 ----------
type dOp struct {
	name string
	fmt  string
	ref  string // string|type|field|method|
}

var dalvikOps [256]dOp

var dalvikTable = "\n00 nop 10x\n01 move 12x\n02 move/from16 22x\n03 move/16 32x\n04 move-wide 12x\n05 move-wide/from16 22x\n06 move-wide/16 32x\n07 move-object 12x\n08 move-object/from16 22x\n09 move-object/16 32x\n0a move-result 11x\n0b move-result-wide 11x\n0c move-result-object 11x\n0d move-exception 11x\n0e return-void 10x\n0f return 11x\n10 return-wide 11x\n11 return-object 11x\n12 const/4 11n\n13 const/16 21s\n14 const 31i\n15 const/high16 21h\n16 const-wide/16 21s\n17 const-wide/32 31i\n18 const-wide 51l\n19 const-wide/high16 21h\n1a const-string 21c string\n1b const-string/jumbo 31c string\n1c const-class 21c type\n1d monitor-enter 11x\n1e monitor-exit 11x\n1f check-cast 21c type\n20 instance-of 22c type\n21 array-length 12x\n22 new-instance 21c type\n23 new-array 22c type\n24 filled-new-array 35c type\n25 filled-new-array/range 3rc type\n26 fill-array-data 31t\n27 throw 11x\n28 goto 10t\n29 goto/16 20t\n2a goto/32 30t\n2b packed-switch 31t\n2c sparse-switch 31t\n2d cmpl-float 23x\n2e cmpg-float 23x\n2f cmpl-double 23x\n30 cmpg-double 23x\n31 cmp-long 23x\n32 if-eq 22t\n33 if-ne 22t\n34 if-lt 22t\n35 if-ge 22t\n36 if-gt 22t\n37 if-le 22t\n38 if-eqz 21t\n39 if-nez 21t\n3a if-ltz 21t\n3b if-gez 21t\n3c if-gtz 21t\n3d if-lez 21t\n44 aget 23x\n45 aget-wide 23x\n46 aget-object 23x\n47 aget-boolean 23x\n48 aget-byte 23x\n49 aget-char 23x\n4a aget-short 23x\n4b aput 23x\n4c aput-wide 23x\n4d aput-object 23x\n4e aput-boolean 23x\n4f aput-byte 23x\n50 aput-char 23x\n51 aput-short 23x\n52 iget 22c field\n53 iget-wide 22c field\n54 iget-object 22c field\n55 iget-boolean 22c field\n56 iget-byte 22c field\n57 iget-char 22c field\n58 iget-short 22c field\n59 iput 22c field\n5a iput-wide 22c field\n5b iput-object 22c field\n5c iput-boolean 22c field\n5d iput-byte 22c field\n5e iput-char 22c field\n5f iput-short 22c field\n60 sget 21c field\n61 sget-wide 21c field\n62 sget-object 21c field\n63 sget-boolean 21c field\n64 sget-byte 21c field\n65 sget-char 21c field\n66 sget-short 21c field\n67 sput 21c field\n68 sput-wide 21c field\n69 sput-object 21c field\n6a sput-boolean 21c field\n6b sput-byte 21c field\n6c sput-char 21c field\n6d sput-short 21c field\n6e invoke-virtual 35c method\n6f invoke-super 35c method\n70 invoke-direct 35c method\n71 invoke-static 35c method\n72 invoke-interface 35c method\n74 invoke-virtual/range 3rc method\n75 invoke-super/range 3rc method\n76 invoke-direct/range 3rc method\n77 invoke-static/range 3rc method\n78 invoke-interface/range 3rc method\n7b neg-int 12x\n7c not-int 12x\n7d neg-long 12x\n7e not-long 12x\n7f neg-float 12x\n80 neg-double 12x\n81 int-to-long 12x\n82 int-to-float 12x\n83 int-to-double 12x\n84 long-to-int 12x\n85 long-to-float 12x\n86 long-to-double 12x\n87 float-to-int 12x\n88 float-to-long 12x\n89 float-to-double 12x\n8a double-to-int 12x\n8b double-to-long 12x\n8c double-to-float 12x\n8d int-to-byte 12x\n8e int-to-char 12x\n8f int-to-short 12x\n90 add-int 23x\n91 sub-int 23x\n92 mul-int 23x\n93 div-int 23x\n94 rem-int 23x\n95 and-int 23x\n96 or-int 23x\n97 xor-int 23x\n98 shl-int 23x\n99 shr-int 23x\n9a ushr-int 23x\n9b add-long 23x\n9c sub-long 23x\n9d mul-long 23x\n9e div-long 23x\n9f rem-long 23x\na0 and-long 23x\na1 or-long 23x\na2 xor-long 23x\na3 shl-long 23x\na4 shr-long 23x\na5 ushr-long 23x\na6 add-float 23x\na7 sub-float 23x\na8 mul-float 23x\na9 div-float 23x\naa rem-float 23x\nab add-double 23x\nac sub-double 23x\nad mul-double 23x\nae div-double 23x\naf rem-double 23x\nb0 add-int/2addr 12x\nb1 sub-int/2addr 12x\nb2 mul-int/2addr 12x\nb3 div-int/2addr 12x\nb4 rem-int/2addr 12x\nb5 and-int/2addr 12x\nb6 or-int/2addr 12x\nb7 xor-int/2addr 12x\nb8 shl-int/2addr 12x\nb9 shr-int/2addr 12x\nba ushr-int/2addr 12x\nbb add-long/2addr 12x\nbc sub-long/2addr 12x\nbd mul-long/2addr 12x\nbe div-long/2addr 12x\nbf rem-long/2addr 12x\nc0 and-long/2addr 12x\nc1 or-long/2addr 12x\nc2 xor-long/2addr 12x\nc3 shl-long/2addr 12x\nc4 shr-long/2addr 12x\nc5 ushr-long/2addr 12x\nc6 add-float/2addr 12x\nc7 sub-float/2addr 12x\nc8 mul-float/2addr 12x\nc9 div-float/2addr 12x\nca rem-float/2addr 12x\ncb add-double/2addr 12x\ncc sub-double/2addr 12x\ncd mul-double/2addr 12x\nce div-double/2addr 12x\ncf rem-double/2addr 12x\nd0 add-int/lit16 22s\nd1 rsub-int 22s\nd2 mul-int/lit16 22s\nd3 div-int/lit16 22s\nd4 rem-int/lit16 22s\nd5 and-int/lit16 22s\nd6 or-int/lit16 22s\nd7 xor-int/lit16 22s\nd8 add-int/lit8 22b\nd9 rsub-int/lit8 22b\nda mul-int/lit8 22b\ndb div-int/lit8 22b\ndc rem-int/lit8 22b\ndd and-int/lit8 22b\nde or-int/lit8 22b\ndf xor-int/lit8 22b\ne0 shl-int/lit8 22b\ne1 shr-int/lit8 22b\ne2 ushr-int/lit8 22b\n"

func init() {
	for _, ln := range strings.Split(strings.TrimSpace(dalvikTable), "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 {
			continue
		}
		var code int
		fmt.Sscanf(f[0], "%x", &code)
		op := dOp{name: f[1], fmt: f[2]}
		if len(f) >= 4 {
			op.ref = f[3]
		}
		dalvikOps[code] = op
	}
}

// ---------- smali 反汇编 ----------
type smaliCtx struct {
	df        *dexFile
	labels    map[uint32]bool
	registers int
}

func (d *dexFile) protoDesc(protoIdx uint32) (string, string) {
	if protoIdx >= d.protoN {
		return "", ""
	}
	o := d.protoOff + protoIdx*12
	if int(o+12) > len(d.data) {
		return "", ""
	}
	ret := d.typeName(u32le(d.data, int(o+4)))
	paramsOff := u32le(d.data, int(o+8))
	params := []string{}
	if paramsOff != 0 {
		po := int(paramsOff)
		if po+4 <= len(d.data) {
			n := u32le(d.data, po)
			for i := uint32(0); i < n; i++ {
				off := po + 4 + int(i)*2
				if off+2 > len(d.data) {
					break
				}
				params = append(params, d.typeName(uint32(u16le(d.data, off))))
			}
		}
	}
	return strings.Join(params, ""), ret
}

func (d *dexFile) methodRef(idx uint32) string {
	if idx >= d.methodN {
		return "?"
	}
	o := d.methodOff + idx*8
	if int(o+8) > len(d.data) {
		return "?"
	}
	cls := d.typeName(uint32(u16le(d.data, int(o))))
	proto := u32le(d.data, int(o+2)) & 0xFFFF
	name := d.readString(u32le(d.data, int(o+4)))
	params, ret := d.protoDesc(proto)
	return fmt.Sprintf("%s->%s(%s)%s", cls, name, params, ret)
}

func (d *dexFile) fieldRef(idx uint32) string {
	if idx >= d.fieldN {
		return "?"
	}
	o := d.fieldOff + idx*8
	if int(o+8) > len(d.data) {
		return "?"
	}
	cls := d.typeName(uint32(u16le(d.data, int(o))))
	typ := d.typeName(uint32(u16le(d.data, int(o+2))))
	name := d.readString(u32le(d.data, int(o+4)))
	return fmt.Sprintf("%s->%s:%s", cls, name, typ)
}

func accessFlags(flags uint32, kind string) []string {
	out := []string{}
	has := func(m uint32) bool { return flags&m != 0 }
	switch kind {
	case "class":
		if has(0x1) {
			out = append(out, "public")
		}
		if has(0x2) {
			out = append(out, "private")
		}
		if has(0x4) {
			out = append(out, "protected")
		}
		if has(0x10) {
			out = append(out, "final")
		}
		if has(0x200) {
			out = append(out, "interface")
		}
		if has(0x400) {
			out = append(out, "abstract")
		}
		if has(0x2000) {
			out = append(out, "annotation")
		}
		if has(0x1000) {
			out = append(out, "synthetic")
		}
		if has(0x4000) {
			out = append(out, "enum")
		}
	case "field":
		if has(0x1) {
			out = append(out, "public")
		}
		if has(0x2) {
			out = append(out, "private")
		}
		if has(0x4) {
			out = append(out, "protected")
		}
		if has(0x8) {
			out = append(out, "static")
		}
		if has(0x10) {
			out = append(out, "final")
		}
		if has(0x40) {
			out = append(out, "volatile")
		}
		if has(0x80) {
			out = append(out, "transient")
		}
		if has(0x1000) {
			out = append(out, "synthetic")
		}
		if has(0x4000) {
			out = append(out, "enum")
		}
	case "method":
		if has(0x1) {
			out = append(out, "public")
		}
		if has(0x2) {
			out = append(out, "private")
		}
		if has(0x4) {
			out = append(out, "protected")
		}
		if has(0x8) {
			out = append(out, "static")
		}
		if has(0x10) {
			out = append(out, "final")
		}
		if has(0x20) {
			out = append(out, "synchronized")
		}
		if has(0x40) {
			out = append(out, "bridge")
		}
		if has(0x80) {
			out = append(out, "varargs")
		}
		if has(0x100) {
			out = append(out, "native")
		}
		if has(0x400) {
			out = append(out, "abstract")
		}
		if has(0x1000) {
			out = append(out, "synthetic")
		}
		if has(0x10000) {
			out = append(out, "constructor")
		}
	}
	return out
}

type dexMethod struct {
	idx     uint32
	flags   uint32
	codeOff uint32
	name    string
	proto   string
}

type dexClass struct {
	classIdx  uint32
	flags     uint32
	superIdx  uint32
	srcIdx    uint32
	fields    []struct {
		idx   uint32
		flags uint32
	}
	methods []dexMethod
}

func (d *dexFile) parseClass(ci uint32) (*dexClass, error) {
	o := d.classOff + ci*32
	if int(o+32) > len(d.data) {
		return nil, fmt.Errorf("%s", "class_def 越界")
	}
	c := &dexClass{
		classIdx: u32le(d.data, int(o)),
		flags:    u32le(d.data, int(o+4)),
		superIdx: u32le(d.data, int(o+8)),
		srcIdx:   u32le(d.data, int(o+16)),
	}
	dataOff := u32le(d.data, int(o+24))
	if dataOff == 0 {
		return c, nil
	}
	pos := int(dataOff)
	sf, pos := readUleb128(d.data, pos)
	inf, pos := readUleb128(d.data, pos)
	dm, pos := readUleb128(d.data, pos)
	vm, pos := readUleb128(d.data, pos)
	// 静态字段
	acc := uint32(0)
	for i := uint32(0); i < sf; i++ {
		diff, p2 := readUleb128(d.data, pos)
		fl, p3 := readUleb128(d.data, p2)
		acc += diff
		c.fields = append(c.fields, struct {
			idx   uint32
			flags uint32
		}{acc, fl})
		pos = p3
	}
	// 实例字段（独立累加器）
	acc = 0
	for i := uint32(0); i < inf; i++ {
		diff, p2 := readUleb128(d.data, pos)
		fl, p3 := readUleb128(d.data, p2)
		acc += diff
		c.fields = append(c.fields, struct {
			idx   uint32
			flags uint32
		}{acc, fl})
		pos = p3
	}
	// 方法：direct / virtual 各自独立累加器
	addMethod := func(n uint32) {
		var a uint32
		for i := uint32(0); i < n; i++ {
			diff, p2 := readUleb128(d.data, pos)
			fl, p3 := readUleb128(d.data, p2)
			co, p4 := readUleb128(d.data, p3)
			a += diff
			c.methods = append(c.methods, dexMethod{idx: a, flags: fl, codeOff: co})
			pos = p4
		}
	}
	addMethod(dm)
	addMethod(vm)
	return c, nil
}

// 解码一条指令 → smali 文本
func (ctx *smaliCtx) decode(insns []uint16, pc int) (string, int) {
	op := dalvikOps[insns[pc]&0xFF]
	if op.name == "" {
		return fmt.Sprintf("    # 未知指令 0x%02x", insns[pc]&0xFF), 1
	}
	d := ctx.df
	a := insns[pc] >> 8
	next := func(i int) uint16 {
		if pc+i < len(insns) {
			return insns[pc+i]
		}
		return 0
	}
	label := func(off int32) string { return fmt.Sprintf(":l%x", (pc+int(off))*2) }

	switch op.fmt {
	case "10x":
		return "    " + op.name, 1
	case "12x":
		va := (insns[pc] >> 8) & 0xF
		b := insns[pc] >> 12
		return fmt.Sprintf("    %s v%d, v%d", op.name, va, b), 1
	case "11n":
		va := (insns[pc] >> 8) & 0xF
		lit := int32(int8(byte(insns[pc]>>12) << 4)) >> 4
		return fmt.Sprintf("    %s v%d, #%d", op.name, va, lit), 1
	case "11x":
		return fmt.Sprintf("    %s v%d", op.name, a), 1
	case "10t":
		off := int32(int8(a))
		return fmt.Sprintf("    %s %s", op.name, label(off)), 1
	case "20t":
		off := int32(int16(next(1)))
		return fmt.Sprintf("    %s %s", op.name, label(off)), 2
	case "30t":
		off := int32(uint32(next(1)) | uint32(next(2))<<16)
		return fmt.Sprintf("    %s %s", op.name, label(off)), 3
	case "21t":
		off := int32(int16(next(1)))
		return fmt.Sprintf("    %s v%d, %s", op.name, a, label(off)), 2
	case "22t":
		va := (insns[pc] >> 8) & 0xF
		b := insns[pc] >> 12
		off := int32(int16(next(1)))
		return fmt.Sprintf("    %s v%d, v%d, %s", op.name, va, b, label(off)), 2
	case "22x":
		return fmt.Sprintf("    %s v%d, v%d", op.name, a, next(1)), 2
	case "32x":
		return fmt.Sprintf("    %s v%d, v%d", op.name, next(1), next(2)), 3
	case "21s":
		return fmt.Sprintf("    %s v%d, #%d", op.name, a, int16(next(1))), 2
	case "21h":
		v := int32(int16(next(1))) << 16
		return fmt.Sprintf("    %s v%d, #%d", op.name, a, v), 2
	case "31i":
		v := int32(uint32(next(1)) | uint32(next(2))<<16)
		return fmt.Sprintf("    %s v%d, #%d", op.name, a, v), 3
	case "51l":
		lo := uint64(next(1)) | uint64(next(2))<<16 | uint64(next(3))<<32 | uint64(next(4))<<48
		hi := uint64(next(1+4))
		_ = hi
		return fmt.Sprintf("    %s v%d, #%d", op.name, a, int64(lo)), 5
	case "21c":
		idx := uint32(next(1))
		var ref string
		switch op.ref {
		case "string":
			ref = "\"" + d.readString(idx) + "\""
		case "type":
			ref = d.typeName(idx)
		case "field":
			ref = d.fieldRef(idx)
		case "method":
			ref = d.methodRef(idx)
		default:
			ref = fmt.Sprintf("0x%x", idx)
		}
		return fmt.Sprintf("    %s v%d, %s", op.name, a, ref), 2
	case "31c":
		idx := uint32(next(1)) | uint32(next(2))<<16
		ref := ""
		switch op.ref {
		case "string":
			ref = "\"" + d.readString(idx) + "\""
		default:
			ref = d.typeName(idx)
		}
		return fmt.Sprintf("    %s v%d, %s", op.name, a, ref), 3
	case "22c":
		va := (insns[pc] >> 8) & 0xF
		b := insns[pc] >> 12
		idx := uint32(next(1))
		var ref string
		switch op.ref {
		case "type":
			ref = d.typeName(idx)
		case "field":
			ref = d.fieldRef(idx)
		default:
			ref = fmt.Sprintf("0x%x", idx)
		}
		return fmt.Sprintf("    %s v%d, v%d, %s", op.name, va, b, ref), 2
	case "23x":
		b := next(1) & 0xFF
		c := next(1) >> 8
		return fmt.Sprintf("    %s v%d, v%d, v%d", op.name, a, b, c), 2
	case "22b":
		va := insns[pc] >> 8
		n1 := next(1)
		vb := n1 >> 12
		vc := int32(int8(n1 & 0xFF))
		return fmt.Sprintf("    %s v%d, v%d, #%d", op.name, va, vb, vc), 2
	case "22s":
		va := (insns[pc] >> 8) & 0xF
		b := insns[pc] >> 12
		c := int16(next(1))
		return fmt.Sprintf("    %s v%d, v%d, #%d", op.name, va, b, c), 2
	case "35c":
		idx := uint32(next(1))
		argCount := (insns[pc] >> 12) & 0xF
		n1 := next(2)
		regs := []string{
			fmt.Sprintf("v%d", n1&0xF),
			fmt.Sprintf("v%d", (n1>>4)&0xF),
			fmt.Sprintf("v%d", (n1>>8)&0xF),
			fmt.Sprintf("v%d", n1>>12),
			fmt.Sprintf("v%d", (insns[pc]>>8)&0xF),
		}
		if argCount > 5 {
			argCount = 5
		}
		use := regs[:argCount]
		ref := ""
		if op.ref == "method" {
			ref = d.methodRef(idx)
		} else {
			ref = d.typeName(idx)
		}
		return fmt.Sprintf("    %s {%s}, %s", op.name, strings.Join(use, ", "), ref), 3
	case "3rc":
		idx := uint32(next(1))
		argCount := uint32(insns[pc] >> 8)
		start := uint32(next(2))
		regs := []string{}
		for i := uint32(0); i < argCount; i++ {
			regs = append(regs, fmt.Sprintf("v%d", start+i))
		}
		ref := ""
		if op.ref == "method" {
			ref = d.methodRef(idx)
		} else {
			ref = d.typeName(idx)
		}
		return fmt.Sprintf("    %s {%s}, %s", op.name, strings.Join(regs, " .. "), ref), 3
	}
	return "    # 未支持格式 " + op.fmt, 1
}
