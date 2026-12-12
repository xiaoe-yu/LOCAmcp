package main

// ============================================================================
// tools_elfdump.go —— 无节表 ELF / 内存 dump 的"修复"与"整段导出"（2026-10-01）
// ------------------------------------------------------------
// 为什么需要（买家反馈的真实场景 ✓）：
//   · 加固/动态加载的 so 常被剥掉节表（e_shoff = 0）✗
//   · 从进程内存 dump 出来的 so 镜像天然没有节表 ✗
//   → 后果：elf_info / so_info 导入导出全 0 ✗
//           llvm-objdump 直接报 "no section overlaps the range" ✗ 反汇编完全做不了 ✗
// 本文件两个工具：
//   elf_fixdump     把「只有程序头」的 ELF（含内存 dump）重排成【标准 ELF】✓ 补出节表 ✓
//   mem_dump_module 把某个 so 从进程内存里【整段】导出（按文件偏移对齐 ✓ 不是随便截一段 ✗）
// ============================================================================

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func init() {
	reg(&Tool{Name: "elf_fixdump", Description: "★★ 修复「只有程序头、没有节表」的 ELF（加固 so / 内存 dump 常这样 ✗）→ 重排成标准 ELF，并顺着 PT_DYNAMIC 把【动态符号表/导入导出/重定位】精确补出来 ✓ 修完能直接看它调了哪些外部函数 ✓ 之后 elf_*/llvm-objdump 就能正常反汇编了 ✓", InputSchema: obj(
		prop("path", "要修复的 ELF 文件（so / 内存 dump ✓）", true),
		prop("out", "输出路径（默认 原文件名.fixed.so ✓）", false),
	), Handler: toolElfFixDump})

	reg(&Tool{Name: "mem_dump_module", Description: "★ 把某个 so 从进程内存里【整段】导出（按文件偏移对齐 ✓ 含基址换算说明）→ 再用 elf_fixdump 修一下即可分析 ✓", InputSchema: obj(
		prop("pid", "进程 PID（或包名 ✓）", true),
		prop("name", "模块名关键词，如 libfoo.so（支持部分匹配 ✓）", true),
		prop("out", "保存路径（默认工作目录/dumps/<name>.<pid>.mem.so ✓）", false),
	), Handler: toolMemDumpModule})
}

// ---------------------------------------------------------------- ELF 结构

type elf64Hdr struct {
	Ident     [16]byte
	Type      uint16
	Machine   uint16
	Version   uint32
	Entry     uint64
	Phoff     uint64
	Shoff     uint64
	Flags     uint32
	Ehsize    uint16
	Phentsize uint16
	Phnum     uint16
	Shentsize uint16
	Shnum     uint16
	Shstrndx  uint16
}

type elf64Phdr struct {
	Type   uint32
	Flags  uint32
	Offset uint64
	Vaddr  uint64
	Paddr  uint64
	Filesz uint64
	Memsz  uint64
	Align  uint64
}

type elf64Shdr struct {
	Name      uint32
	Type      uint32
	Flags     uint64
	Addr      uint64
	Offset    uint64
	Size      uint64
	Link      uint32
	Info      uint32
	Addralign uint64
	Entsize   uint64
}

const (
	ptLoad     = 1
	ptDynamic  = 2
	ptNote     = 4
	ptEhFrame  = 0x6474e550 // PT_GNU_EH_FRAME
	ptGnuStack = 0x6474e551
	pfX        = 1
	pfW        = 2
	shtProgbits = 1
	shtSymtab   = 2
	shtStrtab   = 3
	shtRela     = 4
	shtHash     = 5
	shtDynamic  = 6
	shtNote     = 7
	shtNobits   = 8
	shtDynsym   = 11
	shtInitArray = 14
	shtFiniArray = 15
	shtGnuHash   = 0x6ffffff6
	shtGnuVerSym = 0x6fffffff
	shtGnuVerNeed = 0x6ffffffe
)

// ============================================================================
// ★★ 2026-10-11 新增：从 PT_DYNAMIC 精确重建动态链接相关的节
// ------------------------------------------------------------
// 为什么需要（实测缺口 ✓）：
//   原来 elf_fixdump 只按 PT_LOAD 粗粒度补出 .text/.data/.rodata/.dynamic ✗
//   实测 libquickjs.so：产物节数 7、【动态符号 0 个】✗
//   也就是说：能反汇编，但看不到任何导入/导出符号 ✗
//   而 SO 逆向最想看的恰恰就是"它调了哪些外部函数"✗
//
// 为什么能修：
//   PT_DYNAMIC 段里【直接给出了】这些节的地址和大小 ✓
//     DT_STRTAB/DT_STRSZ   → .dynstr
//     DT_SYMTAB            → .dynsym（大小靠 hash 表推 ✓）
//     DT_GNU_HASH / DT_HASH→ .gnu.hash / .hash
//     DT_VERSYM            → .gnu.version
//     DT_VERNEED(+NUM)     → .gnu.version_r
//     DT_RELA(+SZ)         → .rela.dyn
//     DT_JMPREL(+PLTRELSZ) → .rela.plt
//     DT_INIT_ARRAY/FINI_ARRAY(+SZ) → .init_array / .fini_array
//   PT_NOTE → .note.gnu.build-id / .note.android.ident ✓（build-id 能用来对版本 ✓）
//
// ★ 关键细节：sh_link 必须设对 ✗
//   .dynsym 的 sh_link 要指向 .dynstr 的节序号 ✓
//   .gnu.version / .rela.* 的 sh_link 要指向 .dynsym ✓
//   不设的话工具（debug/elf、objdump）依然解析不出符号 ✗
//   （原来所有节的 Link 都是 0 ✗）
// ============================================================================

type dynSec struct {
	name  string
	typ   uint32
	flag  uint64
	addr  uint64
	size  uint64
	link  string // 要链接到的节名（写节表时解析成序号 ✓）
	info  uint32
	align uint64
	ent   uint64
}

// elfReadDynEntries 解析 PT_DYNAMIC（ELF64：每项 16 字节 = d_tag(i64) + d_val(u64)）
func elfReadDynEntries(img []byte, minV, dynVaddr, dynSize uint64) map[int64]uint64 {
	out := map[int64]uint64{}
	if dynVaddr < minV {
		return out
	}
	off := dynVaddr - minV
	n := int(dynSize / 16)
	if off+uint64(n)*16 > uint64(len(img)) {
		n = int((uint64(len(img)) - off) / 16)
	}
	for i := 0; i < n; i++ {
		p := off + uint64(i)*16
		tag := int64(binary.LittleEndian.Uint64(img[p:]))
		val := binary.LittleEndian.Uint64(img[p+8:])
		if tag == 0 { // DT_NULL 结束 ✓
			break
		}
		if _, dup := out[tag]; !dup {
			out[tag] = val
		}
	}
	return out
}

// elfDynSymCount 推出动态符号数量
//   ① 有 DT_HASH：nchain 就是符号数 ✓
//   ② 有 DT_GNU_HASH：从 symoffset 开始走链，直到遇到"低位为 1"的那一项 ✓
//   ③ 都没有：退回 DT_STRTAB - DT_SYMTAB（.dynsym 通常紧挨在 .dynstr 前面 ✓）
func elfDynSymCount(img []byte, minV uint64, d map[int64]uint64) uint64 {
	symtab := d[6] // DT_SYMTAB
	if symtab == 0 || symtab < minV {
		return 0
	}
	symOff := symtab - minV
	// ① DT_HASH
	if h, ok := d[4]; ok && h >= minV {
		p := h - minV
		if p+8 <= uint64(len(img)) {
			nchain := binary.LittleEndian.Uint32(img[p+4:])
			if nchain > 0 && nchain < 5000000 {
				return uint64(nchain)
			}
		}
	}
	// ② DT_GNU_HASH
	// ★★ 正确算法：遍历【每个 bucket 的链】直到末端（末项低位为 1），取最大符号索引 ✓
	//   我第一版写成"从 symoffset 往后扫 4096 项、取最靠后的那个低位为 1 的" ✗
	//   那是瞎猜 ✗ 实测把 106 个符号算成了 4172 个 ✗
	//   连带 .gnu.hash / .gnu.version / .dynsym 的尺寸全错 ✓
	if gh, ok := d[0x6ffffef5]; ok && gh >= minV {
		p := gh - minV
		if p+16 <= uint64(len(img)) {
			nbucket := binary.LittleEndian.Uint32(img[p:])
			symoffset := binary.LittleEndian.Uint32(img[p+4:])
			bloomSize := binary.LittleEndian.Uint32(img[p+8:])
			if nbucket > 0 && nbucket < 1000000 && bloomSize > 0 && bloomSize < 1000000 {
				bucketsAt := p + 16 + uint64(bloomSize)*8
				chainsAt := bucketsAt + uint64(nbucket)*4
				maxSym := uint64(0)
				any := false
				for bi := uint32(0); bi < nbucket; bi++ {
					q := bucketsAt + uint64(bi)*4
					if q+4 > uint64(len(img)) {
						break
					}
					b := binary.LittleEndian.Uint32(img[q:])
					if b < symoffset {
						continue // 空桶 ✓
					}
					idx := uint64(b - symoffset)
					for step := 0; step < 5000000; step++ {
						cq := chainsAt + idx*4
						if cq+4 > uint64(len(img)) {
							break
						}
						v := binary.LittleEndian.Uint32(img[cq:])
						if sym := uint64(symoffset) + idx; sym > maxSym {
							maxSym = sym
						}
						any = true
						idx++
						if v&1 != 0 {
							break // 链末 ✓
						}
					}
				}
				if any {
					return maxSym + 1
				}
			}
		}
	}
	// ③ 用 (DT_STRTAB - DT_SYMTAB) / 24 估 ✓
	if st, ok := d[5]; ok && st > symtab {
		n := (st - symtab) / 24
		if n > 0 && n < 5000000 {
			return n
		}
	}
	_ = symOff
	return 0
}

// elfVerneedSize 走 .gnu.version_r 的链表算出大小
// ★ 两个坑（都踩过 ✓）：
//   ① vn_cnt 是 u16（@+2）✗ 按 u32 读会把 vn_file 的低 2 字节也算进来 →
//      实测算出 817628 字节（实际 64 ✓）
//   ② 尺寸要【逐项累加】✗ 不能写成"最后一项的 end 减去起点"✗
//      多个 Verneed 条目时后者会少算 ✓（实测 48 vs 实际 64 ✓）
func elfVerneedSize(img []byte, minV, vaddr uint64, num uint64) uint64 {
	if vaddr < minV {
		return 0
	}
	base := vaddr - minV
	p := base
	total := uint64(0)
	for i := uint64(0); i < num && i < 4096; i++ {
		if p+16 > uint64(len(img)) {
			break
		}
		next := binary.LittleEndian.Uint32(img[p+0xC:]) // vn_next（u32 @+12 ✓）
		cnt := uint64(binary.LittleEndian.Uint16(img[p+2:]))
		total += 16 + cnt*16 // 逐项累加 ✓（每个 Vernaux 16 字节 ✓）
		if next == 0 {
			break
		}
		// vn_next 是相对本项的偏移 ✓ 但要防止回绕/越界 ✓
		if uint64(next) < 16 {
			break
		}
		p = p + uint64(next)
	}
	return total
}

// elfBuildDynSections 生成动态链接相关的节（地址已知，大小尽量精确 ✓）
func elfBuildDynSections(img []byte, minV uint64, phs []elf64Phdr) []dynSec {
	var out []dynSec
	var dynV, dynS uint64
	for _, p := range phs {
		if p.Type == ptDynamic {
			dynV, dynS = p.Vaddr, p.Filesz
		}
	}
	if dynV == 0 || dynV < minV || dynV-minV >= uint64(len(img)) {
		return out
	}
	d := elfReadDynEntries(img, minV, dynV, dynS)
	if len(d) == 0 {
		return out
	}
	inImg := func(a, sz uint64) bool {
		return a >= minV && a-minV+sz <= uint64(len(img))
	}
	// 名字表先来（其它节的 sh_link 要指向它 ✓）
	if st, ok := d[5]; ok { // DT_STRTAB
		sz := d[10] // DT_STRSZ
		if inImg(st, sz) && sz > 0 {
			out = append(out, dynSec{name: ".dynstr", typ: shtStrtab, flag: 0x2, addr: st, size: sz, align: 1})
		}
	}
	// 动态符号表
	if symN := elfDynSymCount(img, minV, d); symN > 0 {
		if sym, ok := d[6]; ok && inImg(sym, symN*24) {
			out = append(out, dynSec{name: ".dynsym", typ: shtDynsym, flag: 0x2, addr: sym, size: symN * 24, link: ".dynstr", info: 1, align: 8, ent: 24})
		}
	}
	// GNU hash
	if gh, ok := d[0x6ffffef5]; ok && gh >= minV {
		p := gh - minV
		if p+16 <= uint64(len(img)) {
			nbucket := binary.LittleEndian.Uint32(img[p:])
			bloomSize := binary.LittleEndian.Uint32(img[p+8:])
			if nbucket > 0 && nbucket < 1000000 && bloomSize > 0 && bloomSize < 1000000 {
				// 链区长度：扫到末尾（用与符号数一致的算法 ✓）
				symN := elfDynSymCount(img, minV, d)
				chainBytes := uint64(0)
				if symN > 0 {
					symoffset := binary.LittleEndian.Uint32(img[p+4:])
					if symN > uint64(symoffset) {
						chainBytes = (symN - uint64(symoffset)) * 4
					}
				}
				total := 16 + uint64(bloomSize)*8 + uint64(nbucket)*4 + chainBytes
				if inImg(gh, total) {
					out = append(out, dynSec{name: ".gnu.hash", typ: shtGnuHash, flag: 0x2, addr: gh, size: total, link: ".dynsym", align: 8})
				}
			}
		}
	}
	// 传统 hash
	if h, ok := d[4]; ok && h >= minV {
		p := h - minV
		if p+8 <= uint64(len(img)) {
			nbucket := binary.LittleEndian.Uint32(img[p:])
			nchain := binary.LittleEndian.Uint32(img[p+4:])
			if nbucket < 1000000 && nchain < 5000000 {
				total := 8 + uint64(nbucket)*4 + uint64(nchain)*4
				if inImg(h, total) {
					out = append(out, dynSec{name: ".hash", typ: shtHash, flag: 0x2, addr: h, size: total, link: ".dynsym", align: 8})
				}
			}
		}
	}
	// 版本符号
	if vs, ok := d[0x6ffffff0]; ok && vs >= minV { // DT_VERSYM
		symN := elfDynSymCount(img, minV, d)
		if symN > 0 && inImg(vs, symN*2) {
			out = append(out, dynSec{name: ".gnu.version", typ: shtGnuVerSym, flag: 0x2, addr: vs, size: symN * 2, link: ".dynsym", align: 2, ent: 2})
		}
	}
	// 版本需求
	if vn, ok := d[0x6ffffffe]; ok && vn >= minV { // DT_VERNEED
		num := d[0x6fffffff] // DT_VERNEEDNUM
		sz := elfVerneedSize(img, minV, vn, num)
		if sz > 0 && inImg(vn, sz) {
			out = append(out, dynSec{name: ".gnu.version_r", typ: shtGnuVerNeed, flag: 0x2, addr: vn, size: sz, link: ".dynstr", align: 8})
		}
	}
	// 重定位
	if ra, ok := d[7]; ok && ra >= minV { // DT_RELA
		sz := d[8] // DT_RELASZ
		if sz > 0 && inImg(ra, sz) {
			out = append(out, dynSec{name: ".rela.dyn", typ: shtRela, flag: 0x2, addr: ra, size: sz, link: ".dynsym", align: 8, ent: 24})
		}
	}
	if jp, ok := d[23]; ok && jp >= minV { // DT_JMPREL
		sz := d[2] // DT_PLTRELSZ
		if sz > 0 && inImg(jp, sz) {
			out = append(out, dynSec{name: ".rela.plt", typ: shtRela, flag: 0x2, addr: jp, size: sz, link: ".dynsym", align: 8, ent: 24})
		}
	}
	// init/fini array
	if ia, ok := d[25]; ok && ia >= minV {
		sz := d[27]
		if sz > 0 && inImg(ia, sz) {
			out = append(out, dynSec{name: ".init_array", typ: shtInitArray, flag: 0x3, addr: ia, size: sz, align: 8, ent: 8})
		}
	}
	if fa, ok := d[26]; ok && fa >= minV {
		sz := d[28]
		if sz > 0 && inImg(fa, sz) {
			out = append(out, dynSec{name: ".fini_array", typ: shtFiniArray, flag: 0x3, addr: fa, size: sz, align: 8, ent: 8})
		}
	}
	return out
}

// elfBuildNoteSections 从 PT_NOTE 里切出 .note.gnu.build-id / .note.android.ident
func elfBuildNoteSections(img []byte, minV uint64, phs []elf64Phdr) []dynSec {
	var out []dynSec
	for _, p := range phs {
		if p.Type != ptNote || p.Vaddr < minV {
			continue
		}
		base := p.Vaddr - minV
		if base >= uint64(len(img)) {
			continue
		}
		pos := base
		end := base + p.Filesz
		if end > uint64(len(img)) {
			end = uint64(len(img))
		}
		for pos+12 <= end {
			nameSz := binary.LittleEndian.Uint32(img[pos:])
			descSz := binary.LittleEndian.Uint32(img[pos+4:])
			typ := binary.LittleEndian.Uint32(img[pos+8:])
			nName := (uint64(nameSz) + 3) &^ 3
			nDesc := (uint64(descSz) + 3) &^ 3
			name := ""
			if pos+12+uint64(nameSz) <= end {
				name = string(bytes.TrimRight(img[pos+12:pos+12+uint64(nameSz)], deob("ItijQcGUjn2i2ei7YG7Xodo=")))
			}
			entStart := pos
			entSize := 12 + nName + nDesc
			if entSize == 0 || pos+entSize > end {
				break
			}
			sn := ""
			switch {
			case name == "GNU" && typ == 3:
				sn = ".note.gnu.build-id"
			case name == "Android" && typ == 1:
				sn = ".note.android.ident"
			case name == "GNU" && typ == 1:
				sn = ".note.ABI-tag"
			}
			if sn != "" {
				out = append(out, dynSec{name: sn, typ: shtNote, flag: 0x2, addr: p.Vaddr + (entStart - base), size: entSize, align: 4})
			}
			pos += entSize
		}
	}
	return out
}


func parseELF64(b []byte) (*elf64Hdr, uint64, error) {
	// 支持"整体偏移"的内存 dump：在前 64MB 里找 ELF 魔数 ✓
	base := uint64(0)
	if len(b) < 4 || !bytes.Equal(b[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		idx := bytes.Index(b[:minInt(len(b), 64<<20)], []byte{0x7f, 'E', 'L', 'F'})
		if idx < 0 {
			return nil, 0, fmt.Errorf("前 64MB 里找不到 ELF 魔数 ✗（可能被完全加密 ✗）")
		}
		base = uint64(idx)
	}
	if base+64 > uint64(len(b)) {
		return nil, 0, fmt.Errorf("文件太小 ✗")
	}
	h := &elf64Hdr{}
	r := bytes.NewReader(b[base : base+64])
	if err := binary.Read(r, binary.LittleEndian, h); err != nil {
		return nil, 0, err
	}
	if h.Ident[4] != 2 {
		return nil, 0, fmt.Errorf("目前只支持 64 位 ELF（class=%d）✗", h.Ident[4])
	}
	if h.Phnum == 0 || h.Phoff == 0 {
		return nil, 0, fmt.Errorf("这个文件连程序头都没有 ✗ 没法修（可能是纯数据/已加密 ✗）")
	}
	return h, base, nil
}

func parsePHDRs(b []byte, h *elf64Hdr, base uint64) ([]elf64Phdr, error) {
	out := make([]elf64Phdr, 0, h.Phnum)
	for i := 0; i < int(h.Phnum); i++ {
		off := base + h.Phoff + uint64(i)*uint64(h.Phentsize)
		if off+56 > uint64(len(b)) {
			return nil, fmt.Errorf("程序头越界（第 %d 条）✗", i)
		}
		var p elf64Phdr
		if err := binary.Read(bytes.NewReader(b[off:off+56]), binary.LittleEndian, &p); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ---------------------------------------------------------------- elf_fixdump

func toolElfFixDump(args Args) (string, bool) {
	path := strings.TrimSpace(argString(args, "path"))
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给我文件路径 ✓"}), true
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	h, base, perr := parseELF64(raw)
	if perr != nil {
		return jsonString(map[string]any{"ok": false, "error": perr.Error()}), true
	}
	phs, err := parsePHDRs(raw, h, base)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}

	// 找出所有 PT_LOAD，决定新文件的排布：文件偏移 = p_vaddr - minVaddr ✓
	loads := []elf64Phdr{}
	for _, p := range phs {
		if p.Type == ptLoad {
			loads = append(loads, p)
		}
	}
	if len(loads) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "没有 PT_LOAD 段 ✗"}), true
	}
	minV := loads[0].Vaddr
	maxEnd := uint64(0)
	for _, p := range loads {
		if p.Vaddr < minV {
			minV = p.Vaddr
		}
		if p.Vaddr+p.Filesz > maxEnd {
			maxEnd = p.Vaddr + p.Filesz
		}
	}
	// 判断源文件是"文件镜像"还是"内存镜像"：
	//   文件镜像 → 段内容在 p_offset 处 ✓
	//   内存镜像 → 段内容在 (p_vaddr - minV) 处 ✓（dump 从最低 vaddr 开始 ✗ 没有节表也没有正确的 offset ✗）
	memImage := false
	for _, p := range loads {
		if p.Offset == 0 && p.Vaddr != 0 && p.Vaddr == minV {
			continue
		}
		if p.Offset > uint64(len(raw)) || p.Offset+p.Filesz > uint64(len(raw)) {
			memImage = true
			break
		}
	}
	if !memImage {
		// 再判一次：文件镜像里第一条 LOAD 的 offset 通常为 0 且 vaddr 与之不相等（分页对齐 ✓）
		if loads[0].Offset != 0 && loads[0].Vaddr > loads[0].Offset+0x1000 {
			memImage = true
		}
	}

	size := maxEnd - minV
	if size == 0 || size > 1024*1024*1024 {
		return jsonString(map[string]any{"ok": false, "error": fmt.Sprintf("算出来尺寸不合理：%d ✗", size)}), true
	}
	img := make([]byte, size)
	copied := uint64(0)
	for _, p := range loads {
		var srcOff uint64
		if memImage {
			srcOff = base + (p.Vaddr - minV)
		} else {
			srcOff = base + p.Offset
		}
		if srcOff+p.Filesz > uint64(len(raw)) {
			// 截断的段：能拷多少拷多少 ✓（内存 dump 常见 ✗）
			if srcOff >= uint64(len(raw)) {
				continue
			}
			p.Filesz = uint64(len(raw)) - srcOff
		}
		dst := p.Vaddr - minV
		copy(img[dst:dst+p.Filesz], raw[srcOff:srcOff+p.Filesz])
		copied += p.Filesz
	}

	// 造节表：给反汇编器一个能用的 .text / .data / .eh_frame / .dynamic ✓
	type secT struct {
		name  string
		typ   uint32
		flag  uint64
		addr  uint64
		off   uint64
		size  uint64
		link  string // ★ 要链接到的节名（写节表时解析成序号 ✓ 不设的话符号解析不出来 ✗）
		info  uint32
		align uint64
		ent   uint64
	}
	secs := []secT{}
	for _, p := range loads {
		off := p.Vaddr - minV
		switch {
		case p.Flags&pfX != 0:
			secs = append(secs, secT{name: ".text", typ: shtProgbits, flag: 0x6 /*ALLOC|EXEC*/, addr: p.Vaddr, off: off, size: p.Filesz})
		case p.Flags&pfW != 0:
			secs = append(secs, secT{name: ".data", typ: shtProgbits, flag: 0x3 /*ALLOC|WRITE*/, addr: p.Vaddr, off: off, size: p.Filesz})
		default:
			secs = append(secs, secT{name: ".rodata", typ: shtProgbits, flag: 0x2 /*ALLOC*/, addr: p.Vaddr, off: off, size: p.Filesz})
		}
	}
	for _, p := range phs {
		switch p.Type {
		case ptEhFrame:
			secs = append(secs, secT{name: ".eh_frame_hdr", typ: shtProgbits, flag: 0x2, addr: p.Vaddr, off: p.Vaddr - minV, size: p.Filesz})
		case ptDynamic:
			secs = append(secs, secT{name: ".dynamic", typ: shtDynamic, flag: 0x3, addr: p.Vaddr, off: p.Vaddr - minV, size: p.Filesz, link: ".dynstr", align: 8, ent: 16})
		}
	}

	// ★★ 2026-10-11 新增：顺着 PT_DYNAMIC / PT_NOTE 把动态链接相关的节精确补出来 ✓
	//   不加这一段的话：产物【一个动态符号都没有】✗ 能反汇编但看不到导入导出 ✗
	//   （实测 libquickjs.so：原文件动态符号 105 个，原来产物 0 个 ✗）
	{
		exists := map[string]bool{}
		for _, s := range secs {
			exists[s.name] = true
		}
		addDyn := func(list []dynSec) {
			for _, d := range list {
				if exists[d.name] {
					continue
				}
				al := d.align
				if al == 0 {
					al = 8
				}
				secs = append(secs, secT{
					name: d.name, typ: d.typ, flag: d.flag, addr: d.addr,
					off: d.addr - minV, size: d.size,
					link: d.link, info: d.info, align: al, ent: d.ent,
				})
				exists[d.name] = true
			}
		}
		addDyn(elfBuildDynSections(img, minV, phs))
		addDyn(elfBuildNoteSections(img, minV, phs))
	}
	// 节序号表（sh_link 要按序号写 ✗ 这里先把"名字 → 序号"算出来 ✓）
	//   序号 = 数组下标 + 1（第 0 项是 NULL 节 ✓）
	secIdxByName := map[string]uint16{}
	for i, s := range secs {
		if _, dup := secIdxByName[s.name]; !dup {
			secIdxByName[s.name] = uint16(i + 1)
		}
	}
	secIdxByName[".shstrtab"] = uint16(len(secs) + 1)

	// 组装：img + shstrtab + 节表
	var shstr bytes.Buffer
	shstr.WriteByte(0)
	nameOff := map[string]uint32{}
	for _, s := range secs {
		nameOff[s.name] = uint32(shstr.Len())
		shstr.WriteString(s.name)
		shstr.WriteByte(0)
	}
	nameOff[".shstrtab"] = uint32(shstr.Len())
	shstr.WriteString(".shstrtab")
	shstr.WriteByte(0)

	outBuf := bytes.NewBuffer(img)
	shstrOff := uint64(outBuf.Len())
	outBuf.Write(shstr.Bytes())
	// 8 字节对齐
	for outBuf.Len()%8 != 0 {
		outBuf.WriteByte(0)
	}
	shOff := uint64(outBuf.Len())
	nSec := len(secs) + 1 /*NULL*/ + 1 /*shstrtab*/
	for i := 0; i < nSec; i++ {
		var s elf64Shdr
		if i == 0 {
			_ = binary.Write(outBuf, binary.LittleEndian, s)
			continue
		}
		idx := i - 1
		if idx < len(secs) {
			st := secs[idx]
			// ★ 把 link / info / align / entsize 都写对 ✗
			//   原来 Link 恒为 0 → .dynsym 找不到自己的字符串表 → 符号全解析不出来 ✓
			al := st.align
			if al == 0 {
				al = 16
			}
			var link uint32
			if st.link != "" {
				if li, ok := secIdxByName[st.link]; ok {
					link = uint32(li)
				}
			}
			s = elf64Shdr{
				Name: nameOff[st.name], Type: st.typ, Flags: st.flag,
				Addr: st.addr, Offset: st.off, Size: st.size,
				Link: link, Info: st.info, Addralign: al, Entsize: st.ent,
			}
		} else {
			s = elf64Shdr{Name: nameOff[".shstrtab"], Type: shtStrtab, Offset: shstrOff, Size: uint64(shstr.Len()), Addralign: 1}
		}
		_ = binary.Write(outBuf, binary.LittleEndian, s)
	}
	final := outBuf.Bytes()

	// 修 ELF 头：e_type（内存 dump 常见 ET_EXEC ✗ 改成 ET_DYN 更容易被工具接受 ✓ 可选）+ 节表字段
	h2 := *h
	h2.Shoff = shOff
	h2.Shentsize = 64
	h2.Shnum = uint16(nSec)
	h2.Shstrndx = uint16(nSec - 1)
	// e_phoff 保持（我们在文件头后面原样保留了 phdr 区吗？—— 没有 ✗ 新文件是"段镜像" ✗
	// 所以把 e_phoff 指向原 phdr 在新文件里的位置：由于新文件偏移=vaddr-minV ✗
	// phdr 原本在文件头后（base+phoff ✓）→ 直接拷一份到头部后面 ✓
	hdr := bytes.NewBuffer(nil)
	_ = binary.Write(hdr, binary.LittleEndian, h2)
	// 把 phdr 也写进新文件（紧跟 ELF 头 ✓），并修正 e_phoff
	phOff := uint64(hdr.Len())
	for _, p := range phs {
		_ = binary.Write(hdr, binary.LittleEndian, p)
	}
	h2.Phoff = phOff
	hdr.Reset()
	_ = binary.Write(hdr, binary.LittleEndian, h2)
	for _, p := range phs {
		_ = binary.Write(hdr, binary.LittleEndian, p)
	}
	pad := int(phOff+uint64(len(phs))*56) - hdr.Len()
	for i := 0; i < pad; i++ {
		hdr.WriteByte(0)
	}
	// 头部区放在最前面，段镜像紧随其后（偏移需要 +headLen ✗ 或者把段偏移整体加上 headLen ✓）
	headLen := uint64(hdr.Len())
	out2 := bytes.NewBuffer(nil)
	out2.Write(hdr.Bytes())
	out2.Write(final)
	// 修正所有节的文件偏移：段镜像整体后移 headLen ✓
	fix := out2.Bytes()
	for i := 0; i < int(nSec); i++ {
		off := headLen + shOff + uint64(i)*64
		if off+64 > uint64(len(fix)) {
			break
		}
		var sh elf64Shdr
		_ = binary.Read(bytes.NewReader(fix[off:off+64]), binary.LittleEndian, &sh)
		if sh.Type == shtStrtab && i == int(nSec-1) {
			sh.Offset += headLen
		} else if i > 0 {
			if sh.Offset+sh.Size <= uint64(len(img)) {
				sh.Offset += headLen
			}
		}
		copy(fix[off:off+64], shdrBytes(sh))
	}
	// 修正 e_shoff
	var eh elf64Hdr
	_ = binary.Read(bytes.NewReader(fix[:64]), binary.LittleEndian, &eh)
	eh.Shoff = headLen + shOff
	copy(fix[:64], hdrBytes(eh))

	outPath := strings.TrimSpace(argString(args, "out"))
	if outPath == "" {
		ext := filepath.Ext(path)
		outPath = strings.TrimSuffix(path, ext) + ".fixed.so"
	}
	if err := os.WriteFile(outPath, fix, 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	return jsonString(map[string]any{
		"ok": true, "input": path, "output": outPath,
		"原文件大小": len(raw), "新文件大小": len(fix),
		"镜像类型": map[bool]string{true: "内存镜像（按 vaddr 对齐 ✓）", false: "文件镜像（按 p_offset ✓）"}[memImage],
		"基址(vaddr)": fmt.Sprintf("0x%x", minV),
		"已拷段字节": copied,
		"补出的节": []string{
			".text / .data / .rodata（按段权限 ✓）", ".eh_frame_hdr", ".dynamic",
			"★ 动态链接相关（顺着 PT_DYNAMIC 精确切出 ✓）：",
			".dynstr", ".dynsym", ".gnu.hash / .hash", ".gnu.version", ".gnu.version_r",
			".rela.dyn", ".rela.plt", ".init_array", ".fini_array",
			"★ 从 PT_NOTE 切出：.note.gnu.build-id / .note.android.ident",
			".shstrtab",
		},
		"下一步":   "用 elf_disasm / elf_funcs / elf_symbols 或（装了 r2 后）r2_cmd 分析 output ✓",
		"注意":     "如果原文件内容是加密的 ✗ 修好节表也只是能反汇编出乱码 ✗ 那种必须先在运行时脱壳 ✓",
	}), false
}

func hdrBytes(h elf64Hdr) []byte {
	b := bytes.NewBuffer(nil)
	_ = binary.Write(b, binary.LittleEndian, h)
	return b.Bytes()
}

func shdrBytes(s elf64Shdr) []byte {
	b := bytes.NewBuffer(nil)
	_ = binary.Write(b, binary.LittleEndian, s)
	return b.Bytes()
}

// ---------------------------------------------------------------- mem_dump_module

type mapLine struct {
	start, end uint64
	perms      string
	offset     uint64
	path       string
}

func readMaps(pid int) ([]mapLine, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	out := []mapLine{}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) < 6 {
			continue
		}
		var s, e uint64
		if _, err := fmt.Sscanf(f[0], "%x-%x", &s, &e); err != nil {
			continue
		}
		var off uint64
		fmt.Sscanf(f[2], "%x", &off)
		out = append(out, mapLine{start: s, end: e, perms: f[1], offset: off, path: strings.Join(f[5:], " ")})
	}
	return out, nil
}

func toolMemDumpModule(args Args) (string, bool) {
	pidS := strings.TrimSpace(argString(args, "pid"))
	name := strings.TrimSpace(argString(args, "name"))
	if pidS == "" || name == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 pid 和模块名 ✓"}), true
	}
	pid, err := strconv.Atoi(pidS)
	if err != nil {
		if p := pidOf(name); p > 0 {
			pid, name = p, pidS
		} else {
			return jsonString(map[string]any{"ok": false, "error": "pid 不是数字，也找不到这个包名 ✗"}), true
		}
	}
	ms, err := readMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读 maps 失败：" + err.Error()}), true
	}
	hit := []mapLine{}
	for _, m := range ms {
		if m.path != "" && strings.Contains(m.path, name) && !strings.Contains(m.path, "(") {
			hit = append(hit, m)
		}
	}
	if len(hit) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "这个进程里没找到含 '" + name + "' 的映射 ✗（名字要带 .so ✓ 或用更短的关键词 ✓）"}), true
	}
	sort.Slice(hit, func(i, j int) bool { return hit[i].start < hit[j].start })
	// 找 offset==0 的那一段 = 文件起点 ✓
	var base uint64
	found := false
	for _, m := range hit {
		if m.offset == 0 {
			base = m.start
			found = true
			break
		}
	}
	if !found {
		base = hit[0].start // 退化：从第一段开始（结果会带偏移 ✗ 会在下面提示 ✓）
	}
	end := uint64(0)
	for _, m := range hit {
		if m.end > end {
			end = m.end
		}
	}
	size := end - base
	if size == 0 || size > 512*1024*1024 {
		return jsonString(map[string]any{"ok": false, "error": fmt.Sprintf("算出来尺寸不合理：%d ✗", size)}), true
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "打开 /proc/pid/mem 失败（要 root ✓）：" + err.Error()}), true
	}
	defer mem.Close()
	buf := make([]byte, size)
	n, rerr := mem.ReadAt(buf, int64(base))
	if rerr != nil && n == 0 {
		return jsonString(map[string]any{"ok": false, "error": "读内存失败：" + rerr.Error()}), true
	}
	buf = buf[:n]
	out := strings.TrimSpace(argString(args, "out"))
	if out == "" {
		d := filepath.Join(workDir(), "dumps")
		os.MkdirAll(d, 0o755)
		out = filepath.Join(d, fmt.Sprintf("%s.%d.mem.so", strings.ReplaceAll(name, "/", "_"), pid))
	} else {
		os.MkdirAll(filepath.Dir(out), 0o755)
	}
	if err := os.WriteFile(out, buf, 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	segs := []string{}
	for _, m := range hit {
		segs = append(segs, fmt.Sprintf("%s off=0x%x %s", m.perms, m.offset, filepath.Base(m.path)))
	}
	return jsonString(map[string]any{
		"ok": true, "pid": pid, "module": name, "output": out,
		"导出字节": len(buf),
		"内存基址": fmt.Sprintf("0x%x", base),
		"段":      segs,
		"对齐说明":  "文件偏移 0 = 内存地址 0x" + fmt.Sprintf("%x", base) + "（基址已记在上面 ✓）",
		"下一步":   "elf_fixdump(path=\"" + out + "\") → 补出节表 → 再 elf_disasm / elf_symbols 分析 ✓",
		"注意":     "若目标 so 还没解密完（反调试/延迟解密 ✗）这里导出到的仍是密文 ✗ 换时机再 dump ✓",
	}), false
}

// pidOf 按进程名/包名查 PID（2026-10-01 ✓）
func pidOf(name string) int {
	r := runShell("ps -A -o pid,args 2>/dev/null | grep -F "+shq(name)+" | grep -v grep | head -1", 10)
	s := strings.TrimSpace(r.Stdout)
	if s == "" {
		return 0
	}
	n, _ := strconv.Atoi(strings.Fields(s)[0])
	return n
}
