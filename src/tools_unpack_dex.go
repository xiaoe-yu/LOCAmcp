package main

// ============================================================================
// tools_unpack_dex.go —— ★ DEX 内存脱壳（2026-10-11 新增）
// ------------------------------------------------------------
// 原理（和 unpack_so 完全一致 ✓）：
//   · 磁盘上的 dex 可以加密/加固 ✗ 但**被 ART 执行的 dex 在内存里必然是明文** ✓
//     （解释器/编译器要读 dex 结构才能跑 ✓ 这是硬约束 ✓）
//   · 主流加固（360 / 腾讯乐固 / 梆梆 / 爱加密 …）都是「运行时解密 dex → 交给 ART」
//     → 解密后的那份明文一定在内存里 ✓
//   · 所以只要扫目标进程的可读内存，找 dex 魔数就能拿到真实 dex ✓✓
//
// 与 unpack_so 的分工：
//   · unpack_so  → ELF（so 脱壳）
//   · unpack_dex → DEX（dex 脱壳）  ← 本文件
//
// 流程：扫内存 → 认 dex/cdex 魔数 → 校验 dex 头 → 按 file_size 整段 dump
//       → 重算 Adler-32 校验和与 SHA-1 签名（否则 baksmali/jadx 会报校验错）
//       → 报告类数/字符串数（用来判断"这份是不是真的 dex"）
// 用法：unpack_dex(pid="com.xxx")            ← 建议先把 App 启动到主界面再脱
//       unpack_dex(pid="com.xxx", hint="")   ← hint 一般留空，全扫
// ============================================================================

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/adler32"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// dex 头固定字段的偏移与常量（标准 dex 与 CompactDex 在 file_size/header_size 上一致 ✓）
const (
	dexOffChecksum   = 0x08 // u32 Adler-32(其后全部)
	dexOffSignature  = 0x0c // [20]byte SHA-1(0x20 之后全部)
	dexOffFileSize   = 0x20 // u32
	dexOffHeaderSize = 0x24 // u32
	dexOffEndianTag  = 0x28 // u32 = 0x12345678
	dexOffStringSize = 0x38 // u32 字符串数
	dexOffClassSize  = 0x60 // u32 类定义数

	dexEndianTag = 0x12345678
	dexHeadsize  = 0x70 // 标准 dex 头长度
)

func init() {
	reg(&Tool{
		Name: "unpack_dex",
		Description: "★★ DEX 内存脱壳：扫目标进程内存里的 dex 明文 → 整段 dump → 重算校验和 ✓（加固 APK 逆向刚需 ✓ 不用 frida ✗ 磁盘加密也没关系 ✓）",
		InputSchema: obj(
			prop("pid", "进程 PID 或包名（要正在运行 ✓ 建议先启动到主界面再脱 ✓）", true),
			prop("hint", "只要路径含这个关键字的（一般留空=全扫 ✓）", false),
			prop("minKB", "小于这个大小的忽略（默认 64 KB ✓ 过滤内存碎片 ✓）", false),
			prop("maxMB", "单个 dex 上限 MB（默认 64 ✓）", false),
			prop("out", "输出目录（默认 工作目录/dexdump ✓）", false),
		),
		Handler: toolUnpackDex,
	})
}

type dexFound struct {
	ver      string
	kind     string // dex / cdex
	addr     uint64
	size     uint32
	classes  uint32
	strings_ uint32
	path     string
	fixed    bool
	sha1     string
}

func toolUnpackDex(args Args) (string, bool) {
	started := time.Now()
	pidS := strings.TrimSpace(argString(args, "pid"))
	hint := strings.TrimSpace(argString(args, "hint"))
	minKB := siteInt(args, "minKB", 64)
	maxMB := siteInt(args, "maxMB", 64)
	if minKB < 0 {
		minKB = 64
	}
	if maxMB <= 0 || maxMB > 1024 {
		maxMB = 64
	}
	if pidS == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 pid 或包名 ✓"}), true
	}
	pid, err := atoiPid(pidS)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	outDir := strings.TrimSpace(argString(args, "out"))
	if outDir == "" {
		outDir = filepath.Join(workDir(), "dexdump")
	}
	os.MkdirAll(outDir, 0o755)

	maps, err := readMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读 maps 失败：" + err.Error()}), true
	}
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "打开 /proc/pid/mem 失败（要 root ✓）：" + err.Error()}), true
	}
	defer mem.Close()

	const chunk = 1 << 20 // 1MB 一块
	minSize := uint32(minKB) * 1024
	maxSize := uint32(maxMB) * 1024 * 1024

	seenAddr := map[uint64]bool{}
	seenHash := map[string]bool{}
	found := []dexFound{}

	// 先按地址排序，保证输出稳定（同一次调用结果可复现 ✓）
	sort.Slice(maps, func(i, j int) bool { return maps[i].start < maps[j].start })

	for _, m := range maps {
		if !strings.HasPrefix(m.perms, "r") {
			continue
		}
		if strings.Contains(m.path, "[vvar]") || strings.Contains(m.path, "[vectors]") {
			continue
		}
		if hint != "" && !strings.Contains(m.path, hint) {
			continue
		}
		sz := m.end - m.start
		// 单段超过 512MB 的直接跳过（正常 dex 不会这么大 ✓ 避免扫爆）
		if sz == 0 || sz > 512*1024*1024 {
			continue
		}

		for off := uint64(0); off < sz; off += chunk {
			n := uint64(chunk)
			if off+n > sz {
				n = sz - off
			}
			buf := procReadAt(mem, m.start+off, int(n))
			if len(buf) < 0x70 {
				break
			}
			p := 0
			for p+0x70 <= len(buf) {
				rel := -1
				// 同时找标准 dex 魔数与 CompactDex 魔数
				i1 := bytes.Index(buf[p:], []byte{'d', 'e', 'x', '\n'})
				i2 := bytes.Index(buf[p:], []byte{'c', 'd', 'e', 'x'})
				switch {
				case i1 >= 0 && (i2 < 0 || i1 <= i2):
					rel = i1
				case i2 >= 0:
					rel = i2
				}
				if rel < 0 {
					break
				}
				hitAddr := m.start + off + uint64(p+rel)
				p += rel + 4
				if seenAddr[hitAddr] {
					continue
				}
				// 头必须能完整读到 ✓
				hdr := procReadAt(mem, hitAddr, 0x70)
				if len(hdr) < 0x70 {
					continue
				}
				kind, ver, ok := dexHeaderOK(hdr, maxSize, minSize)
				if !ok {
					continue
				}
				fileSize := binary.LittleEndian.Uint32(hdr[dexOffFileSize : dexOffFileSize+4])
				img := procReadAt(mem, hitAddr, int(fileSize))
				if uint32(len(img)) < fileSize {
					// 跨段读不全（页边界）→ 放弃这一份，继续找别的
					continue
				}
				sum := sha1.Sum(img)
				key := fmt.Sprintf("%x", sum)
				if seenHash[key] {
					seenAddr[hitAddr] = true
					continue
				}

				name := fmt.Sprintf("%s_%s_%x.%s", filepath.Base(procName(pid)), kind, hitAddr, "dex")
				path := filepath.Join(outDir, name)
				if err := os.WriteFile(path, img, 0o644); err != nil {
					continue
				}
				seenAddr[hitAddr] = true
				seenHash[key] = true

				item := dexFound{
					ver:      ver,
					kind:     kind,
					addr:     hitAddr,
					size:     fileSize,
					classes:  binary.LittleEndian.Uint32(hdr[dexOffClassSize : dexOffClassSize+4]),
					strings_: binary.LittleEndian.Uint32(hdr[dexOffStringSize : dexOffStringSize+4]),
					path:     path,
					sha1:     key,
				}
				// 标准 dex 才重算校验和（cdex 的校验范围不同 ✓ 不碰它）
				if kind == "dex" {
					if fixDexChecksum(path) {
						item.fixed = true
					}
				}
				found = append(found, item)
			}
		}
	}

	res := make([]map[string]any, 0, len(found))
	for _, f := range found {
		res = append(res, map[string]any{
			"版本":   f.ver,
			"类型":   f.kind,
			"内存地址": fmt.Sprintf("0x%x", f.addr),
			"大小":   f.size,
			"类数":   f.classes,
			"字符串数": f.strings_,
			"文件":   f.path,
			"已修校验和": f.fixed,
		})
	}

	return jsonString(map[string]any{
		"ok":    len(res) > 0,
		"pid":   pid,
		"进程":    procName(pid),
		"找到":    len(res),
		"明细":    res,
		"原理":    "内存里被执行的东西必然是明文 ✓ 主流加固都是运行时解密 dex 再交给 ART，所以明文一定在内存里 ✓",
		"下一步":   "对 dump 出来的 dex 跑 dex_classes / dex_strings / jadx_decompile ✓；如果类数是 0 说明这只是一份碎片或壳 dex，把 App 多操作几下再脱一次 ✓",
		"提示":    "建议先把目标 App 启动到主界面、多点几个页面再脱（加固通常懒加载 ✓ 触发得越多捞到的越全 ✓）；内存里同一份 dex 可能有多处副本，这里已按内容去重 ✓",
		"耗时秒":   time.Since(started).Seconds(),
	}), len(res) == 0
}

// dexHeaderOK 校验 dex/cdex 头，返回 (类型, 版本, 是否可用)
func dexHeaderOK(hdr []byte, maxSize, minSize uint32) (string, string, bool) {
	kind := ""
	switch {
	case bytes.HasPrefix(hdr, []byte{'d', 'e', 'x', '\n'}):
		kind = "dex"
	case bytes.HasPrefix(hdr, []byte{'c', 'd', 'e', 'x'}):
		kind = "cdex"
	default:
		return "", "", false
	}

	// 版本串：可见 ASCII 且以 0 结尾（dex 是 "035\0"，cdex 是 "001\0" 之类）
	vb := hdr[4:8]
	for _, c := range vb[:3] {
		if c < '0' || c > '9' {
			return "", "", false
		}
	}
	ver := string(vb[:3])

	fileSize := binary.LittleEndian.Uint32(hdr[dexOffFileSize : dexOffFileSize+4])
	headerSize := binary.LittleEndian.Uint32(hdr[dexOffHeaderSize : dexOffHeaderSize+4])

	// 尺寸合理性：太小是碎片、太大不是 dex
	if fileSize < minSize || fileSize > maxSize {
		return "", "", false
	}
	if headerSize < 0x70 || headerSize > fileSize {
		return "", "", false
	}

	// 标准 dex 必须命中 endian_tag；cdex 没有这个字段，跳过
	if kind == "dex" {
		if binary.LittleEndian.Uint32(hdr[dexOffEndianTag:dexOffEndianTag+4]) != dexEndianTag {
			return "", "", false
		}
		// 类数/字符串数不能离谱（防止把随机数据里的 "dex\n" 当真）
		strN := binary.LittleEndian.Uint32(hdr[dexOffStringSize : dexOffStringSize+4])
		clsN := binary.LittleEndian.Uint32(hdr[dexOffClassSize : dexOffClassSize+4])
		if strN == 0 || strN > 5_000_000 || clsN > 2_000_000 {
			return "", "", false
		}
	}
	return kind, ver, true
}

// fixDexChecksum 就地把 dex 的 Adler-32 校验和与 SHA-1 签名改对。
// 加固脱出来的 dex 这两项常常是加密前的旧值或被打乱，baksmali 会因此报错。
func fixDexChecksum(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil || len(b) < 0x70 {
		return false
	}
	// SHA-1：覆盖 0x20 之后的全部
	sum := sha1.Sum(b[0x20:])
	// Adler-32：覆盖 0x0c 之后的全部（注意不是 0x20 ✓ 这是 dex 规范）
	ad := adler32.Checksum(b[0x0c:])

	changed := false
	if !bytes.Equal(b[dexOffSignature:dexOffSignature+20], sum[:]) {
		copy(b[dexOffSignature:dexOffSignature+20], sum[:])
		changed = true
	}
	if binary.LittleEndian.Uint32(b[dexOffChecksum:dexOffChecksum+4]) != ad {
		binary.LittleEndian.PutUint32(b[dexOffChecksum:dexOffChecksum+4], ad)
		changed = true
	}
	if !changed {
		return false
	}
	return os.WriteFile(path, b, 0o644) == nil
}
