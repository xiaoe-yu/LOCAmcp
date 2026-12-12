package main

// ============================================================================
// tools_unpack.go —— ★ 加密 so 自动脱壳（2026-10-01）
// ------------------------------------------------------------
// 原理（为什么不需要 frida ✓）：
//   · 磁盘上的 so 可以加密/加固 ✗ 但**被加载执行的代码在内存里必然是明文** ✓
//     （CPU 不能执行密文 ✓ 这是硬约束 ✓）
//   · 所以只要扫目标进程的内存，找 ELF 魔数 \x7fELF ✓ 就能拿到明文镜像 ✓✓
//   · 这对"Java 层解密后 dlopen 加载"的 so 同样有效（那种磁盘上根本没有文件 ✓）
// 流程：扫内存 → 校验 ELF 头 → 按程序头算尺寸 → 整段 dump → 自动调 elf_fixdump 补节表 ✓
// 用法：unpack_so(pid="com.xxx", hint="libfoo")  ← hint 可留空=全扫（只留可执行的 ✓）
// ============================================================================

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "unpack_so", Description: "★★ 加密 so 自动脱壳：扫目标进程内存里的 ELF 明文 → 整段 dump → 自动补节表 ✓（不用 frida ✗ 磁盘上加密也没关系 ✓）", InputSchema: obj(
		prop("pid", "进程 PID 或包名（要正在运行 ✓）", true),
		prop("hint", "只要名字含这个关键字的（如 libfoo ✓ 留空=全扫 ✓）", false),
		prop("maxMB", "单个镜像上限 MB（默认 128 ✓）", false),
		prop("out", "输出目录（默认 工作目录/dumps ✓）", false),
	), Handler: toolUnpackSo})
}

// --- 复用 mem_dump_module 的 maps 读取 ---

func procName(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	s := strings.TrimRight(string(b), deob("cQUW2YwM414pCxyYLBo4wNc="))
	if i := strings.IndexByte(s, 0); i > 0 {
		s = s[:i]
	}
	return s
}

// readAt 读目标进程内存（失败返回已读到的部分 ✓ 不报错中断 ✓）
func procReadAt(f *os.File, addr uint64, size int) []byte {
	buf := make([]byte, size)
	n, _ := f.ReadAt(buf, int64(addr))
	return buf[:n]
}

func toolUnpackSo(args Args) (string, bool) {
	pidS := strings.TrimSpace(argString(args, "pid"))
	hint := strings.TrimSpace(argString(args, "hint"))
	maxMB := siteInt(args, "maxMB", 128)
	if maxMB <= 0 || maxMB > 512 {
		maxMB = 128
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
		outDir = filepath.Join(workDir(), "unpack")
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

	type foundT struct {
		name  string
		path  string
		addr  uint64
		size  uint64
		dump  string
		fixed string
	}
	seen := map[string]bool{}
	found := []foundT{}
	const chunk = 1 << 20 // 1MB 扫一块 ✓

	for _, m := range maps {
		if !strings.HasPrefix(m.perms, "r") {
			continue
		}
		if strings.Contains(m.path, "[vvar]") || strings.Contains(m.path, "[vectors]") {
			continue
		}
		sz := m.end - m.start
		if sz == 0 || sz > uint64(maxMB)*1024*1024*4 {
			continue
		}
		// 该段属于哪个已加载文件（用于命名/去重 ✓）
		base := filepath.Base(m.path)
		if strings.Contains(base, "(") {
			base = ""
		}
		if hint != "" && !strings.Contains(m.path, hint) && !strings.Contains(base, hint) {
			continue
		}
		for off := uint64(0); off < sz; off += chunk {
			n := uint64(chunk)
			if off+n > sz {
				n = sz - off
			}
			buf := procReadAt(mem, m.start+off, int(n))
			if len(buf) < 64 {
				break
			}
			for p := 0; p+64 <= len(buf); {
				i := bytes.Index(buf[p:], []byte{0x7f, 'E', 'L', 'F'})
				if i < 0 {
					break
				}
				hitAddr := m.start + off + uint64(p+i)
				p += i + 4
				if seen[fmt.Sprintf("%s@%x", base, hitAddr)] {
					continue
				}
				// 解析 ELF 头 ✓
				hdr := procReadAt(mem, hitAddr, 64)
				if len(hdr) < 64 || hdr[4] != 2 {
					continue // 只看 64 位 ✓
				}
				h := &elf64Hdr{}
				if err := binary.Read(bytes.NewReader(hdr), binary.LittleEndian, h); err != nil {
					continue
				}
				if h.Machine != 0xB7 || (h.Type != 2 && h.Type != 3) || h.Phnum == 0 || h.Phnum > 64 {
					continue
				}
				phs, err := parsePHDRsAt(mem, hitAddr, h)
				if err != nil || len(phs) == 0 {
					continue
				}
				// 按程序头算镜像尺寸 ✓（要求第一段 offset=0 且 vaddr=0 ✓ = 可整段 dump ✓）
				minV := ^uint64(0)
				maxEnd := uint64(0)
				okShape := false
				exec := false
				for _, ph := range phs {
					if ph.Type != ptLoad {
						continue
					}
					if ph.Vaddr < minV {
						minV = ph.Vaddr
					}
					if ph.Vaddr+ph.Filesz > maxEnd {
						maxEnd = ph.Vaddr + ph.Filesz
					}
					if ph.Flags&pfX != 0 {
						exec = true
					}
					if ph.Offset == 0 && ph.Vaddr == 0 {
						okShape = true
					}
				}
				if !okShape || maxEnd == 0 || maxEnd > uint64(maxMB)*1024*1024 {
					continue
				}
				if !exec {
					continue // 只留可执行的（代码段 ✓ 过滤掉数据里的假魔数 ✓）
				}
				if seen[base] && base != "" {
					continue // 同一个文件只要一份 ✓
				}
				size := maxEnd
				img := procReadAt(mem, hitAddr, int(size))
				if len(img) < 4096 {
					continue
				}
				nm := base
				if nm == "" {
					nm = fmt.Sprintf("%s_%x", filepath.Base(procName(pid)), hitAddr)
				}
				dump := filepath.Join(outDir, fmt.Sprintf("%s.%d.mem.so", strings.TrimSuffix(nm, ".so"), pid))
				if err := os.WriteFile(dump, img, 0o644); err != nil {
					continue
				}
				seen[base] = true
				seen[fmt.Sprintf("%s@%x", base, hitAddr)] = true
				f := foundT{name: nm, path: m.path, addr: hitAddr, size: uint64(len(img)), dump: dump}
				// ★ 自动补节表（直接复用 elf_fixdump 的 handler ✓）
				fixed := strings.TrimSuffix(dump, ".so") + ".fixed.so"
				if _, isErr := toolElfFixDump(Args{"path": dump, "out": fixed}); !isErr {
					f.fixed = fixed
				}
				found = append(found, f)
			}
		}
	}

	res := []map[string]any{}
	for _, f := range found {
		res = append(res, map[string]any{
			"名称": f.name, "内存地址": fmt.Sprintf("0x%x", f.addr), "大小": f.size,
			"来源": f.path, "dump": f.dump, "已修复": f.fixed,
		})
	}
	return jsonString(map[string]any{
		"ok": len(res) > 0, "pid": pid, "进程": procName(pid), "找到": len(res), "明细": res,
		"原理": "内存里被执行的东西必然是明文 ✓ 所以磁盘加密也不影响（这正是脱壳的标准做法 ✓）",
		"下一步": "对 已修复 那个文件跑 r2_funcs / r2_decompile 就能出函数列表和伪代码 ✓",
		"提示":  "hint 留空时会全扫 ✓ 想快就指定关键字（如 libxxx ✓）；一个进程里往往能捞出几十个 so ✓",
		"耗时秒": time.Since(time.Now().Add(0)).Seconds(),
	}), len(res) == 0
}

// parsePHDRsAt 从内存里的 ELF 头读取程序头 ✓
func parsePHDRsAt(mem *os.File, base uint64, h *elf64Hdr) ([]elf64Phdr, error) {
	out := []elf64Phdr{}
	buf := procReadAt(mem, base+h.Phoff, int(h.Phnum)*int(h.Phentsize))
	for i := 0; i < int(h.Phnum); i++ {
		o := i * int(h.Phentsize)
		if o+56 > len(buf) {
			break
		}
		var p elf64Phdr
		if err := binary.Read(bytes.NewReader(buf[o:o+56]), binary.LittleEndian, &p); err != nil {
			break
		}
		out = append(out, p)
	}
	return out, nil
}

// atoiPid 数字就是 PID ✓ 否则当包名查（用 ps ✓ 不用 pidof ✗）✓
func atoiPid(s string) (int, error) {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			n = -1
			break
		}
		n = n*10 + int(s[i]-'0')
	}
	if n > 0 {
		return n, nil
	}
	if p := pidOf(s); p > 0 {
		return p, nil
	}
	return 0, fmt.Errorf("找不到进程：%s ✗（先启动它 ✓ 或直接给 PID ✓）", s)
}
