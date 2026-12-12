package main

// ============================================================================
// dex_dump —— 从运行中的进程内存里把 DEX 挖出来（脱壳辅助）（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #10 ✓：
//   「加固只识别不解包 ✗ 能判断"未加固/某壳"✗
//     但没有**内存 dump dex**、**dex 修复**、**脱壳辅助** ✗
//     遇到真加壳这工具链就断了 ✗」
// ★ 脱壳第一步 ✓：加壳的 App 运行时一定在内存里把真 dex 还原出来 ✓
//   → **扫进程内存找 dex 魔数** ✓✓ 就能把真 dex 挖出来 ✓（root 就行 ✓ 不用 hook）
// ============================================================================

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type ddHit struct {
	Shell   bool
	Pid     string
	Addr    uint64
	Size    uint32
	Ver     string
	Segment string
	Saved   string
}

func ddCountShell(hs []ddHit) int {
	n := 0
	for i := range hs {
		if hs[i].Shell {
			n++
		}
	}
	return n
}

func ddFindPid(t string) string {
	if t == "" {
		return ""
	}
	if _, err := strconv.Atoi(t); err == nil {
		return t
	}
	r := runShell("pidof "+shq(t)+" 2>/dev/null | tr ' ' '\\n' | head -1", 15)
	pid := strings.TrimSpace(r.Stdout)
	if pid == "" {
		r2 := runShell("ps -A -o PID,NAME 2>/dev/null | grep -F "+shq(t)+" | head -1 | awk '{print $1}'", 15)
		pid = strings.TrimSpace(r2.Stdout)
	}
	return pid
}

func toolDexDump(args Args) (string, bool) {
	target := argString(args, "target")
	if target == "" {
		target = argString(args, "package")
	}
	if target == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 target（包名 或 pid）"}), true
	}
	outDir := argString(args, "out")
	if outDir == "" {
		outDir = "/storage/emulated/0/locamcpAI/dexdump"
	}
	maxDex := argInt(args, "max", 20)
	if maxDex <= 0 || maxDex > 100 {
		maxDex = 20
	}
	pid := ddFindPid(target)
	if pid == "" {
		return jsonString(map[string]any{"ok": false, "error": "找不到进程 ✗ " + target + "（App 要先启动起来 ✓）"}), true
	}
	mb, err := os.ReadFile("/proc/" + pid + "/maps")
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到 /proc/" + pid + "/maps（要 root ✓）: " + err.Error()}), true
	}
	mem, err := os.Open("/proc/" + pid + "/mem")
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "打不开 /proc/" + pid + "/mem（要 root ✓ 且进程还活着 ✓）: " + err.Error()}), true
	}
	defer mem.Close()
	os.MkdirAll(outDir, 0755)

	var hits []ddHit
	seen := map[uint64]bool{}
	for _, line := range strings.Split(string(mb), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.Contains(f[1], "r") {
			continue
		}
		segs := strings.Split(f[0], "-")
		if len(segs) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(segs[0], 16, 64)
		end, e2 := strconv.ParseUint(segs[1], 16, 64)
		if e1 != nil || e2 != nil || end <= start {
			continue
		}
		segName := ""
		if len(f) >= 6 {
			segName = f[5]
		}
		const chunk = 8 << 20
		var off uint64 = start
		var carry []byte
		for off < end {
			n := uint64(chunk)
			if end-off < n {
				n = end - off
			}
			buf := make([]byte, n)
			cnt, rerr := mem.ReadAt(buf, int64(off))
			if rerr != nil && cnt <= 0 {
				break
			}
			buf = buf[:cnt]
			data := buf
			if len(carry) > 0 {
				data = append(carry, buf...)
			}
			for i := 0; i+40 <= len(data); i++ {
				if data[i] != 'd' || data[i+1] != 'e' || data[i+2] != 'x' || data[i+3] != '\n' {
					continue
				}
				if data[i+7] != 0 || data[i+4] != '0' {
					continue
				}
				fsz := binary.LittleEndian.Uint32(data[i+0x20:])
				if fsz < 1000 || fsz > (256<<20) {
					continue
				}
				abs := off - uint64(len(carry)) + uint64(i)
				if seen[abs] {
					continue
				}
				seen[abs] = true
				hits = append(hits, ddHit{Pid: pid, Addr: abs, Size: fsz, Ver: string(data[i+4 : i+7]), Segment: segName})
				if len(hits) >= maxDex*3 {
					break
				}
			}
			if len(data) > 8 {
				carry = append([]byte{}, data[len(data)-8:]...)
			} else {
				carry = nil
			}
			off += n
		}
		if len(hits) >= maxDex*3 {
			break
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].Addr < hits[j].Addr })
	saved := 0
	for i := range hits {
		if saved >= maxDex {
			break
		}
		h := &hits[i]
		buf := make([]byte, h.Size)
		n, _ := mem.ReadAt(buf, int64(h.Addr))
		if n <= 0 {
			continue
		}
		buf = buf[:n]
		if len(buf) < 112 || string(buf[0:4]) != "dex\n" {
			continue
		}
		// ★ 内容校验 ✓（实测发现有的命中是"空壳"✗ 头对但 classDefs/methodIds 全 0 ✓
		//   那是已释放的旧 dex / mmap 片段 / 数据巧合 ✗ → 直接按内容判真伪 ✓✓）
		classDefsN := binary.LittleEndian.Uint32(buf[0x60:])
		methodIdsN := binary.LittleEndian.Uint32(buf[0x58:])
		stringIdsN := binary.LittleEndian.Uint32(buf[0x38:])
		if classDefsN == 0 && methodIdsN == 0 && stringIdsN == 0 {
			h.Shell = true
			continue
		}
		fn := fmt.Sprintf("%s/dump_%s_%s_0x%x.dex", outDir, pid, h.Ver, h.Addr)
		if err := os.WriteFile(fn, buf, 0644); err != nil {
			continue
		}
		h.Saved = fn
		saved++
	}
	var list []map[string]any
	for _, h := range hits {
		m := map[string]any{
			"内存地址": fmt.Sprintf("0x%x", h.Addr), "版本": h.Ver,
			"大小": h.Size, "段": h.Segment,
		}
		if h.Saved != "" {
			m["已保存"] = h.Saved
		}
		if h.Shell {
			m["⚠空壳"] = "头是 dex 但 classDefs/methodIds/stringIds 全 0 → 不是真 dex（已跳过不保存）"
		}
		list = append(list, m)
	}
	out := map[string]any{
		"ok": saved > 0, "目标": target, "pid": pid,
		"扫到dex数": len(hits), "已保存": saved,
		"其中空壳(已跳过)": ddCountShell(hits), "输出目录": outDir, "dex": list,
	}
	if saved == 0 {
		if len(hits) == 0 {
			out["error"] = "内存里没扫到 dex 魔数 ✗ → ① App 还没跑起来（先启动 ✓）② 纯 native 应用 ✓ ③ 要 root ✓"
		} else {
			out["error"] = "扫到了但读不出来 ✗（内存段可能已释放 ✓ 再试一次 ✓ 或让 App 停在某界面 ✓）"
		}
	} else {
		out["tip"] = "★ 这些就是**运行时还原出来的真 dex** ✓✓ 加壳的 App 用这招就能把真代码挖出来 ✓ " +
			"下一步：dex_classes / dex_strings 直接分析它们 ✓"
	}
	return jsonString(out), saved == 0
}

func init() {
	reg(&Tool{
		Name:        "dex_dump",
		Description: "从运行中的进程内存里把 DEX 挖出来(脱壳辅助:扫 dex 魔数并按 file_size 精确 dump)",
		InputSchema: obj(
			prop("target", "包名 或 pid(App 要先启动起来)", true),
			prop("out", "输出目录(默认 /storage/emulated/0/locamcpAI/dexdump)", false),
			prop("max", "最多保存几个 dex,默认20", false),
		),
		Handler: toolDexDump,
	})
}
