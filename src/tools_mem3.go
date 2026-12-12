package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

func init() {
	reg(&Tool{Name: "mem_modules", Description: "列出进程已加载的模块(so)及基址，用于 基址+偏移 稳定寻址", InputSchema: obj(
		prop("pid", "进程 PID", true),
	), Handler: toolMemModules})
	reg(&Tool{Name: "mem_resolve", Description: "计算 模块基址+偏移 的实际地址", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("module", "模块名，如 libil2cpp.so（支持部分匹配）", true),
		prop("offset", "偏移，如 0x1A2B3C", true),
	), Handler: toolMemResolve})
	reg(&Tool{Name: "mem_read_module", Description: "按 模块+偏移 读取内存（稳定地址）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("module", "模块名", true),
		prop("offset", "偏移", true),
		prop("type", "i32|i64|float|bytes", false),
		prop("size", "bytes 时的长度", false),
	), Handler: toolMemReadModule})
	reg(&Tool{Name: "mem_write_module", Description: "按 模块+偏移 写入内存（稳定地址）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("module", "模块名", true),
		prop("offset", "偏移", true),
		prop("type", "i32|i64|float|bytes", true),
		prop("value", "值（bytes 用十六进制）", true),
	), Handler: toolMemWriteModule})

	reg(&Tool{Name: "mem_scan_unknown", Description: "模糊搜索第1步：给全内存建快照（不知道具体数值时用）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("type", "i32|i64|float", true),
		prop("maxEntries", "最大条目数，默认150万，上限300万", false),
	), Handler: toolMemScanUnknown})
	reg(&Tool{Name: "mem_scan_change", Description: "模糊搜索第2步：筛选【变了/没变/变大/变小】的值（可反复使用逐步缩小）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("mode", "changed|unchanged|increased|decreased", true),
		prop("maxResults", "最多返回，默认50", false),
	), Handler: toolMemScanChange})
	reg(&Tool{Name: "mem_scan_unknown_info", Description: "查看当前模糊搜索快照状态", InputSchema: obj(), Handler: toolScanUnknownInfo})
	reg(&Tool{Name: "mem_scan_unknown_clear", Description: "清除模糊搜索快照", InputSchema: obj(), Handler: toolScanUnknownClear})
}

// ---------------- 模块基址 ----------------
type modInfo struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Base string `json:"base"`
	Size uint64 `json:"size"`
}

func listModules(pid int) ([]modInfo, error) {
	regs, err := parseMaps(pid)
	if err != nil {
		return nil, err
	}
	type agg struct {
		base uint64
		size uint64
		path string
	}
	m := map[string]*agg{}
	for _, r := range regs {
		if r.Path == "" || !strings.Contains(r.Path, "/") {
			continue
		}
		if strings.HasPrefix(r.Path, "/dev/") || strings.HasPrefix(r.Path, "/memfd:") {
			continue
		}
		a, ok := m[r.Path]
		if !ok {
			m[r.Path] = &agg{base: r.Start, size: r.Size, path: r.Path}
		} else {
			if r.Start < a.base {
				a.base = r.Start
			}
			a.size += r.Size
		}
	}
	out := []modInfo{}
	for _, a := range m {
		out = append(out, modInfo{
			Name: filepathBase(a.path), Path: a.path,
			Base: fmt.Sprintf("0x%x", a.base), Size: a.size,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Size > out[j].Size })
	return out, nil
}

func filepathBase(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func findModule(pid int, name string) (modInfo, bool) {
	mods, err := listModules(pid)
	if err != nil {
		return modInfo{}, false
	}
	n := strings.ToLower(strings.TrimSpace(name))
	for _, m := range mods { // 精确 / 文件名精确
		if strings.ToLower(m.Name) == n || strings.ToLower(m.Path) == n {
			return m, true
		}
	}
	for _, m := range mods { // 部分匹配
		if strings.Contains(strings.ToLower(m.Name), n) {
			return m, true
		}
	}
	return modInfo{}, false
}

func toolMemModules(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	if pid <= 0 {
		return jsonString(map[string]any{"error": "需要 pid"}), true
	}
	mods, err := listModules(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"pid": pid, "count": len(mods), "modules": mods}), false
}

func resolveModuleAddr(pid int, module, offsetS string) (uint64, modInfo, error) {
	m, ok := findModule(pid, module)
	if !ok {
		return 0, modInfo{}, fmt.Errorf("未找到模块: %s", module)
	}
	var base uint64
	fmt.Sscanf(m.Base, "0x%x", &base)
	off, ok2 := parseAddr(offsetS)
	if !ok2 {
		return 0, m, fmt.Errorf("偏移解析失败: %s", offsetS)
	}
	return base + off, m, nil
}

func toolMemResolve(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	mod := argString(args, "module")
	if pid <= 0 || mod == "" {
		return jsonString(map[string]any{"error": "需要 pid 与 module"}), true
	}
	addr, m, err := resolveModuleAddr(pid, mod, argString(args, "offset"))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{
		"module": m.Name, "base": m.Base, "offset": argString(args, "offset"),
		"address": fmt.Sprintf("0x%x", addr),
	}), false
}

func toolMemReadModule(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	mod := argString(args, "module")
	typ := argString(args, "type")
	if typ == "" {
		typ = "i32"
	}
	if pid <= 0 || mod == "" {
		return jsonString(map[string]any{"error": "需要 pid 与 module"}), true
	}
	addr, m, err := resolveModuleAddr(pid, mod, argString(args, "offset"))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	size := argInt(args, "size", 16)
	if typ == "i32" {
		size = 4
	} else if typ == "i64" || typ == "float" {
		size = 8
		if typ == "float" {
			size = 4
		}
	}
	if size <= 0 || size > 4096 {
		size = 16
	}
	buf, err := memReadAt(pid, addr, size)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	out := map[string]any{
		"module": m.Name, "base": m.Base,
		"address": fmt.Sprintf("0x%x", addr), "hex": fmt.Sprintf("%x", buf),
	}
	if typ == "i32" && len(buf) >= 4 {
		out["i32"] = int32(binary.LittleEndian.Uint32(buf))
	}
	if typ == "i64" && len(buf) >= 8 {
		out["i64"] = int64(binary.LittleEndian.Uint64(buf))
	}
	if typ == "float" && len(buf) >= 4 {
		out["float"] = math.Float32frombits(binary.LittleEndian.Uint32(buf))
	}
	return jsonString(out), false
}


func toolMemWriteModule(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	mod := argString(args, "module")
	typ := argString(args, "type")
	value := argString(args, "value")
	if pid <= 0 || mod == "" || typ == "" {
		return jsonString(map[string]any{"error": "需要 pid/module/type/value"}), true
	}
	addr, m, err := resolveModuleAddr(pid, mod, argString(args, "offset"))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	data, err := buildTypedBytes(typ, value)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if err := writeMemBytes(pid, addr, data); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{
		"ok": true, "module": m.Name, "address": fmt.Sprintf("0x%x", addr),
		"type": typ, "value": value,
	}), false
}

// ---------------- 模糊搜索 ----------------
type memSnap struct {
	pid   int
	typ   string
	addrs []uint64
	vals  []int64
	born  int64
}

var (
	snapMu    sync.Mutex
	snapshots = map[int]*memSnap{}
)


func toolMemScanUnknown(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	typ := argString(args, "type")
	maxEntries := argInt(args, "maxEntries", 1500000)
	if maxEntries <= 0 || maxEntries > 3000000 {
		maxEntries = 1500000
	}
	if pid <= 0 || (typ != "i32" && typ != "i64" && typ != "float") {
		return jsonString(map[string]any{"error": "需要 pid 与 type(i32/i64/float)"}), true
	}
	start := time.Now()
	regs, err := parseMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	size := 4
	if typ == "i64" {
		size = 8
	}
	addrs := make([]uint64, 0, 4096)
	vals := make([]int64, 0, 4096)
	var scanned uint64
	for _, rg := range regs {
		if len(addrs) >= maxEntries {
			break
		}
		if !strings.Contains(rg.Perms, "rw") || rg.Size == 0 || rg.Size > 256<<20 {
			continue
		}
		chunk := make([]byte, 1<<20)
		var off uint64
		for off < rg.Size {
			read := uint64(len(chunk))
			if read > rg.Size-off {
				read = rg.Size - off
			}
			n, rerr := f.ReadAt(chunk[:read], int64(rg.Start+off))
			if n == 0 {
				break
			}
			scanned += uint64(n)
			step := uint64(size)
			for i := 0; uint64(i)+step <= uint64(n); i += int(step) {
				var v int64
				if typ == "i32" || typ == "float" {
					v = int64(int32(binary.LittleEndian.Uint32(chunk[i:])))
				} else {
					v = int64(binary.LittleEndian.Uint64(chunk[i:]))
				}
				addrs = append(addrs, rg.Start+off+uint64(i))
				vals = append(vals, v)
				if len(addrs) >= maxEntries {
					break
				}
			}
			if rerr != nil {
				break
			}
			off += uint64(n)
		}
	}
	snapMu.Lock()
	snapshots[pid] = &memSnap{pid: pid, typ: typ, addrs: addrs, vals: vals, born: time.Now().Unix()}
	snapMu.Unlock()
	return jsonString(map[string]any{
		"ok": true, "pid": pid, "type": typ,
		"entries": len(addrs), "scannedBytes": scanned,
		"elapsedMs": time.Since(start).Milliseconds(),
		"next":      "去让数值变化，然后调用 mem_scan_change（mode=changed/increased/decreased）",
	}), false
}

func toolMemScanChange(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	mode := strings.ToLower(argString(args, "mode"))
	maxRes := argInt(args, "maxResults", 50)
	if pid <= 0 || mode == "" {
		return jsonString(map[string]any{"error": "需要 pid 与 mode"}), true
	}
	if maxRes <= 0 || maxRes > 5000 {
		maxRes = 50
	}
	snapMu.Lock()
	s := snapshots[pid]
	if s == nil {
		snapMu.Unlock()
		return jsonString(map[string]any{"error": "没有快照，请先调用 mem_scan_unknown"}), true
	}
	// 复制出来，避免长时间持锁
	addrs := append([]uint64(nil), s.addrs...)
	vals := append([]int64(nil), s.vals...)
	typ := s.typ
	snapMu.Unlock()

	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	newAddrs := addrs[:0]
	newVals := vals[:0]
	sample := []map[string]any{}
	for i, a := range addrs {
		buf, _, ok := readTyped(f, a, typ)
		if !ok {
			continue
		}
		var cur int64
		if typ == "i64" {
			if len(buf) < 8 {
				continue
			}
			cur = int64(binary.LittleEndian.Uint64(buf))
		} else {
			if len(buf) < 4 {
				continue
			}
			cur = int64(int32(binary.LittleEndian.Uint32(buf)))
		}
		old := vals[i]
		keep := false
		switch mode {
		case "changed":
			keep = cur != old
		case "unchanged":
			keep = cur == old
		case "increased":
			keep = cur > old
		case "decreased":
			keep = cur < old
		default:
			return jsonString(map[string]any{"error": "mode 必须是 changed|unchanged|increased|decreased"}), true
		}
		if keep {
			newAddrs = append(newAddrs, a)
			newVals = append(newVals, cur)
			if len(sample) < maxRes {
				sample = append(sample, map[string]any{
					"address": fmt.Sprintf("0x%x", a), "old": old, "new": cur,
				})
			}
		}
	}
	snapMu.Lock()
	snapshots[pid] = &memSnap{pid: pid, typ: typ, addrs: append([]uint64(nil), newAddrs...), vals: append([]int64(nil), newVals...), born: time.Now().Unix()}
	snapMu.Unlock()

	return jsonString(map[string]any{
		"pid": pid, "mode": mode, "remaining": len(newAddrs),
		"shown": len(sample), "sample": sample,
		"tip": "可反复调用继续缩小；拿到少量地址后用 mem_read/mem_write 或 mem_refine",
	}), false
}

func toolScanUnknownInfo(Args) (string, bool) {
	snapMu.Lock()
	defer snapMu.Unlock()
	out := []map[string]any{}
	for pid, s := range snapshots {
		out = append(out, map[string]any{
			"pid": pid, "type": s.typ, "entries": len(s.addrs), "born": s.born,
		})
	}
	return jsonString(map[string]any{"count": len(out), "snapshots": out}), false
}

func toolScanUnknownClear(Args) (string, bool) {
	snapMu.Lock()
	n := len(snapshots)
	snapshots = map[int]*memSnap{}
	snapMu.Unlock()
	return jsonString(map[string]any{"ok": true, "cleared": n}), false
}

var _ = os.Getpid
