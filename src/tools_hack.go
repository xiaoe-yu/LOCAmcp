package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func init() {
	reg(&Tool{Name: "mem_freeze", Description: "冻结数值：持续把某地址写回固定值（游戏锁定金币/血量）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("address", "地址(十六进制)", true),
		prop("type", "i32|i64|float|bytes", true),
		prop("value", "要锁定的值（bytes 时填十六进制）", true),
	), Handler: toolMemFreeze})
	reg(&Tool{Name: "mem_unfreeze", Description: "解除冻结（不传参数则解除全部）", InputSchema: obj(
		prop("pid", "进程 PID", false),
		prop("address", "地址(十六进制)", false),
	), Handler: toolMemUnfreeze})
	reg(&Tool{Name: "mem_freeze_list", Description: "列出当前所有冻结项", InputSchema: obj(), Handler: toolMemFreezeList})
	reg(&Tool{Name: "mem_aob", Description: "特征码扫描(AOB)：支持 ?? 通配，如 F0 48 ?? ?? 12（跨版本找地址）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("pattern", "特征码，空格分隔，??=通配，如 F0 48 ?? ?? 12", true),
		prop("maxResults", "最多返回，默认 50", false),
	), Handler: toolMemAob})
	reg(&Tool{Name: "mem_pointer_path", Description: "指针链自动扫描：搜出「基址+多层偏移」路径", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("target", "目标地址(十六进制)", true),
		prop("depth", "搜索层数，默认2，最大4", false),
		prop("maxResults", "最多返回路径数，默认10", false),
	), Handler: toolMemPointerPath})
	reg(&Tool{Name: "mem_dump", Description: "导出进程内存段到文件", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("address", "起始地址(十六进制)", true),
		prop("size", "大小(字节，上限64MB)", true),
		prop("path", "保存路径(可选)", false),
	), Handler: toolMemDump})
	reg(&Tool{Name: "mem_watch", Description: "批量监控：对比上次快照，返回哪些地址的值变了", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("type", "i32|i64|float", true),
		prop("addresses", "地址列表(逗号分隔十六进制)", true),
	), Handler: toolMemWatch})
}

func ptraceAttach(pid int) (bool, error) {
	r, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE, 16, uintptr(pid), 0, 0, 0, 0)
	if errno != 0 && r == ^uintptr(0) {
		return false, errno
	}
	var ws syscall.WaitStatus
	syscall.Wait4(pid, &ws, 0, nil)
	return true, nil
}

func ptraceDetach(pid int) {
	syscall.RawSyscall6(syscall.SYS_PTRACE, 17, uintptr(pid), 0, 0, 0, 0)
}

func writeMemBytes(pid int, addr uint64, data []byte) error {
	write := func() error {
		f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		n, err := f.WriteAt(data, int64(addr))
		if err != nil {
			return err
		}
		if n != len(data) {
			return fmt.Errorf("只写入 %d/%d", n, len(data))
		}
		return nil
	}
	err := write()
	if err == nil {
		return nil
	}
	if ok, _ := ptraceAttach(pid); !ok {
		return err
	}
	defer ptraceDetach(pid)
	return write()
}

// ---------- 冻结 ----------
type freezeItem struct {
	pid   int
	addr  uint64
	typ   string
	data  []byte
	stop  chan struct{}
	count int64
}

var (
	freezeMu sync.Mutex
	freezes  = map[string]*freezeItem{}
)

func buildTypedBytes(typ, value string) ([]byte, error) {
	switch typ {
	case "i32", "i64", "float":
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			n2, e2 := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(value), "0x"), 16, 64)
			if e2 != nil {
				return nil, fmt.Errorf("数值解析失败: %s", value)
			}
			n = n2
		}
		if typ == "i32" {
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, uint32(int32(n)))
			return b, nil
		}
		if typ == "float" {
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, math.Float32bits(float32(n)))
			return b, nil
		}
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, uint64(n))
		return b, nil
	case "bytes":
		b, err := hex.DecodeString(strings.ReplaceAll(value, " ", ""))
		if err != nil {
			return nil, fmt.Errorf("%s", "bytes 需为十六进制")
		}
		return b, nil
	}
	return nil, fmt.Errorf("%s", "type 必须是 i32|i64|float|bytes")
}

func toolMemFreeze(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addr, ok := parseAddr(argString(args, "address"))
	typ := argString(args, "type")
	value := argString(args, "value")
	if pid <= 0 || !ok || typ == "" {
		return jsonString(map[string]any{"error": "需要 pid、address、type、value"}), true
	}
	data, err := buildTypedBytes(typ, value)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	key := fmt.Sprintf("%d:0x%x", pid, addr)
	freezeMu.Lock()
	if old, exists := freezes[key]; exists {
		close(old.stop)
		delete(freezes, key)
	}
	it := &freezeItem{pid: pid, addr: addr, typ: typ, data: data, stop: make(chan struct{})}
	freezes[key] = it
	freezeMu.Unlock()

	_ = writeMemBytes(pid, addr, data)
	go func() {
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-it.stop:
				return
			case <-t.C:
				if err := writeMemBytes(pid, addr, data); err == nil {
					it.count++
				}
			}
		}
	}()
	return jsonString(map[string]any{"ok": true, "key": key, "address": fmt.Sprintf("0x%x", addr), "type": typ, "value": value}), false
}

func toolMemUnfreeze(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addrS := argString(args, "address")
	removed := 0
	freezeMu.Lock()
	defer freezeMu.Unlock()
	if pid <= 0 && addrS == "" {
		for k, it := range freezes {
			close(it.stop)
			delete(freezes, k)
			removed++
		}
		return jsonString(map[string]any{"ok": true, "removed": removed, "note": "已解除全部冻结"}), false
	}
	if addr, ok := parseAddr(addrS); ok {
		key := fmt.Sprintf("%d:0x%x", pid, addr)
		if it, exists := freezes[key]; exists {
			close(it.stop)
			delete(freezes, key)
			removed++
		}
	} else {
		for k, it := range freezes {
			if it.pid == pid {
				close(it.stop)
				delete(freezes, k)
				removed++
			}
		}
	}
	return jsonString(map[string]any{"ok": true, "removed": removed}), false
}

func toolMemFreezeList(Args) (string, bool) {
	freezeMu.Lock()
	defer freezeMu.Unlock()
	out := []map[string]any{}
	for k, it := range freezes {
		out = append(out, map[string]any{
			"key": k, "pid": it.pid, "address": fmt.Sprintf("0x%x", it.addr),
			"type": it.typ, "writes": it.count,
		})
	}
	return jsonString(map[string]any{"count": len(out), "freezes": out}), false
}

// ---------- AOB ----------
func parseAob(pattern string) ([]byte, []bool, error) {
	fields := strings.Fields(strings.ReplaceAll(pattern, ",", " "))
	var data []byte
	var mask []bool
	for _, f := range fields {
		if f == "?" || f == "??" || f == "*" || f == "**" || strings.ContainsAny(f, "?*") {
			data = append(data, 0)
			mask = append(mask, true)
			continue
		}
		if len(f) != 2 {
			return nil, nil, fmt.Errorf("字节需为2位十六进制: %s", f)
		}
		b, err := hex.DecodeString(f)
		if err != nil || len(b) != 1 {
			return nil, nil, fmt.Errorf("非法字节: %s", f)
		}
		data = append(data, b[0])
		mask = append(mask, false)
	}
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("%s", "特征码为空")
	}
	return data, mask, nil
}

func matchAob(buf []byte, pat []byte, mask []bool) bool {
	for i := range pat {
		if mask[i] {
			continue
		}
		if buf[i] != pat[i] {
			return false
		}
	}
	return true
}

func toolMemAob(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	pattern := argString(args, "pattern")
	maxRes := argInt(args, "maxResults", 50)
	if pid <= 0 || pattern == "" {
		return jsonString(map[string]any{"error": "需要 pid 与 pattern"}), true
	}
	if maxRes <= 0 || maxRes > 1000 {
		maxRes = 50
	}
	pat, mask, err := parseAob(pattern)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	regs, err := parseMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	found := []string{}
	var scanned uint64
	ov := uint64(len(pat) - 1)
	for _, rg := range regs {
		if len(found) >= maxRes {
			break
		}
		if !strings.Contains(rg.Perms, "r") || rg.Size == 0 || rg.Size > 512<<20 {
			continue
		}
		chunk := make([]byte, (1<<20)+64)
		var off uint64
		for off < rg.Size {
			if len(found) >= maxRes {
				break
			}
			base := rg.Size - off
			read := uint64(1 << 20)
			if read > base {
				read = base
			}
			extra := ov
			if extra > base-read {
				extra = base - read
			}
			total := read + extra
			n, rerr := f.ReadAt(chunk[:total], int64(rg.Start+off))
			if n == 0 {
				break
			}
			scanned += uint64(n)
			buf := chunk[:n]
			for i := 0; uint64(i) < read && i+len(pat) <= len(buf); i++ {
				if matchAob(buf[i:], pat, mask) {
					found = append(found, fmt.Sprintf("0x%x", rg.Start+off+uint64(i)))
					if len(found) >= maxRes {
						break
					}
				}
			}
			if rerr != nil {
				break
			}
			off += read
		}
	}
	return jsonString(map[string]any{"pid": pid, "pattern": pattern, "matches": len(found), "scannedBytes": scanned, "addresses": found}), false
}

// ---------- 指针链 ----------
func findPointersTo(pid int, target uint64, max int) []uint64 {
	regs, err := parseMaps(pid)
	if err != nil {
		return nil
	}
	f, err := openMem(pid)
	if err != nil {
		return nil
	}
	defer f.Close()
	pat := make([]byte, 8)
	binary.LittleEndian.PutUint64(pat, target)
	out := []uint64{}
	for _, rg := range regs {
		if len(out) >= max {
			break
		}
		if !strings.Contains(rg.Perms, "r") || !strings.Contains(rg.Perms, "w") || rg.Size == 0 || rg.Size > 256<<20 {
			continue
		}
		chunk := make([]byte, 1<<20)
		var off uint64
		for off < rg.Size {
			read := uint64(len(chunk))
			if read > rg.Size-off {
				read = rg.Size - off
			}
			n, _ := f.ReadAt(chunk[:read], int64(rg.Start+off))
			if n == 0 {
				break
			}
			buf := chunk[:n]
			for i := 0; i+8 <= len(buf); i += 8 {
				if buf[i] == pat[0] && string(buf[i:i+8]) == string(pat) {
					out = append(out, rg.Start+off+uint64(i))
					if len(out) >= max {
						break
					}
				}
			}
			off += uint64(n)
		}
	}
	return out
}

func toolMemPointerPath(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	target, ok := parseAddr(argString(args, "target"))
	depth := argInt(args, "depth", 2)
	maxRes := argInt(args, "maxResults", 10)
	if pid <= 0 || !ok {
		return jsonString(map[string]any{"error": "需要 pid 与 target"}), true
	}
	if depth < 1 {
		depth = 1
	}
	if depth > 4 {
		depth = 4
	}
	if maxRes <= 0 || maxRes > 50 {
		maxRes = 10
	}

	currentLevel := []uint64{target}
	var chains [][]string
	for d := 0; d < depth; d++ {
		type edge struct {
			from uint64
			to   uint64
		}
		edges := []edge{}
		nextLevel := []uint64{}
		for _, tgt := range currentLevel {
			for _, p := range findPointersTo(pid, tgt, 12) {
				edges = append(edges, edge{p, tgt})
				nextLevel = append(nextLevel, p)
				if len(edges) >= maxRes*4 {
					break
				}
			}
			if len(edges) >= maxRes*4 {
				break
			}
		}
		if len(edges) == 0 {
			break
		}
		// 生成/扩展路径
		var newChains [][]string
		for _, e := range edges {
			if len(chains) == 0 {
				newChains = append(newChains, []string{fmt.Sprintf("0x%x", e.from), fmt.Sprintf("0x%x", e.to)})
			} else {
				for _, c := range chains {
					if c[len(c)-1] == fmt.Sprintf("0x%x", e.to) {
						nc := append([]string{}, c...)
						nc = append(nc, fmt.Sprintf("0x%x", e.from))
						newChains = append(newChains, nc)
					}
				}
			}
		}
		if len(newChains) > 0 {
			chains = newChains
		}
		currentLevel = nextLevel
		if len(chains) >= maxRes*3 {
			break
		}
	}
	out := []any{}
	for i, c := range chains {
		if i >= maxRes {
			break
		}
		out = append(out, c)
	}
	return jsonString(map[string]any{
		"pid": pid, "target": fmt.Sprintf("0x%x", target), "depth": depth,
		"found": len(out), "paths": out,
		"note": "路径从外层基址到目标；用 mem_deref 从最外层地址验证",
	}), false
}

// ---------- dump ----------
func toolMemDump(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addr, ok := parseAddr(argString(args, "address"))
	size := argInt(args, "size", 0)
	p := argString(args, "path")
	if pid <= 0 || !ok || size <= 0 {
		return jsonString(map[string]any{"error": "需要 pid、address、size"}), true
	}
	if size > 64<<20 {
		size = 64 << 20
	}
	if p == "" {
		dir := workDir() + "/dumps"
		os.MkdirAll(dir, 0o755)
		p = fmt.Sprintf("%s/dump_%d_%x_%d.bin", dir, pid, addr, time.Now().Unix())
	}
	regs, _ := parseMaps(pid)
	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	out, err := os.Create(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer out.Close()

	start := addr
	end := addr + uint64(size)
	pos := start
	written := int64(0)
	zerosTo := func(upto uint64) {
		if upto > pos {
			z := make([]byte, upto-pos)
			out.Write(z)
			written += int64(len(z))
			pos = upto
		}
	}
	for _, rg := range regs {
		if pos >= end {
			break
		}
		if rg.End <= pos || rg.Start >= end {
			continue
		}
		segStart := rg.Start
		if segStart < pos {
			segStart = pos
		}
		segEnd := rg.End
		if segEnd > end {
			segEnd = end
		}
		zerosTo(segStart)
		if strings.Contains(rg.Perms, "r") {
			chunk := make([]byte, 1<<20)
			for pos < segEnd {
				read := uint64(len(chunk))
				if read > segEnd-pos {
					read = segEnd - pos
				}
				n, _ := f.ReadAt(chunk[:read], int64(pos))
				if n > 0 {
					out.Write(chunk[:n])
					written += int64(n)
					pos += uint64(n)
				} else {
					zerosTo(segEnd)
				}
			}
		} else {
			zerosTo(segEnd)
		}
	}
	zerosTo(end)
	return jsonString(map[string]any{"ok": true, "path": p, "bytes": written}), false
}

// ---------- watch ----------
var (
	watchMu   sync.Mutex
	watchSnap = map[int]map[uint64]int64{}
)

func toolMemWatch(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	typ := argString(args, "type")
	addrsStr := argString(args, "addresses")
	if pid <= 0 || typ == "" || addrsStr == "" {
		return jsonString(map[string]any{"error": "需要 pid、type、addresses"}), true
	}
	addrs, ok := parseNumList(addrsStr)
	if !ok {
		return jsonString(map[string]any{"error": "addresses 解析失败"}), true
	}
	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	watchMu.Lock()
	snap, exists := watchSnap[pid]
	if !exists {
		snap = map[uint64]int64{}
		watchSnap[pid] = snap
	}
	watchMu.Unlock()

	type change struct {
		Addr string `json:"address"`
		Old  int64  `json:"old"`
		New  int64  `json:"new"`
	}
	changed := []change{}
	current := map[uint64]int64{}
	for _, a := range addrs {
		_, cur, ok := readTyped(f, a, typ)
		if !ok {
			continue
		}
		current[a] = cur
		if old, had := snap[a]; had && old != cur {
			changed = append(changed, change{fmt.Sprintf("0x%x", a), old, cur})
		}
	}
	watchMu.Lock()
	watchSnap[pid] = current
	watchMu.Unlock()

	res := map[string]any{"pid": pid, "watched": len(current), "changed": len(changed), "changes": changed}
	if !exists {
		res["note"] = "已建立快照，再次调用即可看到变化"
	}
	return jsonString(res), false
}
