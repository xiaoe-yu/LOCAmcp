package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func init() {
	reg(&Tool{Name: "mem_regions", Description: "列出目标进程的内存映射区（/proc/pid/maps），用于定位可读写区域", InputSchema: obj(
		prop("pid", "进程 PID", true),
	), Handler: toolMemRegions})
	reg(&Tool{Name: "mem_read", Description: "读取指定进程指定内存地址的内容，返回 Hex 与 ASCII", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("address", "内存地址，十六进制如 0x2000000", true),
		prop("size", "读取字节数，默认 64，上限 65536", false),
	), Handler: toolMemRead})
	reg(&Tool{Name: "mem_write", Description: "向指定进程指定内存地址写入字节（data 为十六进制，如 AABBCC）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("address", "内存地址，十六进制", true),
		prop("data", "十六进制字节串", true),
	), Handler: toolMemWrite})
	reg(&Tool{Name: "mem_scan", Description: "在进程可读内存中搜索数值/字符串（type: i32|i64|float|bytes|utf8）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("type", "i32|i64|float|bytes|utf8", true),
		prop("value", "要搜索的值：数字/十六进制字节/字符串", true),
		prop("maxResults", "最多返回的地址数，默认 50", false),
	), Handler: toolMemScan})
}

type region struct {
	Start  uint64 `json:"start"`
	End    uint64 `json:"end"`
	Perms  string `json:"perms"`
	Offset string `json:"offset"`
	Path   string `json:"path"`
	Size   uint64 `json:"size"`
}

func parseAddr(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 16, 64)
	return v, err == nil
}

func parseMaps(pid int) ([]region, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	var out []region
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 5 {
			continue
		}
		rng := strings.SplitN(parts[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(rng[0], 16, 64)
		end, e2 := strconv.ParseUint(rng[1], 16, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		path := ""
		if len(parts) > 5 {
			path = strings.Join(parts[5:], " ")
		}
		out = append(out, region{
			Start: start, End: end, Perms: parts[1],
			Offset: parts[2], Path: path, Size: end - start,
		})
	}
	return out, nil
}

func toolMemRegions(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	if pid <= 0 {
		return jsonString(map[string]any{"error": "需要有效 pid"}), true
	}
	regs, err := parseMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	var total uint64
	rwCount, roCount := 0, 0
	for _, r := range regs {
		total += r.Size
		if strings.Contains(r.Perms, "w") {
			rwCount++
		} else {
			roCount++
		}
	}
	info, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	cmdline := strings.TrimRight(string(info), deob("RWqVKf21cqnYSGuLhM5xw2E="))
	return jsonString(map[string]any{
		"pid": pid, "cmdline": cmdline,
		"regions": len(regs), "rw": rwCount, "ro": roCount,
		"totalBytes": total,
		"list":       regs,
	}), false
}

func memReadAt(pid int, addr uint64, size int) ([]byte, error) {
	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, size)
	n, err := f.ReadAt(buf, int64(addr))
	if err != nil && n == 0 {
		return nil, err
	}
	return buf[:n], nil
}

func ptraceRead(pid int, addr uint64, size int) ([]byte, bool) {
	r, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE, 16, uintptr(pid), 0, 0, 0, 0) // PTRACE_ATTACH
	if errno != 0 && r == ^uintptr(0) {
		return nil, false
	}
	var ws syscall.WaitStatus
	syscall.Wait4(pid, &ws, 0, nil)
	buf, err := memReadAt(pid, addr, size)
	syscall.RawSyscall6(syscall.SYS_PTRACE, 17, uintptr(pid), 0, 0, 0, 0) // PTRACE_DETACH
	if err != nil {
		return nil, false
	}
	return buf, true
}

func toolMemRead(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addr, ok := parseAddr(argString(args, "address"))
	size := argInt(args, "size", 64)
	if pid <= 0 || !ok {
		return jsonString(map[string]any{"error": "需要有效 pid 与 address"}), true
	}
	if size <= 0 {
		size = 64
	}
	if size > 65536 {
		size = 65536
	}
	buf, err := memReadAt(pid, addr, size)
	if err != nil {
		if b, ok2 := ptraceRead(pid, addr, size); ok2 {
			buf = b
		} else {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
	}
	ascii := make([]byte, len(buf))
	for i, b := range buf {
		if b >= 32 && b <= 126 {
			ascii[i] = b
		} else {
			ascii[i] = '.'
		}
	}
	return jsonString(map[string]any{
		"pid": pid, "address": fmt.Sprintf("0x%x", addr),
		"size":  len(buf),
		"hex":   hex.EncodeToString(buf),
		"ascii": string(ascii),
	}), false
}

func toolMemWrite(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addr, ok := parseAddr(argString(args, "address"))
	dataHex := strings.ReplaceAll(strings.TrimSpace(argString(args, "data")), " ", "")
	if pid <= 0 || !ok || dataHex == "" {
		return jsonString(map[string]any{"error": "需要 pid、address 与 data"}), true
	}
	data, err := hex.DecodeString(dataHex)
	if err != nil {
		return jsonString(map[string]any{"error": "data 必须是十六进制：" + err.Error()}), true
	}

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
			return fmt.Errorf("只写入了 %d/%d 字节", n, len(data))
		}
		return nil
	}

	if err := write(); err != nil {
		r, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE, 16, uintptr(pid), 0, 0, 0, 0)
		if errno != 0 && r == ^uintptr(0) {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		var ws syscall.WaitStatus
		syscall.Wait4(pid, &ws, 0, nil)
		err2 := write()
		syscall.RawSyscall6(syscall.SYS_PTRACE, 17, uintptr(pid), 0, 0, 0, 0)
		if err2 != nil {
			return jsonString(map[string]any{"error": err2.Error()}), true
		}
	}
	return jsonString(map[string]any{
		"ok": true, "pid": pid, "address": fmt.Sprintf("0x%x", addr),
		"written": len(data),
	}), false
}

func toolMemScan(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	stype := argString(args, "type")
	value := argString(args, "value")
	maxRes := argInt(args, "maxResults", 50)
	if pid <= 0 || stype == "" || value == "" {
		return jsonString(map[string]any{"error": "需要 pid、type、value"}), true
	}
	if maxRes <= 0 || maxRes > 5000 {
		maxRes = 50
	}

	var pattern []byte
	switch stype {
	case "i32", "i64", "float":
		n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			n2, err2 := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(value), "0x"), 16, 64)
			if err2 != nil {
				return jsonString(map[string]any{"error": "数值解析失败: " + value}), true
			}
			n = n2
		}
		if stype == "i32" {
			pattern = make([]byte, 4)
			binary.LittleEndian.PutUint32(pattern, uint32(int32(n)))
		} else if stype == "float" {
			pattern = make([]byte, 4)
			binary.LittleEndian.PutUint32(pattern, math.Float32bits(float32(n)))
		} else {
			pattern = make([]byte, 8)
			binary.LittleEndian.PutUint64(pattern, uint64(n))
		}
	case "bytes":
		b, err := hex.DecodeString(strings.ReplaceAll(value, " ", ""))
		if err != nil {
			return jsonString(map[string]any{"error": "bytes 需为十六进制: " + err.Error()}), true
		}
		pattern = b
	case "utf8":
		pattern = []byte(value)
	default:
		return jsonString(map[string]any{"error": "type 必须是 i32|i64|float|bytes|utf8"}), true
	}

	regs, err := parseMaps(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}

	f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDONLY, 0)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	matches := []string{}
	var scanned uint64
	for _, rg := range regs {
		if len(matches) >= maxRes {
			break
		}
		if !strings.Contains(rg.Perms, "r") {
			continue
		}
		if rg.Size == 0 || rg.Size > 512<<20 {
			continue
		}
		if strings.Contains(rg.Path, ".so") || strings.Contains(rg.Path, ".apk") || strings.Contains(rg.Path, ".jar") || strings.Contains(rg.Path, ".oat") || strings.Contains(rg.Path, ".vdex") {
			continue
		}
		chunk := make([]byte, 1<<20)
		var offset uint64
		for offset < rg.Size {
			if len(matches) >= maxRes {
				break
			}
			read := uint64(len(chunk))
			if read > rg.Size-offset {
				read = rg.Size - offset
			}
			n, rerr := f.ReadAt(chunk[:read], int64(rg.Start+offset))
			if n == 0 {
				break
			}
			scanned += uint64(n)
			buf := chunk[:n]
			for i := 0; i+len(pattern) <= len(buf); i++ {
				if buf[i] == pattern[0] && string(buf[i:i+len(pattern)]) == string(pattern) {
					matches = append(matches, fmt.Sprintf("0x%x", rg.Start+offset+uint64(i)))
					if len(matches) >= maxRes {
						break
					}
				}
			}
			if rerr != nil {
				break
			}
			offset += uint64(n)
		}
	}
	return jsonString(map[string]any{
		"pid": pid, "type": stype, "value": value,
		"matches": len(matches), "scannedBytes": scanned,
		"addresses": matches,
	}), false
}
