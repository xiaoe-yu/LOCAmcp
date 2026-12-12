package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func init() {
	reg(&Tool{Name: "mem_refine", Description: "二次过滤扫描：在上次 mem_scan 找到的地址里，只保留当前值满足条件的（配合改值后精确定位；compare: eq|ne|gt|ge|lt|le）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("type", "i32|i64|float|bytes（与首次扫描一致）", true),
		prop("value", "当前要匹配的值（数字/十六进制字节）", true),
		prop("addresses", "上次扫描返回的地址列表，逗号分隔，如 0x100,0x200", true),
		prop("compare", "eq|ne|gt|ge|lt|le，默认 eq", false),
	), Handler: toolMemRefine})
	reg(&Tool{Name: "mem_pointer", Description: "指针搜索：在进程内存里找所有【存放着目标地址】的 8 字节指针（用于找稳定基址）", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("target", "目标地址（十六进制），通常是你定位到的值所在地址", true),
		prop("maxResults", "最多返回，默认 100", false),
	), Handler: toolMemPointer})
	reg(&Tool{Name: "mem_deref", Description: "指针链解引用：从 base 地址读出指针，再依次加 offsets 逐级解引用，得到最终值地址与内容", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("base", "指针基址（十六进制，存放首个指针的内存地址）", true),
		prop("offsets", "偏移列表，逗号分隔十六进制，如 0x10,0x0,0x1c", false),
	), Handler: toolMemDeref})
}

// ---- 数值工具 ----

func openMem(pid int) (*os.File, error) {
	return os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), os.O_RDONLY, 0)
}

// readTyped 读取地址上的值，返回原始字节与按类型解释的 int64（float 返回位模式），失败 ok=false
func readTyped(f *os.File, addr uint64, typ string) ([]byte, int64, bool) {
	var size int
	switch typ {
	case "i32", "float":
		size = 4
	case "i64":
		size = 8
	case "bytes":
		size = 0 // 由调用方处理
	default:
		size = 4
	}
	buf := make([]byte, size)
	n, err := f.ReadAt(buf, int64(addr))
	if err != nil || n != size {
		return nil, 0, false
	}
	var v int64
	switch typ {
	case "i32":
		v = int64(int32(binary.LittleEndian.Uint32(buf)))
	case "float":
		v = int64(int32(binary.LittleEndian.Uint32(buf))) // 位模式，仅用于 eq/ne 比较
	case "i64":
		v = int64(binary.LittleEndian.Uint64(buf))
	}
	return buf, v, true
}

func parseNumList(s string) ([]uint64, bool) {
	s = strings.ReplaceAll(s, "\n", ",")
	parts := strings.Split(s, ",")
	var out []uint64
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if v, ok := parseAddr(p); ok {
			out = append(out, v)
		}
	}
	return out, len(out) > 0
}

func parseOffsets(s string) ([]uint64, bool) {
	if strings.TrimSpace(s) == "" {
		return nil, true
	}
	parts := strings.Split(s, ",")
	var out []uint64
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, ok := parseAddr(p)
		if !ok {
			return nil, false
		}
		out = append(out, v)
	}
	return out, true
}

func parseNumValue(typ, s string) (int64, bool) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		hs := strings.TrimPrefix(s, "0x")
		n2, err2 := strconv.ParseInt(hs, 16, 64)
		if err2 != nil {
			return 0, false
		}
		n = n2
	}
	return n, true
}

func toolMemRefine(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	typ := argString(args, "type")
	value := argString(args, "value")
	addrStr := argString(args, "addresses")
	compare := argString(args, "compare")
	if compare == "" {
		compare = "eq"
	}
	if pid <= 0 || typ == "" || value == "" {
		return jsonString(map[string]any{"error": "需要 pid、type、value、addresses"}), true
	}
	if typ != "i32" && typ != "i64" && typ != "float" && typ != "bytes" {
		return jsonString(map[string]any{"error": "type 必须是 i32|i64|float|bytes"}), true
	}
	addrs, ok := parseNumList(addrStr)
	if !ok {
		return jsonString(map[string]any{"error": "addresses 解析失败"}), true
	}

	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	// 目标模式 / 数值
	var patBytes []byte
	var target int64
	if typ == "bytes" {
		b, e := hex.DecodeString(strings.ReplaceAll(value, " ", ""))
		if e != nil {
			return jsonString(map[string]any{"error": "bytes 需为十六进制: " + e.Error()}), true
		}
		patBytes = b
	} else {
		n, ok2 := parseNumValue(typ, value)
		if !ok2 {
			return jsonString(map[string]any{"error": "数值解析失败: " + value}), true
		}
		target = n
	}

	keepAddrs := []string{}
	keepVals := []string{}
	var dropped int
	for _, a := range addrs {
		if typ == "bytes" {
			buf := make([]byte, len(patBytes))
			n, err := f.ReadAt(buf, int64(a))
			if err != nil || n != len(patBytes) {
				dropped++
				continue
			}
			match := string(buf) == string(patBytes)
			pass := compare == "ne" && !match
			if compare == "eq" && match {
				pass = true
			}
			if pass {
				keepAddrs = append(keepAddrs, fmt.Sprintf("0x%x", a))
				keepVals = append(keepVals, hex.EncodeToString(buf))
			} else {
				dropped++
			}
			continue
		}

		buf, cur, ok3 := readTyped(f, a, typ)
		if !ok3 {
			dropped++
			continue
		}
		pass := false
		switch compare {
		case "eq":
			pass = cur == target
		case "ne":
			pass = cur != target
		case "gt":
			pass = cur > target
		case "ge":
			pass = cur >= target
		case "lt":
			pass = cur < target
		case "le":
			pass = cur <= target
		default:
			pass = cur == target
		}
		if pass {
			keepAddrs = append(keepAddrs, fmt.Sprintf("0x%x", a))
			keepVals = append(keepVals, hex.EncodeToString(buf))
		} else {
			dropped++
		}
	}
	res := map[string]any{
		"pid": pid, "type": typ, "compare": compare, "value": value,
		"input":   len(addrs),
		"matches": len(keepAddrs),
		"dropped": dropped,
	}
	if len(keepAddrs) <= 200 {
		pairs := make([]string, 0, len(keepAddrs))
		for i := range keepAddrs {
			pairs = append(pairs, keepAddrs[i]+"="+keepVals[i])
		}
		res["details"] = pairs
	} else {
		res["addresses"] = keepAddrs
	}
	return jsonString(res), false
}

func toolMemPointer(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	target, ok := parseAddr(argString(args, "target"))
	maxRes := argInt(args, "maxResults", 100)
	if pid <= 0 || !ok {
		return jsonString(map[string]any{"error": "需要有效 pid 与 target"}), true
	}
	if maxRes <= 0 || maxRes > 2000 {
		maxRes = 100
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

	pattern := make([]byte, 8)
	binary.LittleEndian.PutUint64(pattern, target)

	found := []string{}
	var scanned uint64
	for _, rg := range regs {
		if len(found) >= maxRes {
			break
		}
		if !strings.Contains(rg.Perms, "r") || !strings.Contains(rg.Perms, "w") {
			continue
		}
		if rg.Size == 0 || rg.Size > 256<<20 {
			continue
		}
		if strings.Contains(rg.Path, ".so") || strings.Contains(rg.Path, ".apk") || strings.Contains(rg.Path, ".jar") || strings.Contains(rg.Path, ".oat") || strings.Contains(rg.Path, ".vdex") {
			continue
		}
		chunk := make([]byte, 1<<20)
		var offset uint64
		for offset < rg.Size {
			if len(found) >= maxRes {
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
			// 8 字节对齐扫描更快且更符合指针存储
			for i := 0; i+8 <= len(buf); i += 8 {
				if buf[i] == pattern[0] && string(buf[i:i+8]) == string(pattern) {
					found = append(found, fmt.Sprintf("0x%x", rg.Start+offset+uint64(i)))
					if len(found) >= maxRes {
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
		"pid": pid, "target": fmt.Sprintf("0x%x", target),
		"matches": len(found), "scannedBytes": scanned,
		"pointers": found,
	}), false
}

func readU64At(f *os.File, addr uint64) (uint64, bool) {
	buf := make([]byte, 8)
	n, err := f.ReadAt(buf, int64(addr))
	if err != nil || n != 8 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf), true
}

func toolMemDeref(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	base, ok := parseAddr(argString(args, "base"))
	offsets, ok2 := parseOffsets(argString(args, "offsets"))
	if pid <= 0 || !ok || !ok2 {
		return jsonString(map[string]any{"error": "需要 pid、base，offsets 需为十六进制逗号列表"}), true
	}

	f, err := openMem(pid)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()

	path := []string{fmt.Sprintf("base=0x%x", base)}
	cur := base
	first, ok3 := readU64At(f, cur)
	if !ok3 {
		return jsonString(map[string]any{"error": "无法读取 base 处指针（地址不可读）"}), true
	}
	cur = first
	path = append(path, fmt.Sprintf("0x%x -> 0x%x", base, cur))
	for _, off := range offsets {
		nextAddr := cur + off
		v, ok4 := readU64At(f, nextAddr)
		if !ok4 {
			return jsonString(map[string]any{
				"error":  "偏移解引用失败", "path": path,
				"failAt": fmt.Sprintf("0x%x", nextAddr),
			}), true
		}
		cur = v
		path = append(path, fmt.Sprintf("[+0x%x] 0x%x -> 0x%x", off, nextAddr, v))
	}
	// 最终位置读 8 字节当作值
	valBytes := make([]byte, 8)
	vn, err := f.ReadAt(valBytes, int64(cur))
	valHex := ""
	var valDec int64
	if err == nil && vn == 8 {
		valHex = hex.EncodeToString(valBytes)
		valDec = int64(binary.LittleEndian.Uint64(valBytes))
	}
	return jsonString(map[string]any{
		"pid": pid, "path": path,
		"finalAddress": fmt.Sprintf("0x%x", cur),
		"valueHex":     valHex,
		"valueInt64":   valDec,
	}), false
}
