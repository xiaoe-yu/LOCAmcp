package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

func init() {
	reg(&Tool{Name: "dex_smali_class_list", Description: "列出 DEX 所有类及其规模（字段/方法/指令数），可按大小排序挑目标", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("sort", "size(默认,按指令数) | name", false),
		prop("filter", "类名关键字过滤", false),
		prop("limit", "最多返回，默认100", false),
		prop("offset", "起始下标", false),
	), Handler: toolDexSmaliClassList})
	reg(&Tool{Name: "dex_to_smali_dir", Description: "把 DEX 全部类导出成 smali 目录（不依赖 Java/apktool，可后台跑）", InputSchema: obj(
		prop("path", "DEX 或 APK 路径", true),
		prop("dexIndex", "第几个 dex，默认0", false),
		prop("out", "输出目录", true),
		prop("filter", "只导出类名含关键字的类（可选）", false),
		prop("background", "后台执行（类多时推荐 true）", false),
	), Handler: toolDexToSmaliDir})
	reg(&Tool{Name: "dex_to_smali_status", Description: "查看 smali 导出进度", InputSchema: obj(), Handler: toolDexToSmaliStatus})
}

type classStat struct {
	Name    string `json:"class"`
	Fields  int    `json:"fields"`
	Methods int    `json:"methods"`
	Insns   int    `json:"insns"`
}

func dexClassStats(df *dexFile, filter string) []classStat {
	out := []classStat{}
	for i := uint32(0); i < df.classN; i++ {
		o := df.classOff + i*32
		if int(o+32) > len(df.data) {
			break
		}
		cname := df.typeName(u32le(df.data, int(o)))
		if filter != "" && !strings.Contains(cname, filter) {
			continue
		}
		st := classStat{Name: cname}
		c, err := df.parseClass(i)
		if err == nil && c != nil {
			st.Fields = len(c.fields)
			st.Methods = len(c.methods)
			for _, m := range c.methods {
				if m.codeOff == 0 {
					continue
				}
				co := int(m.codeOff)
				if co+16 <= len(df.data) {
					st.Insns += int(u32le(df.data, co+12))
				}
			}
		}
		out = append(out, st)
	}
	return out
}

func toolDexSmaliClassList(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	df, name, err := loadDex(p, argInt(args, "dexIndex", 0))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	stats := dexClassStats(df, argString(args, "filter"))
	sortMode := argString(args, "sort")
	if sortMode == "name" {
		sort.Slice(stats, func(i, j int) bool { return stats[i].Name < stats[j].Name })
	} else {
		sort.Slice(stats, func(i, j int) bool { return stats[i].Insns > stats[j].Insns })
	}
	off := argInt(args, "offset", 0)
	limit := argInt(args, "limit", 100)
	if limit <= 0 || limit > 5000 {
		limit = 100
	}
	res := []classStat{}
	for i := off; i < len(stats) && len(res) < limit; i++ {
		res = append(res, stats[i])
	}
	return jsonString(map[string]any{
		"file": name, "totalClasses": len(stats), "sort": func() string {
			if sortMode == "name" {
				return "name"
			}
			return "size"
		}(), "returned": len(res), "classes": res,
	}), false
}

// ---------- 整包导出 ----------
var (
	smaliExpMu      sync.Mutex
	smaliExpRunning bool
	smaliExpTotal   int
	smaliExpDone    int
	smaliExpCur     string
	smaliExpOut     string
	smaliExpErr     string
	smaliExpStarted int64
)

func smaliFilePath(outDir, classDesc string) string {
	s := strings.TrimPrefix(classDesc, "L")
	s = strings.TrimSuffix(s, ";")
	dir := filepath.Dir(s)
	base := filepath.Base(s)
	return filepath.Join(outDir, filepath.FromSlash(dir), base+".smali")
}

func runSmaliExport(path string, dexIdx int, out, filter string) {
	defer func() {
		smaliExpMu.Lock()
		smaliExpRunning = false
		smaliExpMu.Unlock()
	}()
	df, _, err := loadDex(path, dexIdx)
	if err != nil {
		smaliExpMu.Lock()
		smaliExpErr = err.Error()
		smaliExpMu.Unlock()
		return
	}
	stats := dexClassStats(df, filter)
	smaliExpMu.Lock()
	smaliExpTotal = len(stats)
	smaliExpOut = out
	smaliExpMu.Unlock()
	for _, st := range stats {
		smaliExpMu.Lock()
		smaliExpCur = st.Name
		smaliExpMu.Unlock()
		code, err := buildSmali(df, st.Name, "", 200000, false)
		if err == nil {
			fp := smaliFilePath(out, st.Name)
			os.MkdirAll(filepath.Dir(fp), 0o755)
			os.WriteFile(fp, []byte(code), 0o644)
		}
		smaliExpMu.Lock()
		smaliExpDone++
		smaliExpMu.Unlock()
	}
}

func toolDexToSmaliDir(args Args) (string, bool) {
	p := argString(args, "path")
	out := argString(args, "out")
	if p == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 path 与 out"}), true
	}
	smaliExpMu.Lock()
	if smaliExpRunning {
		cur, total, done := smaliExpCur, smaliExpTotal, smaliExpDone
		smaliExpMu.Unlock()
		return jsonString(map[string]any{"ok": true, "running": true, "progress": fmt.Sprintf("%d/%d", done, total), "current": cur}), false
	}
	smaliExpRunning = true
	smaliExpTotal, smaliExpDone, smaliExpErr, smaliExpCur = 0, 0, "", ""
	smaliExpMu.Unlock()

	os.MkdirAll(out, 0o755)
	filter := argString(args, "filter")
	bg := argBool(args, "background", true)
	if bg {
		go runSmaliExport(p, argInt(args, "dexIndex", 0), out, filter)
		return jsonString(map[string]any{
			"ok": true, "started": true, "out": out,
			"tip": "后台导出中，用 dex_to_smali_status 查看进度（注：本导出用于阅读分析，回编请用 apktool_decode 的工程）",
		}), false
	}
	runSmaliExport(p, argInt(args, "dexIndex", 0), out, filter)
	return jsonString(map[string]any{
		"ok": true, "out": out, "done": smaliExpDone, "total": smaliExpTotal, "error": smaliExpErr,
	}), false
}

func toolDexToSmaliStatus(Args) (string, bool) {
	smaliExpMu.Lock()
	defer smaliExpMu.Unlock()
	res := map[string]any{
		"running": smaliExpRunning,
		"total":   smaliExpTotal,
		"done":    smaliExpDone,
		"current": smaliExpCur,
		"out":     smaliExpOut,
	}
	if smaliExpErr != "" {
		res["error"] = smaliExpErr
	}
	if smaliExpTotal > 0 {
		res["progress"] = fmt.Sprintf("%d/%d", smaliExpDone, smaliExpTotal)
	}
	if !smaliExpRunning && smaliExpDone > 0 {
		res["tip"] = "导出完成，可直接查看 smali 目录"
	}
	return jsonString(res), false
}

var _ = json.Marshal
