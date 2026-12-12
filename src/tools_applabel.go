package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

var appLabelsPath = "/data/adb/locamcp-mcp/applabels.json"

type appLabel struct {
	Package string   `json:"package"`
	Label   string   `json:"label"`
	APK     string   `json:"apk"`
	Alt     []string `json:"alt,omitempty"`
}

type appLabelCache struct {
	BuiltAt int64      `json:"builtAt"`
	Count   int        `json:"count"`
	Apps    []appLabel `json:"apps"`
}

var (
	appLabelScanMu   sync.Mutex
	appLabelScanning bool
	appLabelProgress string
)

func init() {
	reg(&Tool{Name: "app_find", Description: "按应用名/包名查找包名（支持中文名，秒查）", InputSchema: obj(
		prop("name", "应用名或包名关键字，如 微信 / wechat", true),
		prop("limit", "最多返回，默认10", false),
	), Handler: toolAppFind})
	reg(&Tool{Name: "app_labels_scan", Description: "重建应用名索引（后台扫描所有APK的显示名，约1-3分钟）", InputSchema: obj(), Handler: toolAppLabelsScan})
	reg(&Tool{Name: "app_labels_status", Description: "查看应用名索引状态", InputSchema: obj(), Handler: toolAppLabelsStatus})
	reg(&Tool{Name: "app_labels_list", Description: "列出已索引的应用名", InputSchema: obj(
		prop("offset", "起始", false), prop("limit", "数量，默认50", false),
	), Handler: toolAppLabelsList})
}

func loadAppLabels() (*appLabelCache, error) {
	b, err := os.ReadFile(appLabelsPath)
	if err != nil {
		return nil, err
	}
	var c appLabelCache
	if json.Unmarshal(b, &c) != nil {
		return nil, err
	}
	return &c, nil
}

func toolAppFind(args Args) (string, bool) {
	kw := strings.TrimSpace(argString(args, "name"))
	if kw == "" {
		return jsonString(map[string]any{"error": "缺少 name"}), true
	}
	limit := argInt(args, "limit", 10)
	if limit <= 0 || limit > 200 {
		limit = 10
	}
	c, err := loadAppLabels()
	if err != nil {
		r := runShell("pm list packages 2>/dev/null", 30)
		hit := []string{}
		low := strings.ToLower(kw)
		for _, line := range strings.Split(r.Stdout, "\n") {
			p := strings.TrimPrefix(strings.TrimSpace(line), "package:")
			if p != "" && strings.Contains(strings.ToLower(p), low) {
				hit = append(hit, p)
			}
		}
		return jsonString(map[string]any{
			"indexed": false, "matched": len(hit), "packages": hit,
			"tip": "索引未建立，只能按包名匹配。请调用 app_labels_scan 建立「应用名→包名」索引（一次即可，之后按中文名秒查）",
		}), false
	}
	low := strings.ToLower(kw)
	type scored struct {
		app   appLabel
		score int
		hit   string
	}
	var hits []scored
	for _, a := range c.Apps {
		best := 0
		var hitLabel string
		consider := func(s string) {
			if s == "" {
				return
			}
			l := strings.ToLower(s)
			switch {
			case l == low:
				if best < 100 {
					best = 100
					hitLabel = s
				}
			case strings.HasPrefix(l, low):
				if best < 80 {
					best = 80
					hitLabel = s
				}
			case strings.Contains(l, low):
				if best < 60 {
					best = 60
					hitLabel = s
				}
			}
		}
		consider(a.Label)
		for _, alt := range a.Alt {
			consider(alt)
		}
		if best == 0 && strings.Contains(strings.ToLower(a.Package), low) {
			best = 40
			hitLabel = a.Package
		}
		if best > 0 {
			hits = append(hits, scored{a, best, hitLabel})
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	out := []map[string]any{}
	for i, h := range hits {
		if i >= limit {
			break
		}
		out = append(out, map[string]any{
			"package": h.app.Package, "label": h.app.Label,
			"matched": h.hit, "apk": h.app.APK,
		})
	}
	return jsonString(map[string]any{
		"indexed": true, "keyword": kw, "matched": len(hits),
		"results": out, "indexBuiltAt": time.Unix(c.BuiltAt, 0).Format("2006-01-02 15:04"),
	}), false
}

func toolAppLabelsScan(Args) (string, bool) {
	appLabelScanMu.Lock()
	if appLabelScanning {
		p := appLabelProgress
		appLabelScanMu.Unlock()
		return jsonString(map[string]any{"ok": true, "scanning": true, "progress": p}), false
	}
	appLabelScanning = true
	appLabelProgress = "启动中"
	appLabelScanMu.Unlock()
	go scanAppLabels()
	return jsonString(map[string]any{
		"ok": true, "scanning": true,
		"tip": "后台扫描中（约1-3分钟），用 app_labels_status 查看进度",
	}), false
}

func extractLabels(apk, pkg string) (string, []string) {
	o := tmRun("aapt2 dump badging "+shq(apk)+" 2>/dev/null | grep -i '^application-label'", 30)
	label := pkg
	def := ""
	alts := []string{}
	for _, ln := range strings.Split(o.Stdout, "\n") {
		ln = strings.TrimSpace(ln)
		i := strings.Index(ln, ":")
		if i <= 0 {
			continue
		}
		key := strings.TrimSpace(ln[:i])
		v := strings.Trim(strings.TrimSpace(ln[i+1:]), "'")
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		alts = append(alts, v)
		switch {
		case strings.Contains(key, "zh-CN"), strings.Contains(key, "zh-Hans"), strings.HasSuffix(key, "-zh"):
			label = v
		case key == "application-label" && def == "":
			def = v
		}
	}
	if label == pkg && def != "" {
		label = def
	}
	return label, alts
}

func scanAppLabels() {
	defer func() {
		appLabelScanMu.Lock()
		appLabelScanning = false
		appLabelScanMu.Unlock()
	}()
	hasAapt := tmHas("aapt2")
	r := runShell("pm list packages -f 2>/dev/null", 90)
	apps := []appLabel{}
	for _, line := range strings.Split(r.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "package:") {
			continue
		}
		body := strings.TrimPrefix(line, "package:")
		i := strings.LastIndex(body, "=")
		if i <= 0 {
			continue
		}
		apk := body[:i]
		pkg := body[i+1:]
		label := pkg
		var alts []string
		if hasAapt {
			label, alts = extractLabels(apk, pkg)
		}
		apps = append(apps, appLabel{Package: pkg, Label: label, APK: apk, Alt: alts})
		appLabelScanMu.Lock()
		appLabelProgress = pkg
		appLabelScanMu.Unlock()
	}
	c := appLabelCache{BuiltAt: time.Now().Unix(), Count: len(apps), Apps: apps}
	os.MkdirAll("/data/adb/locamcp-mcp", 0o700)
	if b, err := json.Marshal(c); err == nil {
		tmp := appLabelsPath + ".tmp"
		os.WriteFile(tmp, b, 0o600)
		os.Rename(tmp, appLabelsPath)
	}
}

func toolAppLabelsStatus(Args) (string, bool) {
	appLabelScanMu.Lock()
	scanning := appLabelScanning
	prog := appLabelProgress
	appLabelScanMu.Unlock()
	res := map[string]any{"scanning": scanning, "progress": prog}
	if c, err := loadAppLabels(); err == nil {
		res["indexed"] = true
		res["count"] = c.Count
		res["builtAt"] = time.Unix(c.BuiltAt, 0).Format("2006-01-02 15:04:05")
	} else {
		res["indexed"] = false
		res["tip"] = "调用 app_labels_scan 建立索引"
	}
	res["aapt2"] = tmHas("aapt2")
	return jsonString(res), false
}

func toolAppLabelsList(args Args) (string, bool) {
	c, err := loadAppLabels()
	if err != nil {
		return jsonString(map[string]any{"error": "索引未建立，请先 app_labels_scan"}), true
	}
	off := argInt(args, "offset", 0)
	limit := argInt(args, "limit", 50)
	if limit <= 0 || limit > 2000 {
		limit = 50
	}
	out := []string{}
	for i := off; i < len(c.Apps) && len(out) < limit; i++ {
		out = append(out, c.Apps[i].Label+" = "+c.Apps[i].Package)
	}
	return jsonString(map[string]any{"total": c.Count, "shown": len(out), "apps": out}), false
}
