package main

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var elggDefaultDir = "/storage/emulated/0/ELGG修改器/elgg整合"

func init() {
	reg(&Tool{Name: "elgg_docs", Description: "查看 ELGG 函数文档（不传 name 则列出所有文档；可 offset/length 分页）", InputSchema: obj(
		prop("name", "文档名关键字，如 函数库/AlGui/ImGui/DrawGG/toast/HiddenApi", false),
		prop("offset", "起始字符偏移", false),
		prop("length", "读取长度，默认 6000", false),
	), Handler: toolElggDocs})
	reg(&Tool{Name: "elgg_search", Description: "在 ELGG 全部文档里搜索函数/关键字，返回所在行", InputSchema: obj(
		prop("keyword", "关键字，如 gg.searchNumber 或 toast", true),
		prop("limit", "最多返回条数，默认 40", false),
	), Handler: toolElggSearch})
	reg(&Tool{Name: "elgg_demo", Description: "浏览/读取 ELGG 示例脚本（不传参数列出分类；传 name 读取示例源码）", InputSchema: obj(
		prop("category", "分类，如 gg/string/全局函数/math/table", false),
		prop("name", "示例文件名，如 gg.command.lua", false),
	), Handler: toolElggDemo})
	reg(&Tool{Name: "elgg_write", Description: "编写并保存 ELGG Lua 脚本到手机", InputSchema: obj(
		prop("name", "脚本文件名（自动补 .lua），保存到 脚本 目录", false),
		prop("path", "完整保存路径（与 name 二选一）", false),
		prop("code", "脚本内容（Lua 源码）", true),
	), Handler: toolElggWrite})
	reg(&Tool{Name: "elgg_read", Description: "读取已保存的 ELGG 脚本内容", InputSchema: obj(
		prop("path", "脚本路径", true),
	), Handler: toolElggRead})
}

func elggDir() string {
	if v := strings.TrimSpace(os.Getenv("MYMCP_ELGG_DIR")); v != "" {
		return v
	}
	return elggDefaultDir
}

func elggListDocs() []string {
	dir := elggDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func toolElggDocs(args Args) (string, bool) {
	dir := elggDir()
	docs := elggListDocs()
	if len(docs) == 0 {
		return jsonString(map[string]any{
			"error": "未找到 ELGG 文档目录：" + dir,
			"hint":  "请确认文档文件夹存在，或设置环境变量 MYMCP_ELGG_DIR 指向 elgg整合 目录",
		}), true
	}
	name := argString(args, "name")
	if name == "" {
		return jsonString(map[string]any{"dir": dir, "docs": docs}), false
	}
	// 关键字匹配文档名
	var target string
	for _, d := range docs {
		if strings.Contains(d, name) {
			target = d
			break
		}
	}
	if target == "" {
		return jsonString(map[string]any{"error": "未找到匹配的文档: " + name, "docs": docs}), true
	}
	data, err := os.ReadFile(filepath.Join(dir, target))
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	off := argInt(args, "offset", 0)
	length := argInt(args, "length", 6000)
	if off < 0 {
		off = 0
	}
	if length <= 0 || length > 60000 {
		length = 6000
	}
	s := string(data)
	if off > len(s) {
		off = len(s)
	}
	end := off + length
	if end > len(s) {
		end = len(s)
	}
	return jsonString(map[string]any{
		"file":      target,
		"totalLen":  len(s),
		"offset":    off,
		"returned":  end - off,
		"hasMore":   end < len(s),
		"content":   s[off:end],
	}), false
}

func toolElggSearch(args Args) (string, bool) {
	kw := argString(args, "keyword")
	if kw == "" {
		return jsonString(map[string]any{"error": "缺少 keyword"}), true
	}
	limit := argInt(args, "limit", 40)
	if limit <= 0 || limit > 500 {
		limit = 40
	}
	dir := elggDir()
	docs := elggListDocs()
	results := []string{}
	for _, d := range docs {
		data, err := os.ReadFile(filepath.Join(dir, d))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, kw) {
				t := strings.TrimSpace(line)
				if t != "" {
					results = append(results, "["+d+"] "+t)
				}
				if len(results) >= limit {
					break
				}
			}
		}
		if len(results) >= limit {
			break
		}
	}
	return jsonString(map[string]any{"keyword": kw, "count": len(results), "matches": results}), false
}

func toolElggDemo(args Args) (string, bool) {
	dir := filepath.Join(elggDir(), "demo")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return jsonString(map[string]any{"error": "未找到 demo 目录: " + dir}), true
	}
	category := argString(args, "category")
	name := argString(args, "name")

	if name != "" {
		// 在所有分类里找该文件
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			fp := filepath.Join(dir, e.Name(), name)
			if data, err := os.ReadFile(fp); err == nil {
				code := string(data)
				if len(code) > 20000 {
					code = code[:20000] + "\n-- ...(已截断)"
				}
				return jsonString(map[string]any{"file": e.Name() + "/" + name, "code": code}), false
			}
		}
		return jsonString(map[string]any{"error": "未找到示例: " + name}), true
	}

	if category == "" {
		type cat struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
		}
		var cats []cat
		for _, e := range ents {
			if e.IsDir() {
				sub, _ := os.ReadDir(filepath.Join(dir, e.Name()))
				cats = append(cats, cat{e.Name(), len(sub)})
			}
		}
		return jsonString(map[string]any{"demoDir": dir, "categories": cats}), false
	}

	sub := filepath.Join(dir, category)
	files, err := os.ReadDir(sub)
	if err != nil {
		return jsonString(map[string]any{"error": "分类不存在: " + category}), true
	}
	var names []string
	for _, f := range files {
		names = append(names, f.Name())
	}
	sort.Strings(names)
	return jsonString(map[string]any{"category": category, "files": names}), false
}

func toolElggWrite(args Args) (string, bool) {
	code := argString(args, "code")
	if code == "" {
		return jsonString(map[string]any{"error": "缺少 code"}), true
	}
	p := argString(args, "path")
	if p == "" {
		name := argString(args, "name")
		if name == "" {
			name = "script"
		}
		if !strings.HasSuffix(strings.ToLower(name), ".lua") {
			name += ".lua"
		}
		base := filepath.Join(filepath.Dir(elggDir()), "脚本")
		os.MkdirAll(base, 0o755)
		p = filepath.Join(base, name)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if err := os.WriteFile(p, []byte(code), 0o644); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{
		"ok": true, "path": p, "bytes": len(code),
		"tip": "已保存，可在 ELGG 修改器中加载运行",
	}), false
}

func toolElggRead(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	code := string(data)
	if len(code) > 40000 {
		code = code[:40000] + "\n-- ...(已截断)"
	}
	return jsonString(map[string]any{"path": p, "size": len(data), "code": code}), false
}
