package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "card_import", Description: "把卡网/表格里的卡密列表转成「可直接粘贴进收藏」的文本", InputSchema: obj(
		prop("path", "卡密文件（txt 一行一个 / csv）", true),
		prop("level", "diamond|glory|bronze，默认diamond", false),
		prop("expire", "到期：永久 或 2026-12-31，默认永久", false),
		prop("out", "可选：把粘贴文本写到文件", false),
	), Handler: toolCardImport})
	reg(&Tool{Name: "card_inventory_check", Description: "对账：找出卡网已发/库存卡密中「还没录入收藏」的（会导致买家激活失败）", InputSchema: obj(
		prop("path", "卡网导出的卡密文件（txt/csv）", true),
		prop("out", "可选：把待补录文本写到文件", false),
	), Handler: toolCardInventoryCheck})
}

// 从文件里解析卡密（支持 txt 一行一个 / csv 第一列）
func parseCardFile(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	out := []string{}
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		// CSV：取第一列（跳过表头）
		card := ln
		if i := strings.IndexAny(ln, ",;\t"); i > 0 {
			card = strings.TrimSpace(ln[:i])
		}
		card = strings.Trim(card, "\"' ")
		lower := strings.ToLower(card)
		if lower == "card" || lower == "卡密" || lower == "卡号" || lower == "key" {
			continue
		}
		if card == "" || seen[card] {
			continue
		}
		seen[card] = true
		out = append(out, card)
	}
	return out
}

func levelBlock(level string) (string, string) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "glory", "荣耀":
		return "【荣耀卡密】", "glory"
	case "bronze", "青铜":
		return "【青铜卡密】", "bronze"
	default:
		return "【钻石卡密】", "diamond"
	}
}

func toolCardImport(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	cards := parseCardFile(p)
	if len(cards) == 0 {
		return jsonString(map[string]any{"error": "文件里没解析到卡密"}), true
	}
	level := argString(args, "level")
	if level == "" {
		level = "diamond"
	}
	block, lvName := levelBlock(level)
	expire := argString(args, "expire")
	if expire == "" {
		expire = "永久"
	}
	var sb strings.Builder
	sb.WriteString(block + strings.Join(cards, ",") + block + "\n")
	for _, c := range cards {
		sb.WriteString(c + "=" + expire + "\n")
	}
	res := map[string]any{
		"ok": true, "count": len(cards), "level": lvName, "expire": expire,
		"pasteText": sb.String(),
		"tip":       "把 pasteText 粘贴进你的卡密收藏即可（同时记得在卡网库存里也放同样这批）",
	}
	if out := argString(args, "out"); out != "" {
		os.MkdirAll(filepath.Dir(out), 0o755)
		os.WriteFile(out, []byte(sb.String()), 0o644)
		res["out"] = out
	}
	return jsonString(res), false
}

func toolCardInventoryCheck(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	cards := parseCardFile(p)
	if len(cards) == 0 {
		return jsonString(map[string]any{"error": "文件里没解析到卡密"}), true
	}
	body, err := fetchLicense()
	if err != nil {
		return jsonString(map[string]any{"error": "无法获取收藏配置: " + err.Error()}), true
	}
	d, perr := parseLicense(body)
	if perr != nil {
		return jsonString(map[string]any{"error": perr.Error()}), true
	}
	missing := []string{}
	okCount := 0
	for _, c := range cards {
		if _, okC := matchCard(d, c); okC {
			okCount++
		} else {
			missing = append(missing, c)
		}
	}
	// 收藏里有、但文件里没有的（可能已下架/重复导入）
	fileSet := map[string]bool{}
	for _, c := range cards {
		fileSet[c] = true
	}
	extra := []string{}
	for c := range d.keylist {
		if !fileSet[c] {
			extra = append(extra, c)
		}
	}
	// 生成待补录文本（按钻石档，到期=永久）
	pasteText := ""
	if len(missing) > 0 {
		block, _ := levelBlock("diamond")
		pasteText = block + strings.Join(missing, ",") + block + "\n"
		for _, c := range missing {
			pasteText += c + "=永久\n"
		}
	}
	res := map[string]any{
		"fileCards": len(cards), "inCollection": okCount,
		"missing": len(missing), "missingCards": missing,
		"collectionExtra": len(extra), "extraCards": extra,
		"pasteText": pasteText,
		"verdict": func() string {
			if len(missing) == 0 {
				return "✅ 全部已录入收藏，买家可正常激活"
			}
			return fmt.Sprintf("❌ 有 %d 张没录入收藏！买家拿到这些卡会提示「卡密不存在」，请立即补录", len(missing))
		}(),
		"checkedAt": time.Now().Format("2006-01-02 15:04:05"),
	}
	if out := argString(args, "out"); out != "" && pasteText != "" {
		os.MkdirAll(filepath.Dir(out), 0o755)
		os.WriteFile(out, []byte(pasteText), 0o644)
		res["out"] = out
	}
	return jsonString(res), false
}
