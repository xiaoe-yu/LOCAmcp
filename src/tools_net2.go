package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "download", Description: "从 URL 下载文件到手机", InputSchema: obj(
		prop("url", "下载地址", true),
		prop("path", "保存路径（默认工作目录/downloads）", false),
		prop("timeout", "超时秒数，默认 120", false),
		prop("retries", "失败自动重试次数（默认 3，每次都从断点续传）", false),
		prop("resume", "是否允许断点续传（默认 true）", false),
	), Handler: toolDownload})
	reg(&Tool{Name: "screen_record", Description: "录制屏幕视频", InputSchema: obj(
		prop("seconds", "录制秒数，默认10，上限180", false),
		prop("path", "保存路径(可选)", false),
		prop("bitRate", "码率，如 8000000", false),
	), Handler: toolScreenRecord})
}

func toolScreenRecord(args Args) (string, bool) {
	sec := argInt(args, "seconds", 10)
	if sec <= 0 {
		sec = 10
	}
	if sec > 180 {
		sec = 180
	}
	p := argString(args, "path")
	if p == "" {
		dir := filepath.Join(workDir(), "records")
		os.MkdirAll(dir, 0o755)
		p = filepath.Join(dir, fmt.Sprintf("rec_%d.mp4", time.Now().Unix()))
	}
	os.MkdirAll(filepath.Dir(p), 0o755)
	cmd := "/system/bin/screenrecord --time-limit " + itoa(sec)
	if br := argInt(args, "bitRate", 0); br > 0 {
		cmd += " --bit-rate " + itoa(br)
	}
	cmd += " " + shq(p) + " 2>&1"
	res := runShell(cmd, sec+20)
	fi, err := os.Stat(p)
	if err != nil {
		return jsonString(map[string]any{"error": "录制失败", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), true
	}
	return jsonString(map[string]any{"ok": true, "path": p, "bytes": fi.Size(), "seconds": sec}), false
}
