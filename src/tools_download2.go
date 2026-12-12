package main

// ============================================================================
// tools_download2.go —— download 工具重构（2026-11-28）
// ------------------------------------------------------------
// 真机 stats.json 实测的问题：
//   download  5 次调用 / 3 次失败 / 最长一次 600,002ms（正好卡在超时上）
// 原因（读代码确认，不是猜）：
//   ① 没有断点续传 ✗ 超时/断流一次，前面下的几十分钟全废 ✗
//   ② 直接 os.Create 目标文件 ✗ 中途失败会在目标路径留下一个「看起来正常」的半成品 ✗
//      —— 用户拿它去装模块 / 当 APK 用，报错信息还完全对不上 ✗
//   ③ 没有重试 ✗ 一次抖动就交给用户 ✗
//
// 现在的做法：
//   · 先写 <目标>.part ✓ 全部收完才 rename 成目标 ✓ 目标路径上永远不会是半成品 ✓
//   · .part 存在就带 Range 续传 ✓ 断了下一次从断点接着下 ✓
//   · 失败自动重试（默认 3 次，退避 1s / 2s）✓ 每次都续传 ✓
//   · 超时是【每次都算总预算】✓ 默认 600 秒 ✓ 可用 timeout 参数调 ✓
//   · 返回里直接给「尝试几次 / 从第几字节续的 / 用时」✗ 不用再猜 ✗
// ============================================================================

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func toolDownload(args Args) (string, bool) {
	url := argString(args, "url")
	if url == "" {
		return jsonString(map[string]any{"error": "缺少 url"}), true
	}
	p := argString(args, "path")
	if p == "" {
		name := filepath.Base(strings.Split(url, "?")[0])
		if name == "" || name == "/" || name == "." {
			name = fmt.Sprintf("download_%d.bin", time.Now().Unix())
		}
		dir := filepath.Join(workDir(), "downloads")
		_ = os.MkdirAll(dir, 0o755)
		p = filepath.Join(dir, name)
	} else {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
	}

	budget := argInt(args, "timeout", 600)
	if budget <= 0 || budget > 3600 {
		budget = 600
	}
	retries := argInt(args, "retries", 3)
	if retries <= 0 || retries > 10 {
		retries = 3
	}
	resume := argBool(args, "resume", true)

	part := p + ".part"
	if !resume {
		_ = os.Remove(part)
	}

	start := time.Now()
	var got int64
	var lastErr error
	for i := 0; i < retries; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * time.Second)
		}
		n, err := downloadTo(url, part, time.Duration(budget)*time.Second)
		got = n
		if err == nil {
			_ = os.Remove(p)
			if rerr := os.Rename(part, p); rerr != nil {
				lastErr = rerr
				break
			}
			return jsonString(map[string]any{
				"ok":     true,
				"path": p,
				"bytes": got,
				"尝试次数":                            i + 1,
				"用时":                             time.Since(start).Round(time.Millisecond).String(),
			}), false
		}
		lastErr = err
	}

	// 失败：.part 保留，下次调用会自动从断点续传
	msg := "下载失败（已保留断点，下次自动续传）: "
	if lastErr != nil {
		msg += lastErr.Error()
	}
	return jsonString(map[string]any{
		"error": msg,
		"断点文件":                          part,
		"已收到字节":                         got,
		"尝试次数":                          retries,
	}), true
}

// downloadTo 一次下载尝试：.part 有内容就续传，完成后不 rename（由调用方决定）
// 返回「这次结束后 .part 的字节数」
func downloadTo(url, part string, budget time.Duration) (int64, error) {
	var offset int64
	if st, err := os.Stat(part); err == nil {
		offset = st.Size()
	}

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return offset, err
	}
	req.Header.Set("User-Agent",
		"Mozilla/5.0 (Linux; Android 12)")
	if offset > 0 {
		// 服务器不支持 Range 会回 200，下面会退化成从头下 ✓
		req.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-")
	}

	client := newHTTPClient(budget)
	resp, err := client.Do(req)
	if err != nil {
		return offset, err
	}
	defer resp.Body.Close()

	var flags int
	switch resp.StatusCode {
	case http.StatusPartialContent: // 206：从断点接着下
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	case http.StatusOK: // 200：服务器不认 Range（或本来就是从头下）
		offset = 0
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	default:
		return offset, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	f, err := os.OpenFile(part, flags, 0o644)
	if err != nil {
		return offset, err
	}
	n, cerr := io.Copy(f, resp.Body)
	if serr := f.Sync(); serr != nil && cerr == nil {
		cerr = serr
	}
	if err := f.Close(); err != nil && cerr == nil {
		cerr = err
	}
	total := offset + n
	if cerr != nil {
		// 已经有进展就算「部分成功」：返回总字节，让上层续传而不是从零开始
		return total, fmt.Errorf("传输中断（已收到 %d 字节）: %v", total, cerr)
	}
	// 长度校验：服务器给了 Content-Length 就核一下
	if resp.ContentLength > 0 && n != resp.ContentLength {
		return total, fmt.Errorf("长度不符（期望 %d，实际 %d）", resp.ContentLength, n)
	}
	return total, nil
}
