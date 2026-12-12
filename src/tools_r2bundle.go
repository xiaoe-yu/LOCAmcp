package main

// ============================================================================
// tools_r2bundle.go —— r2 小包自动安装（2026-10-01）
// ------------------------------------------------------------
// 为什么：radare2 是"伪代码 + 交叉引用"的核心能力 ✓ 但主工具链包（163MB）里没有 ✓
//   单独打个 7.3MB 的小包 ✓ 买家**第一次用 r2_* 工具时自动装好** ✓ 零操作 ✓
// ★ 纪律（今天血的教训 ✗）：
//   · 只动我们装的那几个路径（usr/bin/r2,usr/bin/radare2,usr/lib/libr_* ✓）✗ 不做全盘 chmod ✓
//   · 属主/标签从 /data/data/com.termux 读**权威值** ✓ 绝不 hardcode ✓
//   · 权限 a+rX（大写 X ✓ 保住 .so 执行位 ✗ 否则 Termux 里一堆工具会"找不到库" ✗）
//   · tar.gz 用 7zz 解**要两遍**（第一遍只给 .tar ✗）
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ★ r2BundleURL 走加密 ✓ 加密串不是【常量表达式】✗ 所以这一组必须从 const 改成 var ✓
var (
	r2BundleURL  = "https://your-domain.example/dl/r2-termux.tar.gz"
	r2BundleSHA        = "d0790ef1fc8820bf92427ab0fb7739388d177c8688302ed6a435cb996176da26"
	r2BundleSize int64 = 7758092 // ★ 显式 int64 ✗ 变成 var 后不再是「无类型常量」✓
	r2BundlePath = "/data/local/tmp/r2-termux.tar.gz"
	r2TmpDir     = "/data/local/tmp/r2extract"
	r2BundleTag  = "r2-autoinstall-20261002"
)

func r2Log(s string) {
	f, err := os.OpenFile("/data/adb/locamcp-mcp/logs/r2_install.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(time.Now().Format("2006-01-02 15:04:05") + " " + s + "\n")
}

func r2FileSHA(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// r2Download 断点续传下载小包 ✓
func r2Download() error {
	var have int64
	if fi, err := os.Stat(r2BundlePath); err == nil {
		have = fi.Size()
		if have > r2BundleSize {
			os.Remove(r2BundlePath)
			have = 0
		}
		if have == r2BundleSize && r2FileSHA(r2BundlePath) == r2BundleSHA {
			return nil
		}
	}
	cli := newHTTPClient(20 * time.Minute)
	req, err := http.NewRequest("GET", r2BundleURL, nil)
	if err != nil {
		return err
	}
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := cli.Do(req)
	if err != nil {
		return fmt.Errorf("下载 r2 包失败：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return fmt.Errorf("下载 r2 包失败：HTTP %d", resp.StatusCode)
	}
	if have > 0 && resp.StatusCode == 200 {
		have = 0
	}
	flags := os.O_CREATE | os.O_WRONLY
	f, err := os.OpenFile(r2BundlePath, flags, 0o644)
	if err != nil {
		return err
	}
	if have > 0 {
		if _, err := f.Seek(have, io.SeekStart); err != nil {
			f.Close()
			return err
		}
	} else {
		_ = f.Truncate(0)
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if got := r2FileSHA(r2BundlePath); got != r2BundleSHA {
		os.Remove(r2BundlePath)
		return fmt.Errorf("r2 包校验失败 ✗（拿到 %s… 期望 %s…）已删掉 ✗ 稍后重试 ✓", got[:12], r2BundleSHA[:12])
	}
	return nil
}

// r2Extract 解包（7zz 对 .tar.gz 只解一层 ✗ 要两遍 ✓）然后**只修我们装的路径** ✓
func r2Extract() error {
	zz := ""
	for _, p := range []string{
		"/data/adb/modules/locamcp.android/assets/bin/7zz",
		"/data/adb/locamcp-mcp/bin/7zz",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			zz = p
			break
		}
	}
	if zz == "" {
		return fmt.Errorf("找不到 7zz ✗ 没法解包")
	}
	os.RemoveAll(r2TmpDir)
	if err := os.MkdirAll(r2TmpDir, 0o755); err != nil {
		return err
	}
	if out, err := exec.Command(zz, "x", "-y", "-o"+r2TmpDir, r2BundlePath).CombinedOutput(); err != nil {
		return fmt.Errorf("第一遍解包失败：%v %s", err, strings.TrimSpace(string(out)))
	}
	// 找内层 tar ✓
	inner := ""
	filepath.Walk(r2TmpDir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() && strings.HasSuffix(fi.Name(), ".tar") {
			inner = p
		}
		return nil
	})
	prefix := "/data/data/com.termux/files"
	// ★ 2026-11-28 修：内层必须用 tar 解 ✗ 不能用 7zz ✗
	//   7zz 会把 usr/bin/r2 -> radare2 这类【相对软链】判成 Dangerous link path 直接忽略 ✗
	//   结果软链变成 0 字节普通文件 → r2 装完还是跑不起来（工具链那边就是这么炸的 ✓）
	tarBin := ""
	for _, tp := range []string{"/system/bin/tar", prefix + "/bin/tar"} {
		if fi, err := os.Stat(tp); err == nil && !fi.IsDir() {
			tarBin = tp
			break
		}
	}
	if inner == "" {
		// 包本身就是未压缩 .tar（第一层已把它解成散文件、软链已毁）→ 用 tar 从原包重解
		if tarBin != "" && strings.HasSuffix(strings.ToLower(r2BundlePath), ".tar") {
			if out, err := exec.Command(tarBin, "-xf", r2BundlePath, "-C", prefix).CombinedOutput(); err != nil {
				return fmt.Errorf("解包失败：%v %s", err, strings.TrimSpace(string(out)))
			}
			r2FixMeta()
			return nil
		}
		return fmt.Errorf("解出来没有 .tar ✗（包不对？）")
	}
	if tarBin != "" {
		if out, err := exec.Command(tarBin, "-xf", inner, "-C", prefix).CombinedOutput(); err != nil {
			return fmt.Errorf("第二遍解包失败：%v %s", err, strings.TrimSpace(string(out)))
		}
	} else if out, err := exec.Command(zz, "x", "-y", "-o"+prefix, inner).CombinedOutput(); err != nil {
		return fmt.Errorf("第二遍解包失败：%v %s", err, strings.TrimSpace(string(out)))
	}
	// 中间产物（内层 tar 有 7MB+）用完就删，别一直躺在 /data/local/tmp
	os.RemoveAll(r2TmpDir)
	r2FixMeta()
	return nil
}

// r2FixMeta ★ 三件套，但只针对我们装的路径（不做全盘操作 ✗）
func r2FixMeta() {
	prefix := "/data/data/com.termux/files/usr"
	// 权威 uid：直接问系统（绝不 hardcode ✗）
	uid := ""
	if out, err := exec.Command("/system/bin/stat", "-c", "%u", "/data/data/com.termux").Output(); err == nil {
		uid = strings.TrimSpace(string(out))
	}
	if uid == "" {
		uid = "10518" // 兜底（本机实测值 ✓）
	}
	// 权威标签（从 App 的目录读 ✓）
	ctx := ""
	if out, err := exec.Command("/system/bin/sh", "-c",
		"ls -Zd /data/data/com.termux 2>/dev/null | awk '{print $1}'").Output(); err == nil {
		ctx = strings.TrimSpace(string(out))
	}
	targets := []string{}
	// r2 + radare2（含软链 → 用 -h ✓）
	targets = append(targets, prefix+"/bin/r2", prefix+"/bin/radare2")
	// libr_*.so*（含软链 ✓）
	if m, err := filepath.Glob(prefix + "/lib/libr_*.so*"); err == nil {
		targets = append(targets, m...)
	}
	if len(targets) == 0 {
		r2Log("没找到要修的目标 ✗ 可能解包位置不对")
		return
	}
	// chown（-h 修软链本身 ✓）+ chmod a+rX（保执行位 ✓）+ chcon（-h ✓）
	for _, t := range targets {
		exec.Command("/system/bin/chown", "-h", uid+":"+uid, t).Run()
		exec.Command("/system/bin/chmod", "-h", "755", t).Run()
	}
	if ctx != "" {
		args := append([]string{"-h", "-R", ctx}, targets...)
		if out, err := exec.Command("/system/bin/chcon", args...).CombinedOutput(); err != nil {
			r2Log("chcon 失败：" + strings.TrimSpace(string(out)))
		}
	}
	r2Log(fmt.Sprintf("已修 %d 个路径（uid=%s ctx=%s）", len(targets), uid, ctx))
}

// r2Ensure ★ r2 不在就自动装上（r2_* 工具在跑之前调它 ✓）
func r2Ensure() (string, error) {
	if p := r2Path(); p != "" {
		return p, nil
	}
	r2Log(r2BundleTag + " · r2 不在 → 开始自动安装（7.3MB ✓）")
	if err := r2Download(); err != nil {
		r2Log("下载失败：" + err.Error())
		return "", err
	}
	if err := r2Extract(); err != nil {
		r2Log("解包失败：" + err.Error())
		return "", err
	}
	if p := r2Path(); p != "" {
		r2Log("安装成功 ✓ " + p)
		return p, nil
	}
	return "", fmt.Errorf("r2 装完了还是找不到 ✗ 看日志 /data/adb/locamcp-mcp/logs/r2_install.log")
}
