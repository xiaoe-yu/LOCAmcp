package main

// ============================================================================
// termenv_fix.go —— 依赖问题改造（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 为什么要有它 ✓：
//   「很多新人手机里**没有 Termux** ✗
//     模块有些功能依赖 Termux 的工具（llvm-objdump / curl / javac…）✗
//     新人装上后**到处报错 ✗ 以为模块坏了** ✗」
//
// ★ 原来是什么 ✗：
//   `const tmPrefix = "/data/data/com.termux/files/usr"`  ← **硬编码** ✗
//   → 没装 Termux 的用户，PATH 指向不存在的地方 ✗
//
// ★ 现在改成 ✓：
//   ① **三层探测**：$PREFIX 环境变量 → 标准路径 → 空（没装 ✓）
//   ② **PATH 顺序**：模块自带bin : 模块assets : Termux bin : 系统PATH ✓✓
//      → **装了用 Termux ✗ 没装用模块自带的 ✓**
//   ③ **`tmWhich`**：找命令真实路径 ✗ 找不到返回空 ✓（给优雅降级用 ✓）
// ============================================================================

import (
	"os"
	"path/filepath"
	"strings"
)

// ★ 模块自带的 bin（永远存在 ✓ 跟着模块走 ✓）
var mcpOwnBin = "/data/adb/modules/locamcp.android/bin"

// ★ 模块自带的 assets/bin（7zz 等 ✓）
var mcpOwnAssets = "/data/adb/modules/locamcp.android/assets/bin"

var tmPrefixCached = deob("eepmFVeeEjnRmeQDKf5CKOg=") // \x00 = 还没探测过 ✓

// tmPrefixPath 探测 Termux 前缀 ✓ 没装就返回空串 ✓（带缓存 ✓）
func tmPrefixPath() string {
	// ★ 空结果不缓存 ✓（工具链可能是初始化之后才装上的 ✓ 缓存空值会导致永远认不出 ✗）
	if tmPrefixCached != deob("s1dLSeameWTXNBjeeFK2VBw=") && tmPrefixCached != "" {
		return tmPrefixCached
	}
	if p := os.Getenv("PREFIX"); p != "" {
		if _, err := os.Stat(p + "/bin"); err == nil {
			tmPrefixCached = p
			return p
		}
	}
	for _, p := range []string{
		"/data/data/com.termux/files/usr",
		"/data/user/0/com.termux/files/usr",
	} {
		if _, err := os.Stat(p + "/bin"); err == nil {
			tmPrefixCached = p
			return p
		}
	}
	tmPrefixCached = ""
	return ""
}

// tmAvailable 有没有装 Termux ✓（给 env_check / 降级提示用 ✓）
func tmAvailable() bool { return tmPrefixPath() != "" }

// tmPrefixNow 兼容旧引用 ✓（返回探测结果 ✓ 可能是空 ✓）
func tmPrefixNow() string {
	if p := tmPrefixPath(); p != "" {
		return p
	}
	return mcpOwnAssets
}

// tmEnv 基础环境 ✓
//   ★ PATH 顺序（重要 ✓）：
//     ① 模块自带的 bin ✓（永远有 ✓ 优先 ✓）
//     ② 模块自带 assets/bin ✓
//     ③ Termux bin（如果装了 ✓）
//     ④ 系统 PATH ✓
func tmEnv() string {
	tp := tmPrefixPath()
	path := mcpOwnBin + ":" + mcpOwnAssets
	if tp != "" {
		path += ":" + tp + "/bin"
	}
	path += ":$PATH"
	var b strings.Builder
	b.WriteString("export PATH=" + path + "; ")
	if tp != "" {
		b.WriteString("export PREFIX=" + tp + "; ")
		b.WriteString("export HOME=" + strings.TrimSuffix(tp, "/usr") + "/home; ")
		b.WriteString("export TMPDIR=" + tp + "/tmp; ")
	} else {
		b.WriteString("export PREFIX=" + mcpOwnAssets + "; ")
		b.WriteString("export HOME=/data/local/tmp; ")
		b.WriteString("export TMPDIR=/data/local/tmp; ")
	}
	return b.String()
}

// tmHas 检查某个工具在不在 ✓（三处都查 ✓）
func tmHas(name string) bool { return tmWhich(name) != "" }

// tmWhich 找命令的真实路径 ✓ 找不到返回空 ✓✓（优雅降级靠它 ✓）
func tmWhich(name string) string {
	for _, d := range []string{mcpOwnBin, mcpOwnAssets} {
		f := filepath.Join(d, name)
		if _, err := os.Stat(f); err == nil {
			return f
		}
	}
	if tp := tmPrefixPath(); tp != "" {
		f := filepath.Join(tp, "bin", name)
		if _, err := os.Stat(f); err == nil {
			return f
		}
	}
	return ""
}
