package main

// ============================================================================
// env_check —— 环境自检（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 ✓：
//   「很多新人手机里**没有 Termux** ✗
//     模块有些功能依赖 Termux 的工具 ✗
//     新人装上后**到处报错 ✗ 以为模块坏了** ✗」
//   → ★ 一次说清楚 ✓：**哪些现在就能用 ✓ 哪些要装 Termux ✗ 怎么装 ✓**
// ============================================================================

import (
	"fmt"
	"os"
	"path/filepath"
)

func ecFileOK(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// needBin 前置检查 ✓ 缺东西就返回人话提示 ✓✓（优雅降级 ✓）
func needBin(bin, 功能, 替代 string) (string, bool) {
	if tmWhich(bin) != "" {
		return "", false
	}
	tip := []string{"① 装个 **Termux**（应用商店/官网），然后跑 `toolchain_install` 一键装齐 ✓"}
	if 替代 != "" {
		tip = append(tip, "② 或者用**纯 Go 的替代方案**（不用装任何东西 ✓）："+替代)
	}
	tip = append(tip, "③ 跑 `env_check` 看你现在能用哪些功能 ✓（大概率 85% 以上都能用 ✓）")
	return jsonString(map[string]any{
		"ok":    false,
		"error": fmt.Sprintf("「%s」需要 `%s` ✗ 但这台手机上没有装它 ✗", 功能, bin),
		"缺少":    bin, "怎么解决": tip,
		"提示": "★ 这不是 bug ✓ 是缺个外部工具 ✓ 本模块大部分功能是纯 Go ✓ 零依赖 ✓",
	}), true
}

func toolEnvCheck(args Args) (string, bool) {
	var can, cant []map[string]any
	tmOK := tmAvailable()
	qjsOK := ecFileOK(filepath.Join(mcpOwnBin, "qjs")) || tmWhich("qjs") != ""
	add := func(list *[]map[string]any, 功能, 依赖, 说明 string) {
		m := map[string]any{"功能": 功能, "依赖": 依赖}
		if 说明 != "" {
			m["说明"] = 说明
		}
		*list = append(*list, m)
	}
	add(&can, "文件读写 / 搜索（fs_*）", "纯 Go ✓", "零依赖")
	add(&can, "应用管理（app_list/info/launch/export）", "纯 Go ✓", "零依赖")
	add(&can, "Shell / 系统（shell_exec/system_info/property）", "纯 Go + root ✓", "零依赖")
	add(&can, "内存读写扫描（mem_*）", "纯 Go + root ✓", "零依赖")
	add(&can, "UI 自动化（screen_*/input_*/ui_*）", "纯 Go + root ✓", "零依赖")
	add(&can, "DEX 分析（dex_info/classes/strings/smali/xref）", "纯 Go ✓", "零依赖")
	add(&can, "ELF 分析（elf_funcs/elf_symbols/elf_sections）", "纯 Go ✓", "零依赖")
	add(&can, "APK 分析（apk_analyze/apk_info/axml/arsc_dump）", "纯 Go ✓", "零依赖")
	add(&can, "脱壳（dex_dump 内存挖 dex）", "纯 Go + root ✓", "零依赖")
	add(&can, "逆向辅助（const_search/so_xref/jni_table）", "纯 Go ✓", "零依赖")
	add(&can, "压缩包（archive，内置 7zz）", "模块自带 ✓", "零依赖")
	if qjsOK {
		add(&can, "跑 JS（js_run，内置 QuickJS）", "模块自带 qjs ✓", "零依赖——算签名不用装 node ✓")
	} else {
		add(&cant, "跑 JS（js_run）", "模块自带 qjs ✗", "qjs 丢了？重装模块 ✓")
	}
	need := []struct{ 功能, 工具, 说明 string }{
		{"反汇编 ELF（elf_disasm）", "llvm-objdump", "按符号/地址反汇编，最常用的逆向工具之一"},
		{"按架构反汇编裸数据（bin_disasm）", "llvm-mc", "把一段字节翻成汇编"},
		{"网络请求（http_request / download）", "curl", "抓网页、调接口"},
		{"APK 反编译（apktool_decode/build）", "apktool", "解 smali + 资源、回编（约 200MB）"},
		{"反编译成 Java（jadx_decompile）", "jadx", "看 Java 源码级逻辑"},
		{"Java 编译成 dex（javac_compile/java_to_dex）", "javac", "写小程序跑测试"},
		{"一键构建 APK（apk_build）", "aapt2", "用 AI 做 App 的完整链路"},
		{"一键装工具链（toolchain_install）", "pkg", "上面这些可以一条命令装齐"},
	}
	for _, n := range need {
		if !tmOK {
			add(&cant, n.功能, n.工具+"（要 Termux ✗）", n.说明)
			continue
		}
		if tmWhich(n.工具) != "" {
			add(&can, n.功能, n.工具+" ✓", n.说明)
		} else {
			add(&cant, n.功能, n.工具+"（未安装）", n.说明+" → 可试 toolchain_install ✓")
		}
	}
	total := len(can) + len(cant)
	pct := 0
	if total > 0 {
		pct = len(can) * 100 / total
	}
	var tips []string
	if !tmOK {
		tips = append(tips, "★ 没装 Termux ✓ **上面这些功能照样能用** ✓（纯 Go 实现 ✓ 零依赖 ✓）")
		tips = append(tips, "★ 想让反汇编/抓网页也生效 → **装个 Termux** ✓ 然后 `toolchain_install` ✓")
		tips = append(tips, "★ 不想装也有替代 ✓：`elf_funcs` 切函数边界 ✓ `elf_symbols` 查符号 ✓ 都是纯 Go ✓")
	} else {
		tips = append(tips, "★ 装了 Termux ✓ 缺哪个就用 `toolchain_install` 一键补齐 ✓")
	}
	return jsonString(map[string]any{
		"ok": true,
		"环境": map[string]any{
			"有 Termux": tmOK,
			"Termux 路径": func() string {
				if tmOK {
					return tmPrefixPath()
				}
				return "（没装 ✓ 不影响大部分功能 ✓）"
			}(),
			"模块自带 bin": mcpOwnBin, "模块自带 assets": mcpOwnAssets,
			"PATH 顺序": "模块bin : 模块assets : Termux bin : 系统PATH",
		},
		"可用比例":     fmt.Sprintf("%d%%（%d/%d 类功能）", pct, len(can), total),
		"✅现在就能用": can, "❌还需要装": cant, "tip": tips,
	}), false
}

func init() {
	reg(&Tool{
		Name:        "env_check",
		Description: "环境自检:告诉你现在能用哪些功能、哪些需要装 Termux(新人装完先跑这个)",
		InputSchema: obj(),
		Handler:     toolEnvCheck,
	})
}
