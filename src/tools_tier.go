package main

import "strings"

// 等级：bronze(青铜/免费) < diamond(钻石) < glory(荣耀)
func levelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "glory", "荣耀", "vip", "3":
		return 3
	case "diamond", "钻石", "2":
		return 2
	case "bronze", "青铜", "免费", "1", "":
		return 1
	}
	return 1
}

func levelName(level string) string {
	switch levelRank(level) {
	case 3:
		return "荣耀会员"
	case 2:
		return "钻石会员"
	default:
		return "青铜会员"
	}
}

// ============================================================================
// 等级划分（2026-09-20 重划 ✓）
//   青铜：日常看/查/点（免费 ✓）
//   钻石：日常自动化 + 轻控制（写文件 / 应用 / 手势 / 定时 / 只读分析 ✓）
//   荣耀：执行命令 + 动系统 + 深度逆向 + 开发工具链（专业级 ✓）
// ============================================================================

var gloryTools = map[string]bool{
	// ★ 2026-10-24 补漏标（这些工具之前不在表里 → 描述没等级、也不受等级限制）
	"dex_to_smali_dir": true,
	"frida_ps":         true,
	"frida_dump_so":    true,
	"unpack_dex":       true,
	"unpack_so":        true,
	// APK 打包 / 签名 / 工具链
	"apk_unzip": true, "apk_repack": true, "apk_replace": true,
	"apk_sign_v1": true, "apk_verify_v1": true,
	"toolchain_install": true,
	// 执行任意命令（最重 ✓）
	"shell_exec": true, "script_run": true,
	// 动系统
	"setting_put": true, "power_reboot": true,
	// 装删应用
	"app_install": true, "app_uninstall": true, "app_clear_data": true,
	"app_disable": true, "app_enable": true,
	// 抓包 + 逆向辅助
	"net_capture": true, "asm_to_bytes": true, "file_aob": true, "bin_patch": true,
}

var diamondTools = map[string]bool{
	// ★ 2026-10-24 补漏标
	"frida_run":     true,
	"capture_start": true,
	// 日常写文件
	"fs_write": true, "fs_append": true, "fs_manage": true,
	// 轻量应用操作
	"app_permission": true, "app_apk_path": true, "app_disabled_list": true, "apk_export": true,
	// 网络 / 手势 / 自动化
	"http_request": true, "input_pinch": true, "input_tap_jitter": true,
	"tap_repeat": true, "archive": true, "app_backup": true, "app_restore": true,
	"file_type": true,
	// APK / DEX 只读分析
	"apk_info": true, "apk_list": true, "axml_dump": true,
	"dex_info": true, "dex_classes": true, "dex_strings": true, "dex_search": true, "dex_methods": true,
}

// 钻石前缀：自动化 + 只读二进制分析
var diamondPrefixes = []string{"elgg_", "macro_", "sched_", "trigger_", "ui_", "job_", "bin_"}

// 荣耀前缀：深度逆向 + 内存 + APK/DEX 工具链
var gloryPrefixes = []string{"apktool", "jadx", "java_", "javac", "mem_", "elf_", "so_", "il2cpp_"}

// toolTier 返回工具所需最低等级
func toolTier(name string, args Args) string {
	if gloryTools[name] {
		return "glory"
	}
	for _, p := range gloryPrefixes {
		if strings.HasPrefix(name, p) {
			return "glory"
		}
	}
	for _, p := range diamondPrefixes {
		if strings.HasPrefix(name, p) {
			return "diamond"
		}
	}
	if diamondTools[name] {
		return "diamond"
	}
	// 控制类的“查询”放免费，“开关/设置”要钻石
	switch name {
	case "connectivity_wifi", "connectivity_airplane", "connectivity_bluetooth", "display_brightness", "audio_volume":
		act := strings.ToLower(argString(args, "action"))
		if act == "" || act == "get" || act == "status" {
			return "bronze"
		}
		return "diamond"
	}
	return "bronze"
}

// toolTierInfo 给 tools/list 用的结构化等级信息（2026-10-24 新增）
//   返回值：("free"|"glory"|"diamond", 当前卡密是否够用)
//   ★ 用户反馈：等级只埋在中文描述里 ✗ 调用方只能正则猜 ✓ 现在有字段了 ✓
func toolTierInfo(name string) (string, bool) {
	need := toolTier(name, Args{})
	if levelRank(need) == 0 {
		return "free", true
	}
	licState.Lock()
	lv := licState.level
	licState.Unlock()
	return need, levelRank(lv) >= levelRank(need)
}
