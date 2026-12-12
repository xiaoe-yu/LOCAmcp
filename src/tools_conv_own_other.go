//go:build !linux && !android

package main

// 非 linux/android 平台（本机测试用 ✓）：
//   这些平台的 syscall.Stat_t 没有 Uid/Gid 字段 ✗ 编不过 ✓
//   而本机测试只关心「追加 / 读尾部 / 折叠」这些纯逻辑 ✓ 不需要改属主 ✓
//   所以这里给一个空实现 ✓ 让同一份 tools_conv.go 能在电脑上跑起来验证 ✓

import "os"

func fixSharedOwnership(path string) {
	_ = os.Chmod(path, 0666)
}
