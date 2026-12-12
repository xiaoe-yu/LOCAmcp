//go:build linux || android

package main

// root 进程写共享存储的属主修正（只有 linux/android 需要也已经具备 ✓）

import (
	"os"
	"path/filepath"
	"syscall"
)

// fixSharedOwnership 把文件的属主/权限对齐到父目录
//   ★ 这是 root 进程写共享存储的必要收尾 ✗ 不做的话普通 APP 写不进去 ✓
//   实测：不对齐时 RikkaHub 侧追加直接失败 ✗ 表现为「对话存档不更新」✗ 极难排查 ✓
func fixSharedOwnership(path string) {
	// 权限：让所有身份都能读写 ✓
	_ = os.Chmod(path, 0666)
	// 属主：跟着父目录走
	//   （父目录多半属 media_rw ✓ 但各机型 uid 不同 ✗ 所以必须读出来，不能写死 ✓）
	if fi, err := os.Stat(filepath.Dir(path)); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			_ = os.Chown(path, int(st.Uid), int(st.Gid))
		}
	}
}
