package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "archive", Description: "压缩/解压/查看压缩包（zip/tar/gz/xz/7z，内置7zz）", InputSchema: obj(
		prop("action", "extract|create|list", true),
		prop("source", "源压缩包(extract/list)或要压缩的源路径列表(create)", true),
		prop("dest", "目标路径(extract 的目标目录 / create 的输出文件)", false),
		prop("format", "create 时的格式 zip|tar|7z|gz|xz，默认 zip", false),
	), Handler: toolArchive})
	reg(&Tool{Name: "app_backup", Description: "备份应用数据(/data/data/包名)为 zip", InputSchema: obj(
		prop("package", "包名", true),
		prop("dest", "输出文件(可选)", false),
	), Handler: toolAppBackup})
	reg(&Tool{Name: "app_restore", Description: "从备份还原应用数据(会先强停应用)", InputSchema: obj(
		prop("package", "包名", true),
		prop("archive", "备份文件路径", true),
	), Handler: toolAppRestore})
}

func sevenZip() string {
	if v := strings.TrimSpace(os.Getenv("MYMCP_7ZZ")); v != "" {
		return v
	}
	cands := []string{
		"/data/adb/locamcp-mcp/bin/7zz",
		"/data/data/com.termux/files/home/mymcp/module/assets/bin/7zz",
		"/data/local/tmp/zcr521_extract/bin/arm64-v8a/7zz",
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "7zz"
}

func toolArchive(args Args) (string, bool) {
	action := argString(args, "action")
	src := argString(args, "source")
	dst := argString(args, "dest")
	if src == "" {
		return jsonString(map[string]any{"error": "缺少 source"}), true
	}
	sz := sevenZip()
	switch action {
	case "list":
		res := runShell(shq(sz)+" l "+shq(src)+" 2>&1", 60)
		return jsonString(map[string]any{"output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "extract":
		if dst == "" {
			dst = workDir() + "/extracted"
			os.MkdirAll(dst, 0o755)
		}
		// ★ 2026-11-28：自动处理"两层容器"（.tar.zst / .tar.gz 里还是个 .tar）
		//   7zz 对这种包只解外层 ✗ 用户看到的是"解出来一个 tar，等于没解"✗
		res, layers := archExtractDeep(sz, src, dst, 300)
		out := strings.TrimSpace(res.Stdout + res.Stderr)
		m := map[string]any{
			"ok":     res.ExitCode == 0,
			"dest": dst,
			"output": out,
		}
		if layers > 1 {
			m["解压层数"] = layers
			m["说明"] = "这是两层容器（如 .tar.zst），已自动把内层也解开"
		}
		return jsonString(m), res.ExitCode != 0
	case "create":
		if dst == "" {
			return jsonString(map[string]any{"error": "create 需要 dest 输出文件"}), true
		}
		format := argString(args, "format")
		if format == "" {
			format = "zip"
		}
		files := strings.Fields(src)
		quoted := []string{}
		for _, f := range files {
			quoted = append(quoted, shq(f))
		}
		res := runShell(shq(sz)+" a -t"+format+" -y "+shq(dst)+" "+strings.Join(quoted, " ")+" 2>&1", 300)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "dest": dst, "format": format, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), res.ExitCode != 0
	}
	return jsonString(map[string]any{"error": "action 必须是 extract|create|list"}), true
}

func toolAppBackup(args Args) (string, bool) {
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	src := "/data/data/" + pkg
	if _, err := os.Stat(src); err != nil {
		return jsonString(map[string]any{"error": "应用数据不存在: " + src}), true
	}
	dst := argString(args, "dest")
	if dst == "" {
		dir := workDir() + "/backups"
		os.MkdirAll(dir, 0o755)
		dst = fmt.Sprintf("%s/%s_%d.zip", dir, pkg, time.Now().Unix())
	}
	sz := sevenZip()
	res := runShell(shq(sz)+" a -y "+shq(dst)+" "+shq(src)+" 2>&1", 600)
	fi, _ := os.Stat(dst)
	var size int64
	if fi != nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "path": dst, "bytes": size, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), res.ExitCode != 0
}

func toolAppRestore(args Args) (string, bool) {
	pkg := argString(args, "package")
	arch := argString(args, "archive")
	if pkg == "" || arch == "" {
		return jsonString(map[string]any{"error": "需要 package 与 archive"}), true
	}
	runShell("am force-stop "+shq(pkg), 20)
	sz := sevenZip()
	res := runShell(shq(sz)+" x -y -o"+shq("/")+" "+shq(arch)+" 2>&1", 600)
	// 修正属主
	uid := strings.TrimSpace(runShell("stat -c %u /data/data/"+shq(pkg)+" 2>/dev/null", 10).Stdout)
	if uid != "" {
		runShell("chown -R "+uid+":"+uid+" "+shq("/data/data/"+pkg)+" 2>/dev/null", 120)
	}
	return jsonString(map[string]any{"ok": res.ExitCode == 0, "uid": uid, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), res.ExitCode != 0
}

// archExtractDeep 解压，并能自动往下钻一层
// ★ 2026-11-28 修两个真问题：
//   ① .tar.zst / .tar.gz 是【两层】：7zz 只解外层，解完目录里躺着一个 .tar ✗
//      → 用户以为解压失败（工具链就是这个坑，163MB 下完"解不开"）
//   ② 7zz 解内层 .tar 时会把 usr/bin/java 这类【相对软链】判成危险路径丢掉 ✗
//      → 软链变 0 字节普通文件，装完还是坏的
//   做法：内层 .tar 一律交给系统 tar（toybox 建软链正常），其它归档仍用 7zz
func archExtractDeep(sz, src, dst string, timeout int) (cmdResult, int) {
	res := runShell(shq(sz)+" x -y -o"+shq(dst)+" "+shq(src)+" 2>&1", timeout)
	layers := 1
	for i := 0; i < 2; i++ {
		inner, isTar := archSingleArchive(dst)
		if inner == "" {
			break
		}
		var r2 cmdResult
		if isTar && systemTarBin() != "" {
			r2 = runShell("cd "+shq(dst)+" && "+shq(systemTarBin())+" -xf "+shq(inner)+" 2>&1 | tail -5", timeout)
		} else {
			r2 = runShell(shq(sz)+" x -y -o"+shq(dst)+" "+shq(inner)+" 2>&1", timeout)
		}
		_ = os.Remove(inner)
		res.Stdout += "\n" + r2.Stdout
		res.Stderr += r2.Stderr
		layers++
		if r2.ExitCode != 0 {
			res.ExitCode = r2.ExitCode
		}
	}
	return res, layers
}

// archSingleArchive 目录里如果只有一个归档文件，把它返回（用于判断"还有一层"）
func archSingleArchive(dir string) (string, bool) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	var files []string
	for _, e := range ents {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	if len(files) != 1 {
		return "", false
	}
	l := strings.ToLower(files[0])
	p := filepath.Join(dir, files[0])
	switch {
	case strings.HasSuffix(l, ".tar"):
		return p, true
	case strings.HasSuffix(l, ".tar.gz"), strings.HasSuffix(l, ".tgz"),
		strings.HasSuffix(l, ".tar.xz"), strings.HasSuffix(l, ".tar.bz2"),
		strings.HasSuffix(l, ".tar.zst"), strings.HasSuffix(l, ".zip"):
		return p, false
	}
	return "", false
}

// systemTarBin 系统自带 tar（建软链正常）
func systemTarBin() string {
	for _, p := range []string{"/system/bin/tar", "/data/data/com.termux/files/usr/bin/tar"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}
