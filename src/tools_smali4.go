package main

import (
	"archive/zip"
	"fmt"
	"os"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "smali_build_apk", Description: "把 apktool 工程目录回编成 APK 并签名（配合 apktool_decode 使用）", InputSchema: obj(
		prop("projDir", "apktool 工程目录（apktool_decode 的产物，改完 smali 后）", true),
		prop("out", "输出 APK 路径", true),
		prop("sign", "是否 v1 签名，默认 true", false),
	), Handler: toolSmaliBuildApk})
	reg(&Tool{Name: "dex_build_from_smali", Description: "用 apktool 工程里的 smali 回编出 classes.dex", InputSchema: obj(
		prop("projDir", "apktool 工程目录", true),
		prop("out", "输出 dex 路径", true),
	), Handler: toolDexBuildFromSmali})
}

func toolSmaliBuildApk(args Args) (string, bool) {
	proj := argString(args, "projDir")
	out := argString(args, "out")
	if proj == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 projDir 与 out"}), true
	}
	if !tmHas("apktool") {
		return jsonString(map[string]any{"error": "apktool 未安装（先 toolchain_install）"}), true
	}
	if _, err := os.Stat(proj); err != nil {
		return jsonString(map[string]any{"error": "工程目录不存在: " + proj}), true
	}
	os.MkdirAll(dirOf(out), 0o755)
	r := tmRun("apktool b -f -o "+shq(out)+" "+shq(proj)+" 2>&1", 1200)
	if r.ExitCode != 0 {
		return jsonString(map[string]any{"error": "回编失败", "output": lastLines(r.Stdout+r.Stderr, 20)}), true
	}
	res := map[string]any{"ok": true, "out": out, "output": lastLines(r.Stdout+r.Stderr, 5), "signed": false}
	if argBool(args, "sign", true) {
		alias := "locamcp"
		pass := "locamcp123"
		if ensureKeystore(alias, pass) {
			sr := tmRun("jarsigner -keystore "+shq(signKeystorePath)+
				" -storepass "+shq(pass)+" -keypass "+shq(pass)+
				" -sigalg SHA256withRSA -digestalg SHA-256 "+
				shq(out)+" "+shq(alias)+" 2>&1", 600)
			res["signed"] = sr.ExitCode == 0
			res["signOutput"] = lastLines(sr.Stdout+sr.Stderr, 4)
		}
	}
	if fi, err := os.Stat(out); err == nil {
		res["bytes"] = fi.Size()
	}
	return jsonString(res), false
}

func toolDexBuildFromSmali(args Args) (string, bool) {
	proj := argString(args, "projDir")
	out := argString(args, "out")
	if proj == "" || out == "" {
		return jsonString(map[string]any{"error": "需要 projDir 与 out"}), true
	}
	if !tmHas("apktool") {
		return jsonString(map[string]any{"error": "apktool 未安装"}), true
	}
	tmpApk := fmt.Sprintf("/data/adb/locamcp-mcp/_dex_%d.apk", time.Now().Unix())
	defer os.Remove(tmpApk)
	r := tmRun("apktool b -f -o "+shq(tmpApk)+" "+shq(proj)+" 2>&1", 1200)
	if r.ExitCode != 0 {
		return jsonString(map[string]any{"error": "回编失败", "output": lastLines(r.Stdout+r.Stderr, 20)}), true
	}
	zr, err := zip.OpenReader(tmpApk)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer zr.Close()
	names := []string{}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "classes") && strings.HasSuffix(f.Name, ".dex") {
			names = append(names, f.Name)
		}
	}
	if len(names) == 0 {
		return jsonString(map[string]any{"error": "产物无 dex"}), true
	}
	os.MkdirAll(dirOf(out), 0o755)
	written := []string{}
	for _, n := range names {
		d, err := readZipEntryAll(zr, n)
		if err != nil {
			continue
		}
		p := out
		if len(names) > 1 {
			p = dirOf(out) + "/" + n
		}
		os.WriteFile(p, d, 0o644)
		written = append(written, p)
	}
	return jsonString(map[string]any{"ok": true, "dexFiles": written, "count": len(written)}), false
}

func dirOf(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "."
	}
	return p[:i]
}

var _ = fmt.Sprintf
