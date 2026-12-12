package main

import (
	"os"
	"path/filepath"
	"strings"
)

var signKeystorePath = "/data/adb/locamcp-mcp/keystore.jks"

func init() {
	reg(&Tool{Name: "apk_sign_v1", Description: "给 APK 做 v1 签名（自动生成密钥库，装机可用；v2/v3 需电脑 apksigner）", InputSchema: obj(
		prop("apk", "要签名的 APK", true),
		prop("out", "输出路径(可选，默认原地签名)", false),
		prop("alias", "别名，默认 locamcp", false),
		prop("pass", "密钥库密码，默认见源码文档", false),
	), Handler: toolApkSignV1})
	reg(&Tool{Name: "apk_verify_v1", Description: "校验 APK 的 v1 签名", InputSchema: obj(
		prop("apk", "APK 路径", true),
	), Handler: toolApkVerifyV1})
}

func ensureKeystore(alias, pass string) bool {
	if fi, err := os.Stat(signKeystorePath); err == nil && fi.Size() > 0 {
		return true
	}
	os.MkdirAll(filepath.Dir(signKeystorePath), 0o700)
	cmd := "keytool -genkeypair -keystore " + shq(signKeystorePath) +
		" -alias " + shq(alias) +
		" -keyalg RSA -keysize 2048 -validity 10000" +
		" -storepass " + shq(pass) + " -keypass " + shq(pass) +
		" -dname " + shq("CN=LOCAmcp, OU=Loca, O=Loca, L=C, ST=C, C=CN") + " 2>&1"
	r := tmRun(cmd, 120)
	fi, err := os.Stat(signKeystorePath)
	return err == nil && fi.Size() > 0 && r.ExitCode == 0
}

func toolApkSignV1(args Args) (string, bool) {
	apk := argString(args, "apk")
	if apk == "" {
		return jsonString(map[string]any{"error": "缺少 apk"}), true
	}
	if _, err := os.Stat(apk); err != nil {
		return jsonString(map[string]any{"error": "文件不存在: " + apk}), true
	}
	if !tmHas("jarsigner") || !tmHas("keytool") {
		return jsonString(map[string]any{"error": "缺少 jarsigner/keytool（请先 toolchain_install）"}), true
	}
	alias := argString(args, "alias")
	if alias == "" {
		alias = "locamcp"
	}
	pass := argString(args, "pass")
	if pass == "" {
		pass = "locamcp123"
	}
	if !ensureKeystore(alias, pass) {
		return jsonString(map[string]any{"error": "生成密钥库失败"}), true
	}

	target := apk
	out := argString(args, "out")
	if out != "" && out != apk {
		data, err := os.ReadFile(apk)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		if err := os.WriteFile(out, data, 0o644); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		target = out
	}
	// 先删掉可能存在的旧签名，避免重复签名报错
	tmRun("zip -d "+shq(target)+" 'META-INF/*.RSA' 'META-INF/*.SF' 'META-INF/*.MF' >/dev/null 2>&1", 60)

	cmd := "jarsigner -keystore " + shq(signKeystorePath) +
		" -storepass " + shq(pass) + " -keypass " + shq(pass) +
		" -sigalg SHA256withRSA -digestalg SHA-256 " +
		shq(target) + " " + shq(alias) + " 2>&1"
	r := tmRun(cmd, 600)
	fi, _ := os.Stat(target)
	var size int64
	if fi != nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{
		"ok": r.ExitCode == 0, "apk": target, "bytes": size,
		"keystore": signKeystorePath, "alias": alias, "password": pass,
		"output": strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 20)),
		"note":   "已做 v1 签名；Android 7+ 若仍装不上，需 v2 签名（电脑 apksigner）",
	}), r.ExitCode != 0
}

func toolApkVerifyV1(args Args) (string, bool) {
	apk := argString(args, "apk")
	if apk == "" {
		return jsonString(map[string]any{"error": "缺少 apk"}), true
	}
	if !tmHas("jarsigner") {
		return jsonString(map[string]any{"error": "缺少 jarsigner（请先 toolchain_install）"}), true
	}
	r := tmRun("jarsigner -verify -verbose:summary "+shq(apk)+" 2>&1", 300)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	verified := strings.Contains(out, "jar verified")
	return jsonString(map[string]any{
		"verified": verified,
		"output":   strings.TrimSpace(lastLines(out, 12)),
	}), false
}
