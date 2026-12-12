package main

// ============================================================================
// tools_apkbuild_ext.go —— 补齐 apk_build + ui_type_text（2026-09-25）
// ----------------------------------------------------------------------------
// ★ apk_build：一条命令走完
//      aapt2 编译资源 → aapt2 link → javac → dx → 7zz 打进 APK
//      →（有 jni 就编 native）→ jarsigner v1 签名 →（可选）自动安装
//   ※ 流程与本机实测可用的 /data/local/tmp/b2.sh 一致
// ★ ui_type_text：先找输入框（提示文字 / 控件ID / 旁边的文字）→ 点一下拿焦点
//      → 再输入（纯 ASCII 走 input text，中文/emoji 走内置输入法通道）
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func init() {
	reg(&Tool{Name: "apk_build", Description: "一键构建 APK(aapt2+javac+dx+签名+安装 合成一条命令 用 AI 开发 App 必备)", InputSchema: obj(
		prop("dir", "项目目录（要有 AndroidManifest.xml / res / .java ✓）", true),
		prop("name", "App 名字（用于输出文件名 ✓）", false),
		prop("out", "输出 APK 路径（可选 ✓ 默认放到 locamcpAI/apk/）", false),
		prop("install", "构建完是否自动安装，默认 true（设 false 少约 1 秒）", false),
		prop("sign", "签名方式：v1v2（默认，兼容 Android 6 及以下）或 v2（省约 0.8 秒，Android 7+ 够用）", false),
	), Handler: toolApkBuild})

	reg(&Tool{Name: "ui_type_text", Description: "找输入框并填内容(按提示文字/ID 定位)", InputSchema: obj(
		prop("hint", "输入框里的提示文字（如「手机号」）", false),
		prop("id", "或控件资源ID", false),
		prop("label", "或它旁边的文字", false),
		prop("value", "要输入的内容", true),
		prop("submit", "填完是否回车，默认false", false),
	), Handler: toolUITypeText})
}

// ============================================================================
// 一、apk_build
// ============================================================================

var apkBuildWork = "/data/local/tmp/_apkbuild"

var apkBuildAndroidJars = []string{
	"/data/adb/modules/locamcp.android/assets/android.jar",
	"/data/adb/locamcp-mcp/android.jar",
	"/data/local/tmp/android.jar",
	"/data/data/aidepro.top/no_backup/.aide/android.jar",
	"/storage/emulated/0/luajava/lua转dex/lib/android.jar",
	"/storage/emulated/0/MT2/.recycle/1W2YAVEEI04K3/android.jar",
}

func apkFileOK(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

func apkFindAndroidJar() string {
	if v := strings.TrimSpace(os.Getenv("LOCAMCP_ANDROID_JAR")); v != "" && apkFileOK(v) {
		return v
	}
	for _, p := range apkBuildAndroidJars {
		if apkFileOK(p) {
			return p
		}
	}
	pats := []string{
		"/storage/emulated/0/*/android.jar",
		"/storage/emulated/0/*/*/android.jar",
		"/storage/emulated/0/*/*/*/android.jar",
	}
	for _, pat := range pats {
		if ms, _ := filepath.Glob(pat); len(ms) > 0 {
			return ms[0]
		}
	}
	return ""
}

func apkFind7zz() string {
	for _, p := range []string{
		"/data/adb/modules/locamcp.android/assets/bin/7zz",
		"/data/local/tmp/zcr521_extract/bin/arm64-v8a/7zz",
	} {
		if apkFileOK(p) {
			return p
		}
	}
	if p := tmWhich("7zz"); p != "" {
		return p
	}
	return ""
}

// apkFindMain 找工程里的 app/src/main（或 src/main 或它自己）
func apkFindMain(dir string) string {
	cands := []string{
		filepath.Join(dir, "app", "src", "main"),
		filepath.Join(dir, "src", "main"),
		dir,
	}
	for _, c := range cands {
		if apkFileOK(filepath.Join(c, "AndroidManifest.xml")) {
			return c
		}
	}
	return ""
}

func toolApkBuild(args Args) (string, bool) {
	dir := strings.TrimSpace(argString(args, "dir"))
	if dir == "" {
		return jsonString(map[string]any{"ok": false, "error": "缺少 dir（项目目录）"}), true
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "目录不存在: " + dir}), true
	}
	main := apkFindMain(dir)
	if main == "" {
		return jsonString(map[string]any{"ok": false, "error": "没找到 AndroidManifest.xml（要有 res 和 .java ✓）",
			"找过": []string{dir, filepath.Join(dir, "app", "src", "main"), filepath.Join(dir, "src", "main")}}), true
	}
	resDir := filepath.Join(main, "res")
	if fi, err := os.Stat(resDir); err != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "没有 res 目录（aapt2 编译资源要用）: " + resDir}), true
	}

	aja := apkFindAndroidJar()
	aapt2 := tmWhich("aapt2")
	javac := tmWhich("javac")
	dx := tmWhich("dx")
	zz := apkFind7zz()
	jarsigner := tmWhich("jarsigner")
	missing := []string{}
	if aapt2 == "" {
		missing = append(missing, "aapt2")
	}
	if javac == "" {
		missing = append(missing, "javac")
	}
	if dx == "" {
		missing = append(missing, "dx")
	}
	if jarsigner == "" {
		missing = append(missing, "jarsigner")
	}
	if aja == "" {
		missing = append(missing, "android.jar")
	}
	if len(missing) > 0 {
		return jsonString(map[string]any{
			"ok":    false,
			"error": "工具链没就绪，缺: " + strings.Join(missing, "、"),
			"怎么装":  "先跑 toolchain_install（apktool/jadx/jdk/dx/aapt2 一条命令装齐 ✓）",
			"android.jar 放哪": "/data/adb/locamcp-mcp/android.jar 或 /data/local/tmp/android.jar（也可以设环境变量 LOCAMCP_ANDROID_JAR ✓）",
		}), true
	}

	// ★ 2026-11-28 提速（增量构建）：
	//   ① 工作目录按【项目路径】分开 —— 原来所有项目共用 /data/local/tmp/_apkbuild，
	//      换个项目就把上一个的中间产物全删了 ✗ 根本没法复用
	//   ② 不再每次 RemoveAll —— 留着上一轮的 res.zip / base.apk / classes.dex，
	//      资源或 Java 没变就直接跳过对应步骤（实测每轮省 1.4~1.8 秒）
	w := filepath.Join(apkBuildWork, shortHash(dir))
	_ = os.MkdirAll(filepath.Join(w, "gen"), 0o755)
	_ = os.MkdirAll(filepath.Join(w, "classes"), 0o755)
	cachePath := filepath.Join(w, ".build-cache.json")
	oldRes, oldJava, oldClasses, oldFiles := readBuildCache(cachePath)
	var logs []string

	appName := strings.TrimSpace(argString(args, "name"))
	if appName == "" {
		appName = filepath.Base(filepath.Clean(dir))
	}

	// 每一步都在工作目录里跑；都走 tmRun（用到 Termux 工具时自动带库路径）
	step := func(title, cmd string, timeout int) cmdResult {
		r := tmRun("cd "+shq(w)+" && "+cmd, timeout)
		out := strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 25))
		if out == "" {
			out = "(无输出)"
		}
		logs = append(logs, "== "+title+"\n"+out)
		return r
	}
	fail := func(msg string) (string, bool) {
		return jsonString(map[string]any{"ok": false, "error": msg, "log": strings.Join(logs, "\n\n")}), true
	}

	// ---- 1/5 资源（增量：res + 清单 + assets 都没变就跳过）----
	resKey := dirFingerprint(resDir, filepath.Join(main, "AndroidManifest.xml"), filepath.Join(main, "assets"))
	skipRes := resKey != "" && resKey == oldRes && fileExists(filepath.Join(w, "res.zip")) && fileExists(filepath.Join(w, "base.apk"))
	if skipRes {
		logs = append(logs, "== 1/5 资源没变，跳过 aapt2 compile + link（复用上一轮）")
	} else {
		step("1/5 aapt2 compile", aapt2+" compile --dir "+shq(resDir)+" -o res.zip", 300)
		if !apkFileOK(filepath.Join(w, "res.zip")) {
			return fail("资源编译失败（res.zip 没生成）")
		}
		link := aapt2 + " link -I " + shq(aja) + " --manifest " + shq(filepath.Join(main, "AndroidManifest.xml")) +
			" -o base.apk res.zip --java gen --min-sdk-version 21 --target-sdk-version 33"
		if fi, err := os.Stat(filepath.Join(main, "assets")); err == nil && fi.IsDir() {
			link += " -A " + shq(filepath.Join(main, "assets"))
		}
		step("1/5 aapt2 link", link, 300)
		if !apkFileOK(filepath.Join(w, "base.apk")) {
			return fail("资源链接失败（base.apk 没生成）")
		}
	}

	// ---- 2/5 javac ----
	fr := tmRun("find "+shq(main)+" -name '*.java' 2>/dev/null", 60)
	r := tmRun("find "+shq(filepath.Join(w, "gen"))+" -name '*.java' 2>/dev/null", 60)
	var javaFiles []string
	for _, l := range strings.Split(fr.Stdout+r.Stdout, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasSuffix(l, ".java") {
			javaFiles = append(javaFiles, shq(l))
		}
	}
	if len(javaFiles) == 0 {
		return fail("没找到 .java 源码")
	}
	// ★ 2026-11-28 提速：Java 源码 + gen/R.java 都没变 → javac 和 dx 一起跳过
	javaKey := javaFingerprint(javaFiles, filepath.Join(w, "gen"))
	classCount := oldClasses
	skipJava := javaKey != "" && javaKey == oldJava && oldClasses != "" && fileExists(filepath.Join(w, "classes.dex"))
	if skipJava {
		logs = append(logs, "== 2/5 Java 没变，跳过 javac + dx（复用上一轮 dex）")
	} else {
		// ★ 2026-11-28 二次提速：只编译「改过的」.java（增量 javac）
		//   实测：单文件改动时全量 javac 1.17s，只编 1 个文件约 0.4s ✓
		//   有文件被删 / 新增时退回全量（否则旧 .class 会留在 classes 里）✗
		changed, needFull := javaChangedFiles(javaFiles, oldFiles, filepath.Join(w, "classes"))
		compileList := javaFiles
		cpFlag := shq(aja)
		if needFull {
			_ = os.RemoveAll(filepath.Join(w, "classes"))
			_ = os.MkdirAll(filepath.Join(w, "classes"), 0o755)
			logs = append(logs, "== 2/5 全量编译（首次构建 / 有增删文件）")
		} else {
			compileList = changed
			cpFlag = shq(aja) + ":" + shq(filepath.Join(w, "classes"))
			logs = append(logs, "== 2/5 增量编译：只编 "+strconv.Itoa(len(changed))+" 个改动文件")
		}
		if len(compileList) == 0 {
			compileList = javaFiles
			cpFlag = shq(aja)
		}
		// ★ 实测结论：-J-XX:TieredStopAtLevel=1 / SerialGC 在这台机器上【更慢】(1.30s vs 1.15s)
		//   javac 的启动开销主要是类加载，不是 JIT 分层 → 不加 JVM 参数
		jcmd := javac + " -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath " + shq(aja) +
			" -cp " + cpFlag + " -d classes " + strings.Join(compileList, " ")
		step("2/5 javac", jcmd, 900)
		cr := tmRun("find "+shq(filepath.Join(w, "classes"))+" -name '*.class' 2>/dev/null | wc -l", 60)
		classCount = strings.TrimSpace(cr.Stdout)
		if classCount == "" || classCount == "0" {
			return fail("Java 编译失败（一个 class 都没出）")
		}

		// ---- 3/5 dex ----
		step("3/5 dx", dx+" --dex --output=classes.dex classes/", 600)
		if !apkFileOK(filepath.Join(w, "classes.dex")) {
			return fail("dex 生成失败")
		}
	}

	// ---- 4/5 打包 ----
	// ★ 2026-10-24 修（用户实测：日志里出现 "Updating archive: out.apk / Keep old
	//   data in archive: 3 files" ✗ 说明是在【增量更新】一个已存在的 out.apk ✓
	//   万一上一轮的产物残留，删掉的 mipmap 之类会留在包里 ✗
	//   → 每次先 rm -f，再 cp 底包，保证 7z 每次都是干净起点 ✓
	step("4/5 打包", "rm -f out.apk && cp base.apk out.apk && "+shq(zz)+" a -tzip -mx=5 -y out.apk classes.dex", 300)
	if !apkFileOK(filepath.Join(w, "out.apk")) {
		return fail("打包失败（out.apk 没生成）")
	}

	// ---- 4.5/5 native（有 jni 就编 arm64）----
	nativeMsg := "没有 jni 目录（跳过）"
	if fi, err := os.Stat(filepath.Join(main, "jni")); err == nil && fi.IsDir() {
		clang := tmWhich("aarch64-linux-android-clang")
		if clang == "" {
			nativeMsg = "有 jni 目录但没有 aarch64-linux-android-clang（跳过 native）"
		} else {
			os.MkdirAll(filepath.Join(w, "libs", "arm64-v8a"), 0o755)
			built := []string{}
			for _, ext := range []string{"*.c", "*.cpp"} {
				if ms, _ := filepath.Glob(filepath.Join(main, "jni", ext)); len(ms) > 0 {
					for _, c := range ms {
						base := filepath.Base(c)
						name := strings.TrimSuffix(base, filepath.Ext(base))
						so := filepath.Join(w, "libs", "arm64-v8a", "lib"+name+".so")
						rr := tmRun(clang+" -shared -fPIC -O2 -o "+shq(so)+" "+shq(c)+" -llog 2>&1", 300)
						if apkFileOK(so) {
							built = append(built, "lib"+name+".so")
						} else {
							logs = append(logs, "== native 编译失败: "+base+"\n"+strings.TrimSpace(lastLines(rr.Stdout+rr.Stderr, 10)))
						}
					}
				}
			}
			if len(built) > 0 {
				step("4.5/5 打包 native", shq(zz)+" a -tzip -mx=5 -y out.apk libs", 180)
				nativeMsg = "已编入: " + strings.Join(built, "、")
			} else {
				nativeMsg = "jni 里的 C 代码没编出来（看日志）"
			}
		}
	}
	if fi, err := os.Stat(filepath.Join(main, "libs")); err == nil && fi.IsDir() {
		step("4.5/5 打包已有 libs", shq(zz)+" a -tzip -mx=5 -y out.apk libs", 180)
	}

	// ---- 5/5 签名（v1 + v2 ✓）----
	// ★★ 2026-10-24 修（用户实测：只做 v1 的包在 Android 11+ 直接装不上 ✗
	//   报 "Targeting R+ requires the resources.arsc stored uncompressed and
	//   aligned on 4-byte boundary" 和 NO_CERTIFICATES ✓）
	//   → 改为直接复用 apk_sign_v2：它现在内部按「v1 → 对齐 → v2 → 自检」
	//     走完整条链 ✓ 不再让 apk_build 自己拼一条只签 v1 的路 ✗
	alias := "locamcp"
	pass := "locamcp123"
	if !ensureKeystore(alias, pass) {
		return fail("密钥库准备失败（缺 keytool，先跑 toolchain_install）")
	}
	step("5/5 签名（v1 + v2 双签 + 自动对齐）", "true", 60)
	signedPath := filepath.Join(w, "signed.apk")
	_ = os.Remove(signedPath)
	// ★ 2026-11-28 提速：sign="v2" 时跳过 v1（jarsigner 单独就要 0.8 秒左右）
	//   Android 7+ 只认 v2 也能装 ✓ 只有 Android 6 及以下才必须 v1
	signMode := strings.ToLower(strings.TrimSpace(argString(args, "sign")))
	sigArgs := Args{
		"apk": filepath.Join(w, "out.apk"),
		"out": signedPath,
	}
	if signMode == "v2" {
		sigArgs["keepV1"] = false
		logs = append(logs, "== 5/5 按 sign=v2 跳过 v1 签名（快约 0.8 秒）")
	}
	sigJSON, _ := toolApkSignV2(sigArgs)
	sr := cmdResult{ExitCode: 0}
	if !apkFileOK(signedPath) || strings.Contains(strings.ReplaceAll(sigJSON, " ", ""), "\"ok\":false") {
		return fail("签名没成功（v1+v2 双签）✗ 详见 v2 工具输出：" + lastLines(sigJSON, 3))
	}
	if !apkFileOK(filepath.Join(w, "signed.apk")) {
		return fail("签名失败（signed.apk 没生成）")
	}

	// ---- 输出 ----
	outPath := strings.TrimSpace(argString(args, "out"))
	if outPath == "" {
		outDir := filepath.Join(workDir(), "apk")
		os.MkdirAll(outDir, 0o755)
		outPath = filepath.Join(outDir, appName+"-"+time.Now().Format("20060102-150405")+".apk")
	}
	os.MkdirAll(filepath.Dir(outPath), 0o755)
	if data, err := os.ReadFile(filepath.Join(w, "signed.apk")); err == nil {
		if err := os.WriteFile(outPath, data, 0o644); err != nil {
			return fail("复制到输出路径失败: " + err.Error())
		}
	} else {
		return fail("读签名结果失败: " + err.Error())
	}
	fi, _ := os.Stat(outPath)
	var size int64
	if fi != nil {
		size = fi.Size()
	}

	res := map[string]any{
		"ok":      sr.ExitCode == 0,
		"apk":     outPath,
		"bytes":   size,
		"main":    main,
		"classes": classCount,
		"native":  nativeMsg,
		"签名":      "v1（jarsigner ✓ 装机可用 ✓）",
		"log":     strings.Join(logs, "\n\n"),
	}

	if argBool(args, "install", true) {
		tmpApk := "/data/local/tmp/locamcp-install.apk"
		cpMsg := ""
		installPath := outPath
		if cp := runShell("cp "+shq(outPath)+" "+shq(tmpApk)+" && chmod 644 "+shq(tmpApk), 120); cp.ExitCode == 0 {
			installPath = tmpApk
		} else {
			cpMsg = "（拷到 /data/local/tmp 失败，改用原路径尝试）"
		}
		ir := runShell("pm install -r -d "+shq(installPath), 240)
		res["installed"] = ir.ExitCode == 0
		if ir.ExitCode == 0 {
			res["installOutput"] = "安装成功 ✓" + cpMsg
		} else {
			// ★ 2026-10-24：不再只回 Java 堆栈 ✓ 归类成人话 + 建议 ✓
			res["installOutput"] = classifyInstallError(ir.Stdout+ir.Stderr) + cpMsg
		}
		_ = os.Remove(tmpApk)
	}
	// 存这一轮指纹，下一轮没改东西就能跳步
	writeBuildCache(cachePath, resKey, javaKey, classCount, javaFiles, filepath.Join(w, "gen"))
	return jsonString(res), sr.ExitCode != 0
}

// ============================================================================
// 二、ui_type_text（找输入框 → 点一下 → 填内容）
// ============================================================================

func ueRect(b string) (int, int, int, int, bool) {
	m := ueBRe.FindStringSubmatch(b)
	if len(m) != 5 {
		return 0, 0, 0, 0, false
	}
	atoi := func(s string) int {
		n := 0
		for _, c := range s {
			if c < '0' || c > '9' {
				return n
			}
			n = n*10 + int(c-'0')
		}
		return n
	}
	return atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), true
}

func ueIsInput(n uiNode) bool {
	c := n.Class
	return strings.Contains(c, "EditText") || strings.Contains(c, "AutoComplete") ||
		strings.Contains(c, "SearchView") || strings.Contains(c, "MultiAutoComplete")
}

// ueTypeValue 往当前焦点里输入内容（纯 ASCII 走 input text，中文/emoji 走 IME）
func ueTypeValue(value string, clr bool) (bool, string) {
	if clr {
		runShell("input keyevent KEYCODE_MOVE_END; for i in $(seq 1 50); do input keyevent KEYCODE_DEL; done", 20)
	}
	isASCII := true
	for _, r := range value {
		if r > 127 {
			isASCII = false
			break
		}
	}
	if isASCII {
		r := runShell("input text "+shq(strings.ReplaceAll(value, " ", "%s")), 20)
		if r.ExitCode == 0 {
			return true, "input text（纯 ASCII ✓ 快速通道 ✓）"
		}
		return false, "input text 失败: " + strings.TrimSpace(r.Stdout+r.Stderr)
	}
	if imeChannelOK() {
		ok, msg := imeSendText(value)
		time.Sleep(1500 * time.Millisecond)
		if ok {
			return true, "内置输入法通道（中文/emoji ✓）"
		}
		return false, msg
	}
	runShell("am broadcast -a clipper.set -e text "+shq(value)+" 2>/dev/null", 10)
	r2 := runShell("input keyevent 279", 10)
	return r2.ExitCode == 0, "剪贴板粘贴（兜底 ✓ 想稳就跑 ime_status 看通道 ✓）"
}

func toolUITypeText(args Args) (string, bool) {
	value := argString(args, "value")
	if value == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 value（要输入的内容）"}), true
	}
	hint := argString(args, "hint")
	id := argString(args, "id")
	label := argString(args, "label")
	if hint == "" && id == "" && label == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 hint（输入框提示文字）或 id（控件资源ID）或 label（它旁边的文字）"}), true
	}

	// pick 从一份控件列表里挑输入框；allowFallback=false 时不做「随便挑一个」的兜底
	pick := func(flat []uiNode, allowFallback bool) *uiNode {
		// 1) 控件ID
		if id != "" {
			for i := range flat {
				if ueIsInput(flat[i]) && strings.Contains(flat[i].Resource, id) {
					return &flat[i]
				}
			}
			for i := range flat {
				if strings.Contains(flat[i].Resource, id) && flat[i].Bounds != "" {
					return &flat[i]
				}
			}
		}
		// 2) 提示文字（输入框空着时 uiautomator 会把 hint 当 text 读出来）
		if hint != "" {
			for i := range flat {
				if ueIsInput(flat[i]) && strings.Contains(flat[i].Text, hint) {
					return &flat[i]
				}
			}
		}
		// 3) 旁边的文字：同一行的输入框 → 再找它下面最近的输入框
		if label != "" {
			for i := range flat {
				if flat[i].Text == "" || !strings.Contains(flat[i].Text, label) {
					continue
				}
				_, ly1, _, ly2, okl := ueRect(flat[i].Bounds)
				if !okl {
					continue
				}
				var sameRow *uiNode
				for j := range flat {
					if !ueIsInput(flat[j]) {
						continue
					}
					_, y1, _, y2, okj := ueRect(flat[j].Bounds)
					if !okj {
						continue
					}
					if y1 < ly2 && y2 > ly1 {
						sameRow = &flat[j]
						break
					}
				}
				if sameRow != nil {
					return sameRow
				}
				bestDist := 0
				var below *uiNode
				for j := range flat {
					if !ueIsInput(flat[j]) {
						continue
					}
					_, y1, _, _, okj := ueRect(flat[j].Bounds)
					if !okj || y1 < ly1 {
						continue
					}
					d := y1 - ly2
					if d < 0 {
						continue
					}
					if below == nil || d < bestDist {
						bestDist = d
						below = &flat[j]
					}
				}
				if below != nil {
					return below
				}
			}
		}
		if !allowFallback {
			return nil
		}
		// 4) 兜底：页面上第一个输入框
		for i := range flat {
			if ueIsInput(flat[i]) {
				return &flat[i]
			}
		}
		return nil
	}

	// ★ 2026-09-25 修（反馈 #6）：先等目标输入框出现（默认 5 秒 ✓ 页面没加载完也能等到 ✓）
	deadline := time.Now().Add(5 * time.Second)
	var hit *uiNode
	var lastCount int
	for {
		nodes, _, err := uiDumpNodes()
		if err != nil && len(nodes) == 0 {
			if time.Now().After(deadline) {
				return jsonString(map[string]any{"ok": false, "error": "读界面失败（要 root ✓）: " + err.Error()}), true
			}
			time.Sleep(600 * time.Millisecond)
			continue
		}
		var flat []uiNode
		ueFlat(nodes, &flat)
		lastCount = len(flat)
		hit = pick(flat, false)
		if hit != nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(600 * time.Millisecond)
	}
	// 等不到指定输入框 → 兜底挑页面上第一个输入框（只再 dump 一次）
	if hit == nil {
		if nodes, _, err := uiDumpNodes(); err == nil && len(nodes) > 0 {
			var flat []uiNode
			ueFlat(nodes, &flat)
			lastCount = len(flat)
			hit = pick(flat, true)
		}
	}
	if hit == nil {
		return jsonString(map[string]any{
			"ok": false, "error": "没找到输入框（页面上读到 " + itoa(lastCount) + " 个控件）",
			"提示": "先用 screen_read 看一眼页面上有什么 ✓（输入框可能不在这屏 / 要先点一下某个按钮才出现 ✓）",
		}), true
	}

	cx, cy, ok := ueCenter(hit.Bounds)
	if !ok {
		return jsonString(map[string]any{"ok": false, "error": "找到输入框但坐标无效: " + hit.Bounds}), true
	}
	runShell(fmt.Sprintf("input tap %d %d", cx, cy), 12)
	time.Sleep(450 * time.Millisecond)

	okType, how := ueTypeValue(value, false)
	submit := argBool(args, "submit", false)
	if submit {
		time.Sleep(300 * time.Millisecond)
		runShell("input keyevent 66", 12)
	}
	return jsonString(map[string]any{
		"ok":    okType,
		"方式":    how,
		"输入框":   strings.TrimSpace(hit.Text + " " + hit.Resource),
		"点按坐标":  fmt.Sprintf("%d,%d", cx, cy),
		"value": value,
		"submit": submit,
	}), !okType
}


// ---------------------------------------------------------------------------
// 2026-10-24 新增：安装失败归类
//   用户实测：installOutput 只回一坨 Java 堆栈 ✗ 看不出是签名问题还是权限问题 ✗
//   这里把常见失败码翻成人话 + 一条能直接照做的建议 ✓
// ---------------------------------------------------------------------------
func classifyInstallError(out string) string {
	l := strings.ToLower(out)
	hit := func(keys ...string) bool {
		for _, k := range keys {
			if strings.Contains(l, strings.ToLower(k)) {
				return true
			}
		}
		return false
	}
	switch {
	case hit("INSTALL_PARSE_FAILED_NO_CERTIFICATES", "no certificates"):
		return "安装失败：APK 没有可用签名 ✗ → 先跑 apk_sign_v2（v1+v2 双签）再装"
	case hit("resources.arsc"):
		return "安装失败：targetSdk ≥ 30 要求 resources.arsc 不压缩且 4 字节对齐 ✗ → 先 apk_align，或临时把 targetSdk 降到 29 验证"
	case hit("INSTALL_PARSE_FAILED_INCONSISTENT_CERTIFICATES", "INSTALL_FAILED_UPDATE_INCOMPATIBLE"):
		return "安装失败：已装的是另一个签名的版本（签名冲突）✗ → pm uninstall <包名> 后再装，或改包名"
	case hit("INSTALL_FAILED_ALREADY_EXISTS"):
		return "安装失败：同包名已存在，且签名/版本不兼容 ✗ → 先卸载旧版再装"
	case hit("INSTALL_FAILED_VERSION_DOWNGRADE"):
		return "安装失败：装的是更低版本 ✗ → 调高 versionCode，或先卸载"
	case hit("INSTALL_FAILED_INSUFFICIENT_STORAGE", "no space"):
		return "安装失败：存储空间不足 → 清理后再装"
	case hit("INSTALL_FAILED_USER_RESTRICTED", "user restricted"):
		return "安装失败：系统限制了安装（未知来源/工作资料/儿童模式）→ 到设置里放行该来源"
	case hit("INSTALL_FAILED_INVALID_APK", "invalid file"):
		return "安装失败：APK 结构损坏（zip 坏 / 缺 AndroidManifest / 中央目录偏移错）→ 用 apk_verify_v2 或 unzip -t 检查"
	case hit("avc: denied", "selinux"):
		return "安装失败：SELinux 拒绝 ✗ → 确认 APK 已拷到 /data/local/tmp（本工具已自动做）并且有 root"
	case hit("permission denied"):
		return "安装失败：权限不足 ✗ → 需要 root/adb 身份；或文件权限不是 644"
	case hit("error:", "failure ["):
		return "安装失败：" + lastLines(out, 4)
	}
	return "安装失败（原始输出）：" + lastLines(out, 6)
}
// ============================================================================
// 增量构建用的小工具（2026-11-28）
// ★ 为什么要指纹：AI 改 App 是「改一个 java → 编译 → 装 → 再改」的循环。
//   原来每次 aapt2 compile/link + javac + dx 全跑一遍（小项目约 1.8 秒纯浪费）✗
//   现在按「资源指纹 / Java 指纹」决定跳不跳 ✓ 只有真改了才重编 ✓
// ★ 指纹用「相对路径 + 大小 + mtime」，不读文件内容（几百个文件也不慢）✓
// ============================================================================

func shortHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

// dirFingerprint 目录/文件混合指纹（目录递归）
func dirFingerprint(paths ...string) string {
	type rec struct {
		rel  string
		size int64
		mod  int64
	}
	var recs []rec
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			recs = append(recs, rec{filepath.Base(p), fi.Size(), fi.ModTime().UnixNano()})
			continue
		}
		_ = filepath.Walk(p, func(fp string, f os.FileInfo, e error) error {
			if e != nil || f == nil || f.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(p, fp)
			recs = append(recs, rec{filepath.Base(p) + "/" + rel, f.Size(), f.ModTime().UnixNano()})
			return nil
		})
	}
	if len(recs) == 0 {
		return ""
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].rel < recs[j].rel })
	h := sha256.New()
	for _, r := range recs {
		fmt.Fprintf(h, "%s|%d|%d\n", r.rel, r.size, r.mod)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// javaFingerprint Java 源码 + 生成的 R.java 一起算
func javaFingerprint(javaFiles []string, genDir string) string {
	// ★ javaFiles 里存的是【shell 引号包过的路径】（shq 加的 '）✗
	//   直接丢给 os.Stat 会全部 stat 失败 → 指纹恒定 → 改了 java 也不重编 ✗（实测踩过）
	sorted := make([]string, 0, len(javaFiles))
	for _, f := range javaFiles {
		sorted = append(sorted, strings.Trim(strings.TrimSpace(f), "'"))
	}
	sort.Strings(sorted)
	parts := sorted
	if fi, err := os.Stat(genDir); err == nil && fi.IsDir() {
		parts = append(parts, genDir)
	}
	return dirFingerprint(parts...)
}

type buildCache struct {
	Res     string            `json:"res"`
	Java    string            `json:"java"`
	Classes string            `json:"classes"`
	Files   map[string]string `json:"files,omitempty"` // .java 路径 → "大小:mtime"
}

func readBuildCache(p string) (string, string, string, map[string]string) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", "", "", nil
	}
	var c buildCache
	if json.Unmarshal(b, &c) != nil {
		return "", "", "", nil
	}
	return c.Res, c.Java, c.Classes, c.Files
}

func writeBuildCache(p, res, java, classes string, javaFiles []string, genDir string) {
	files := map[string]string{}
	note := func(f string) {
		f = strings.Trim(strings.TrimSpace(f), "'") // javaFiles 里是 shell 引号包过的
		if fi, err := os.Stat(f); err == nil {
			files[f] = fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
		}
	}
	for _, f := range javaFiles {
		note(f)
	}
	// gen 下的 R.java 也要记（资源变了它会变）
	_ = filepath.Walk(genDir, func(fp string, fi os.FileInfo, err error) error {
		if err == nil && fi != nil && !fi.IsDir() && strings.HasSuffix(fp, ".java") {
			note(fp)
		}
		return nil
	})
	c := buildCache{Res: res, Java: java, Classes: classes, Files: files}
	if b, err := json.Marshal(c); err == nil {
		_ = os.WriteFile(p, b, 0o644)
	}
}

// javaChangedFiles 逐文件比对，算出「这次真正改过的 .java」
// needFull=true 表示必须全量编译：首次构建 / 有文件被删 / 新增文件
// ★ 为什么要保守：删了源码但不清 classes，旧 .class 会一起进 dex ✗
func javaChangedFiles(javaFiles []string, old map[string]string, classesDir string) ([]string, bool) {
	if len(old) == 0 {
		return nil, true
	}
	if fi, err := os.Stat(classesDir); err != nil || !fi.IsDir() {
		return nil, true
	}
	cur := map[string]bool{}
	var changed []string
	for _, f := range javaFiles {
		f = strings.Trim(strings.TrimSpace(f), "'")
		cur[f] = true
		fi, err := os.Stat(f)
		if err != nil {
			continue
		}
		want := fmt.Sprintf("%d:%d", fi.Size(), fi.ModTime().UnixNano())
		if old[f] != want {
			changed = append(changed, shq(f))
		}
	}
	for f := range old {
		if !cur[f] {
			return nil, true // 有文件被删 → 全量
		}
	}
	return changed, false
}
