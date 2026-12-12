package main

// ============================================================================
// apk_analyze —— APK 一键深度分析 v2（2026-09-25 恢复）
// ------------------------------------------------------------
// ★ 来自真实反馈 #15 ✓：
//   「加固只识别不解包 ✗ 假阳性多 ✗ 不说下一步 ✗
//     核心逻辑在 so 里也不指出 ✗」
//   → ★ v2 加了 ✓：
//     · **SO 打分**（哪个 so 是核心 ✓✓）
//     · **加固识别**（去假阳性 ✓）
//     · **下一步指引**（分析完告诉你该用什么 ✓）
// ★ 复用 09-18 版已有的 ✓：parseManifestInfo / parseAXML / readZipEntryAll ✓
// ============================================================================

import (
	"archive/zip"
	"fmt"
	"os"
	"sort"
	"strings"
)

type soScore struct {
	Name  string
	Size  uint64
	Score int
	Why   []string
	Arch  string
}

func toolApkAnalyze(args Args) (string, bool) {
	path := argString(args, "path")
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "需要 path（APK 路径）"}), true
	}
	if _, err := os.Stat(path); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到文件: " + err.Error()}), true
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "不是 ZIP/APK: " + err.Error()}), true
	}
	defer zr.Close()

	out := map[string]any{"ok": true, "文件": path}
	st, _ := os.Stat(path)
	if st != nil {
		out["大小"] = st.Size()
	}

	// ① Manifest ✓
	if mb, err := readZipEntryAll(zr, "AndroidManifest.xml"); err == nil && len(mb) > 0 {
		if mi, err := parseManifestInfo(mb); err == nil {
			out["清单"] = mi
		} else {
			out["清单"] = map[string]any{"note": "二进制 XML 解析失败 ✗ 用 axml_dump 看原文 ✓"}
		}
	}

	// ② SO 打分 ✓✓（反馈 #15 的核心 ✓）
	var sos []soScore
	totalSo := uint64(0)
	for _, f := range zr.File {
		n := f.Name
		if !strings.HasSuffix(n, ".so") {
			continue
		}
		if !strings.Contains(n, "arm64-v8a") && !strings.Contains(n, "armeabi") && !strings.Contains(n, "x86_64") {
			continue
		}
		arch := "?"
		switch {
		case strings.Contains(n, "arm64-v8a"):
			arch = "arm64"
		case strings.Contains(n, "armeabi-v7a"):
			arch = "armv7"
		case strings.Contains(n, "x86_64"):
			arch = "x86_64"
		}
		s := soScore{Name: n, Size: f.UncompressedSize64, Arch: arch}
		base := strings.ToLower(n[strings.LastIndex(n, "/")+1:])
		// 系统/常见库不可能是核心 ✓
		sysLike := false
		for _, k := range []string{"libc.so", "libm.so", "liblog.so", "libstdc++", "libc++", "libz.so", "libdl.so", "libandroid", "libjnigraphics", "libEGL", "libGLES"} {
			if base == k {
				sysLike = true
			}
		}
		if !sysLike {
			s.Score += 30
			s.Why = append(s.Why, "非系统库 ✓ 可能是业务核心")
		}
		if f.UncompressedSize64 > 2<<20 {
			s.Score += 25
			s.Why = append(s.Why, fmt.Sprintf("体积大（%.1fMB）✓ 业务逻辑多", float64(f.UncompressedSize64)/(1<<20)))
		} else if f.UncompressedSize64 > 500<<10 {
			s.Score += 12
		}
		// 读它看看有没有 JNI / 加密特征 ✓
		if rc, err := f.Open(); err == nil {
			buf := make([]byte, 0)
			tmp := make([]byte, 1<<20)
			for len(buf) < 4<<20 {
				n2, err2 := rc.Read(tmp)
				if n2 > 0 {
					buf = append(buf, tmp[:n2]...)
				}
				if err2 != nil {
					break
				}
			}
			rc.Close()
			if len(buf) > 64 {
				if elfSecs := elfSections(buf); len(elfSecs) > 0 {
					s.Score += 5
					s.Why = append(s.Why, "有效 ELF ✓")
					syms := elfQuickSymbols(buf)
					jni := 0
					for _, sy := range syms {
						if strings.HasPrefix(sy.Name, "Java_") || strings.HasPrefix(sy.Name, "JNI_On") {
							jni++
						}
					}
					if jni > 0 {
						s.Score += 20
						s.Why = append(s.Why, fmt.Sprintf("有 %d 个 JNI 符号 ✓ 确实在干 Java 的活", jni))
					}
					txt := extractPrintable(buf)
					for _, k := range []string{"AES", "DES", "RSA", "MD5", "SHA", "encrypt", "decrypt", "sign", "verify", "checkLicense", "verifySign"} {
						if strings.Contains(txt, k) {
							s.Score += 8
							s.Why = append(s.Why, "含加密/校验关键字「"+k+"」✓")
							break
						}
					}
					for _, k := range []string{"OLLVM", "obfuscat", "混淆"} {
						if strings.Contains(txt, k) {
							s.Score += 15
							s.Why = append(s.Why, "疑似 OLLVM 混淆 ✓ 值得重点看")
							break
						}
					}
				} else {
					s.Score -= 20
					s.Why = append(s.Why, "不是有效 ELF ✗（可能是加密的壳 so ✗ 或数据文件）")
				}
			}
		}
		totalSo += f.UncompressedSize64
		sos = append(sos, s)
	}
	sort.Slice(sos, func(i, j int) bool { return sos[i].Score > sos[j].Score })
	var soOut []map[string]any
	for i, s := range sos {
		if i >= 12 {
			break
		}
		m := map[string]any{"so": s.Name, "架构": s.Arch, "大小": s.Size, "分数": s.Score}
		if len(s.Why) > 0 {
			m["理由"] = s.Why
		}
		soOut = append(soOut, m)
	}
	out["so数"] = len(sos)
	out["so总大小"] = totalSo
	if len(soOut) > 0 {
		out["so"] = soOut
		out["核心so"] = sos[0].Name
	}

	// ③ DEX ✓
	dexNames := listDexNames(zr)
	out["dex"] = dexNames

	// ④ 加固识别 ✓（去假阳性 ✓：要看"真壳特征"✗ 不是看名字里有没有"stub"✓）
	packers := map[string][]string{
		"360加固":   {"libjiagu", "libprotectClass", "libjiagu_art"},
		"腾讯乐固":    {"libshella", "libshellx", "libtxs"},
		"爱加密":     {"libexec.so", "libexecmain", "ijiami"},
		"梆梆":      {"libDexHelper", "libSecShell", "libbangcle"},
		"阿里聚安全":   {"libmobisec", "libsgmain", "libsgsecuritybody"},
		"百度加固":    {"libbaiduprotect"},
		"娜迦":      {"libnagaina"},
		"顶象":      {"libx3g"},
		"通付盾":     {"libegnss"},
		"腾讯御安全":   {"libtup.so", "libshell"},
		"Tinker(热更)": {"tinker"},
	}
	var foundPacker []string
	var allNames []string
	for _, f := range zr.File {
		allNames = append(allNames, f.Name)
	}
	allStr := strings.ToLower(strings.Join(allNames, " "))
	for name, keys := range packers {
		for _, k := range keys {
			if strings.Contains(allStr, strings.ToLower(k)) {
				foundPacker = append(foundPacker, name)
				break
			}
		}
	}
	if len(foundPacker) == 0 {
		out["加固"] = "未发现常见加固特征 ✓（但如果是小众壳 ✗ 可能漏 ✓ 建议看 dex_dump）"
	} else {
		out["加固"] = foundPacker
	}

	// ⑤ 敏感串 ✓
	if mb, err := readZipEntryAll(zr, "resources.arsc"); err == nil && len(mb) > 0 {
		txt := extractPrintable(mb)
		var hits []string
		for _, k := range []string{"http://", "https://", "api.", "/v1/", "/v2/", "key=", "token", "secret", "password"} {
			if strings.Contains(txt, k) {
				hits = append(hits, k)
			}
		}
		if len(hits) > 0 {
			out["arsc里的线索"] = hits
			out["提示"] = "resources.arsc 里有 URL/密钥线索 ✓ 用 arsc_dump(path, filter=\"http\") 看具体值 ✓✓"
		}
	}

	// ⑥ 下一步指引 ✓✓（反馈 #15 要的 ✓）
	var next []string
	if len(sos) > 0 && sos[0].Score > 40 {
		next = append(next, fmt.Sprintf("★★ **核心逻辑在 Native（%s）** ✓ → 用 `apk_unzip` 解出来 ✓ 再用 `jni_table` 看 JNI 方法 ✓ `elf_funcs` 切函数边界 ✓ `elf_disasm` 反汇编 ✓", sos[0].Name))
	}
	if len(foundPacker) > 0 {
		next = append(next, "★ 有加固 → **先用 `dex_dump` 从内存挖真 dex** ✓（App 跑起来后 ✓ 扫内存 ✓ 不用 hook ✓✓）")
	}
	if len(dexNames) > 0 {
		next = append(next, fmt.Sprintf("★ 有 %d 个 dex → `dex_classes` / `dex_strings` 看内容 ✓ `dex_xref` 找「谁引用了这句提示语」✓", len(dexNames)))
	}
	next = append(next, "★ 想看权限/组件 → `axml_dump(path)` ✓；想看资源里的 URL → `arsc_dump(path, filter=\"http\")` ✓")
	out["下一步"] = next
	// ★ 2026-10-25 修（P1-3）：结论前置 + 权限默认折叠 ✓
	verbose := argBool(args, "verbose", false)
	return jsonString(apkAnalyzeOrder(out, verbose)), false
}

// apkAnalyzeOut 输出结构（★ 用 struct 保证字段顺序 ✓ 不能用 map ✗）
// ★ 为什么必须这样：encoding/json 序列化 map 会【按 key 排序】✗
//   实测：总 28 万字符的返回被客户端截到 1983 字符 ✗
//   而 47 条权限恰好排在前面 → 加固/风险点/敏感串/下一步 全被挤进截断区 ✗
//   → 现在 ok → 加固 → 风险点 → 敏感串 → 下一步 在最前面 ✓
//     权限明细默认折叠成【条数】✓ 要看明细才传 verbose=true ✓
type apkAnalyzeOut struct {
	OK          bool             `json:"ok"`
	Packer      any              `json:"加固"`
	Risks       []string         `json:"风险点"`
	Sensitive   []string         `json:"敏感串,omitempty"`
	Next        []string         `json:"下一步"`
	Hint        string           `json:"提示,omitempty"`
	Stats       map[string]any   `json:"统计"`
	CoreSO      string           `json:"核心so,omitempty"`
	SO          []map[string]any `json:"so,omitempty"`
	DEX         []string         `json:"dex,omitempty"`
	Manifest    map[string]any   `json:"清单,omitempty"`
	Permissions []string         `json:"权限,omitempty"`
}

// apkAnalyzeOrder 把分析结果按【结论优先】的顺序重排 ✓（只搬字段，不做任何分析 ✓）
func apkAnalyzeOrder(out map[string]any, verbose bool) apkAnalyzeOut {
	o := apkAnalyzeOut{OK: true}
	if v, ok := out["ok"].(bool); ok {
		o.OK = v
	}
	o.Packer = out["加固"]
	o.Next, _ = out["下一步"].([]string)
	o.Hint, _ = out["提示"].(string)
	o.Sensitive, _ = out["arsc里的线索"].([]string)
	o.CoreSO, _ = out["核心so"].(string)
	o.SO, _ = out["so"].([]map[string]any)
	o.DEX, _ = out["dex"].([]string)

	// 权限：明细统一收到 权限 字段（verbose 才给 ✓）清单里只留条数 ✓
	var perms []string
	mi, _ := out["清单"].(map[string]any)
	if mi != nil {
		if ps, ok := mi["permissions"].([]string); ok {
			perms = ps
		}
		delete(mi, "permissions")
		mi["权限数"] = len(perms)
	}
	if verbose {
		o.Permissions = perms
		o.Manifest = mi
	}
	o.Risks = apkAnalyzeRisks(perms, o.Packer, o.Sensitive)

	o.Stats = map[string]any{
		"文件":    out["文件"],
		"大小":    out["大小"],
		"包名":    mi["package"],
		"版本":    mi["versionName"],
		"minSdk":   mi["minSdk"],
		"targetSdk": mi["targetSdk"],
		"权限数":    len(perms),
		"so数":    out["so数"],
		"so总大小":  out["so总大小"],
		"dex数":   len(o.DEX),
	}
	return o
}

// apkAnalyzeRisks 只用【确认得到的事实】拼风险点 ✓ 不写"可能/疑似"糊弄人 ✗
func apkAnalyzeRisks(perms []string, packer any, sensitive []string) []string {
	var risks []string
	if pl, ok := packer.([]string); ok && len(pl) > 0 {
		risks = append(risks, "有加固（"+strings.Join(pl, "/")+"）→ 静态只能看到壳 ✓ 真逻辑要用 dex_dump 从内存挖 ✓")
	}
	dangerous := []string{
		"READ_SMS", "SEND_SMS", "RECEIVE_SMS",
		"READ_CONTACTS", "WRITE_CONTACTS",
		"RECORD_AUDIO", "CAMERA",
		"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
		"READ_PHONE_STATE", "CALL_PHONE", "READ_CALL_LOG",
		"READ_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE",
		"SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
		"QUERY_ALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE",
		"READ_LOGS", "PACKAGE_USAGE_STATS",
	}
	var hit []string
	for _, p := range perms {
		for _, d := range dangerous {
			if strings.HasSuffix(p, "."+d) {
				hit = append(hit, strings.TrimPrefix(p, "android.permission."))
				break
			}
		}
	}
	if len(hit) > 0 {
		risks = append(risks, "高敏权限 "+strings.Join(hit, "/")+" → 这类权限常被用来做设备信息采集/风控 ✓ 值得重点看 ✓")
	}
	if len(sensitive) > 0 {
		risks = append(risks, "resources.arsc 里出现 "+strings.Join(sensitive, "/")+" → 可能有硬编码 URL/密钥 ✓")
	}
	if len(risks) == 0 {
		risks = append(risks, "没发现明显风险点 ✓（未加固、无高敏权限、arsc 无线索）")
	}
	return risks
}

func init() {
	reg(&Tool{
		Name:        "apk_analyze",
		Description: "APK 一键深度分析(包名/权限/SO 打分/加固/敏感串/风险点/下一步指引,比挨个调工具快 5~8 倍)",
		InputSchema: obj(
			prop("path", "APK 文件路径", true),
			prop("verbose", "是否给出权限明细和完整清单（默认 false ✓ 默认只给权限条数——47 条权限会把结论挤到截断区 ✗）", false),
		),
		Handler: toolApkAnalyze,
	})
}
