package main

// ============================================================================
// tools_sigcheck.go —— ★ 签名校验定位（2026-10-11 新增）
// ------------------------------------------------------------
// 解决什么问题：
//   改包 / 重打包后 App 闪退 ✗ 十有八九是**App 自己校验了签名** ✗
//   你会看到「签名不一致 → 主动退出 / 弹盗版提示 / 关键功能禁用」
//   可是**校验代码在哪**？靠翻 smali 找是灾难 ✗
//
// 本工具的做法：
//   1) 解析 APK 里【全部】dex（不是只取第一个 ✗ 多 dex 应用只取第一个会漏 ✓）
//   2) 在字符串池里按【强/弱特征】找出与签名相关的字符串
//        强：signatures:[Landroid/content/pm/Signature;  GET_SIGNATURES
//            GET_SIGNING_CERTIFICATES  checkSignature  SigningInfo 等
//        弱：getPackageInfo  PackageManager  getInstalledPackages 等
//   3) 逐类逐方法扫指令流，记录「哪个方法引用了这些字符串 / 调用了这些方法」
//   4) 打分排序：
//        · 引用强特征 每条 +10，弱特征 +3
//        · 方法名/类名像校验（check/verify/sign/guard/security/protect）+5
//        · 同时引用了签名特征【并且】调用了 equals / hashCode / toCharsString
//          → 这是【在做比对】✓ 额外 +8（比单独引用可疑得多 ✓）
//   5) 输出可执行的定位结果：类名 + 方法名（smali 里就是 .method 那一行 ✓）
//
// 用法：
//   sig_check_locate(path="/sdcard/改过的.apk")
//   sig_check_locate(path="x.apk", topN=30, out="/sdcard/sigcheck.txt")
// ============================================================================

import (
	"archive/zip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ★★ 特征分四类，因为它们在 DEX 里的"引用方式"完全不同 ✗
//   早期版本只找 const-string → 连自己造的样本都检不出来 ✓（见 dex_insn.go 的说明）
//     · 类型   → 走 const-class / check-cast / new-instance / instance-of 的【类型索引】
//     · 字段   → 走 sget / iget 等的【字段索引】（GET_SIGNATURES 就在这一类 ✓）
//     · 方法   → 走 invoke-* 的【方法索引】（toCharsString 在这一类 ✓）
//     · 字符串 → 才是 const-string ✓

// 强特征 · 类型
var sigStrongTypeKeys = []string{
	"Landroid/content/pm/Signature;",
	"Landroid/content/pm/SigningInfo;",
}

// 强特征 · 字段（签名相关字段的完整引用）
var sigStrongFieldKeys = []string{
	"Landroid/content/pm/PackageInfo;->signatures",
	"Landroid/content/pm/PackageManager;->GET_SIGNATURES",
	"Landroid/content/pm/PackageManager;->GET_SIGNING_CERTIFICATES",
	"Landroid/content/pm/PackageInfo;->signingInfo",
}

// 强特征 · 方法名（这些方法名基本只出现在验签逻辑里）
var sigStrongMethodKeys = []string{
	"toCharsString",           // Signature.toCharsString —— 取签名的十六进制串 ✓
	"getApkContentsSigners",
	"getSigningCertificateHistory",
	"checkSignature",
	"getPackageArchiveInfo",
}

// 强特征 · 字符串常量
var sigStrongStrKeys = []string{
	"GET_SIGNATURES",
	"GET_SIGNING_CERTIFICATES",
	"apkContentsSigners",
	"signingCertificateHistory",
}

// 弱特征：几乎每个 App 都调，只用于加分 ✓ 绝不能作为报告依据 ✗
var sigWeakStrKeys = []string{
	"getPackageInfo",
	"getInstalledPackages",
	"PackageManager",
	"publicKey",
}

// 名字可疑的方法/类：校验逻辑常常就这么命名
var sigSuspiciousNames = []string{
	"check", "verify", "sign", "signature", "valid", "guard",
	"security", "protect", "safe", "integrity", "tamper", "license",
	"auth", "crack", "hack", "debug", "root", "emulator",
}

// 全部小写化（只算一次 ✓ 早期版本写在内层循环里 → 1250 万次多余分配 ✗）
var (
	sigStrongTypeLower   = lowerAllStrings(sigStrongTypeKeys)
	sigStrongFieldLower  = lowerAllStrings(sigStrongFieldKeys)
	sigStrongMethodLower = lowerAllStrings(sigStrongMethodKeys)
	sigStrongStrLower    = lowerAllStrings(sigStrongStrKeys)
	sigWeakStrLower      = lowerAllStrings(sigWeakStrKeys)
)

func lowerAllStrings(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

// containsAny 小写文本是否命中任一关键词
func containsAny(lower string, keys []string) bool {
	for _, k := range keys {
		if strings.Contains(lower, k) {
			return true
		}
	}
	return false
}

type sigHit struct {
	dexIdx  int
	cls     string
	method  string
	score   int
	strong  []string
	weak    []string
	compare bool
}

func init() {
	reg(&Tool{
		Name:        "sig_check_locate",
		Description: "★★ 签名校验定位：改包后闪退的元凶往往就是它 ✓ 扫全部 dex，按可疑度列出所有「读取/比对签名」的方法 ✓ 直接给出要改的 smali 位置 ✓",
		InputSchema: obj(
			prop("path", "APK 或 DEX 文件路径", true),
			prop("topN", "最多返回多少个可疑方法（默认 20 ✓）", false),
			prop("out", "把完整结果写到文件（可选 ✓ 结果多时不刷屏 ✓）", false),
		),
		Handler: toolSigCheckLocate,
	})
}

func toolSigCheckLocate(args Args) (string, bool) {
	path := strings.TrimSpace(argString(args, "path"))
	topN := siteInt(args, "topN", 20)
	outFile := strings.TrimSpace(argString(args, "out"))
	if topN <= 0 || topN > 200 {
		topN = 20
	}
	if path == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 path ✓"}), true
	}

	// ---- 1) 取出全部 dex ----
	type dexUnit struct {
		name string
		data []byte
	}
	units := []dexUnit{}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".apk") || strings.HasSuffix(lower, ".zip") {
		zr, err := zip.OpenReader(path)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "打开 APK 失败：" + err.Error()}), true
		}
		defer zr.Close()
		for _, f := range zr.File {
			n := strings.ToLower(f.Name)
			if !strings.HasSuffix(n, ".dex") {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			b, err := io.ReadAll(rc)
			rc.Close()
			if err != nil || len(b) < 0x70 {
				continue
			}
			units = append(units, dexUnit{name: f.Name, data: b})
		}
	} else {
		b, err := os.ReadFile(path)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
		}
		units = append(units, dexUnit{name: path, data: b})
	}
	if len(units) == 0 {
		return jsonString(map[string]any{"ok": false, "error": "没找到任何 dex（APK 里 classes*.dex ✓ 或直接给 dex 文件 ✓）"}), true
	}

	all := []sigHit{}

	for di, u := range units {
		h, err := dexParse(u.data)
		if err != nil {
			continue
		}
		data := u.data

		// ---- 2) 按四类分别建立"命中索引表" ----
		// 为什么分四类：DEX 里类型/字段/方法/字符串是四张独立的表，
		// 引用方式也完全不同 ✗ 只建字符串表会漏掉绝大多数真校验 ✓（早期版本就栽在这 ✓）

		// 2a) 字符串常量（走 const-string ✓）
		strongStrIdx := map[uint32]string{}
		weakStrIdx := map[uint32]string{}
		for i := uint32(0); i < uint32(len(h.stringOff)); i++ {
			if int(i) >= len(h.stringOff) || int(h.stringOff[i]) >= len(data) {
				continue
			}
			s := h.str(i)
			if s == "" || s == "?" {
				continue
			}
			ls := strings.ToLower(s)
			if containsAny(ls, sigStrongStrLower) {
				strongStrIdx[i] = s
			} else if containsAny(ls, sigWeakStrLower) {
				weakStrIdx[i] = s
			}
		}

		// 2b) 类型（走 const-class / check-cast / new-instance / instance-of ✓）
		strongTypeIdx := map[uint32]string{}
		for ti := range h.typeStrIdx {
			n := h.typeName(uint16(ti))
			if n == "" || n == "?" {
				continue
			}
			if containsAny(strings.ToLower(n), sigStrongTypeLower) {
				strongTypeIdx[uint32(ti)] = n
			}
		}

		// 2c) 字段（走 sget/iget 等 ✓ GET_SIGNATURES 就在这一类 ✓）
		strongFieldIdx := map[uint32]string{}
		for fi := range h.fieldName {
			n := h.safeFieldName(fi)
			if n == "" || n == "?" {
				continue
			}
			full := h.typeName(h.safeFieldClass(fi)) + "->" + n
			if containsAny(strings.ToLower(full), sigStrongFieldLower) {
				strongFieldIdx[uint32(fi)] = full
			}
		}

		// 2d) 方法（走 invoke-* ✓ toCharsString 在这一类 ✓）
		strongMethodIdx := map[uint32]string{}
		interestingCalls := map[uint32]bool{}
		for mi := range h.methodName {
			n := h.safeMethodName(mi)
			if n == "" || n == "?" {
				continue
			}
			ln := strings.ToLower(n)
			if containsAny(ln, sigStrongMethodLower) {
				strongMethodIdx[uint32(mi)] = h.methodFull(mi)
			}
			// 预计算"在做比对"的目标（equals/hashCode/compareTo）✓ 循环里只查表 ✓
			switch n {
			case "equals", "hashCode", "compareTo":
				interestingCalls[uint32(mi)] = true
			}
		}

		if len(strongStrIdx)+len(strongTypeIdx)+len(strongFieldIdx)+len(strongMethodIdx) == 0 {
			continue
		}

		// ---- 3) 逐类逐方法扫指令流 ----
		for ci := range h.classIdx {
			classOff := h.safeClassData(ci)
			if classOff == 0 || int(classOff) >= len(data) {
				continue
			}
			className := h.typeName(h.safeClassIdx(ci))
			p := int(classOff)
			safeUleb := func() (uint32, bool) {
				if p >= len(data) {
					return 0, false
				}
				v, n := arscUleb(data, p)
				if n <= 0 {
					return 0, false
				}
				p += n
				return v, true
			}
			staticN, ok1 := safeUleb()
			instanceN, ok2 := safeUleb()
			directN, ok3 := safeUleb()
			virtualN, ok4 := safeUleb()
			if !ok1 || !ok2 || !ok3 || !ok4 {
				continue
			}
			// ★ 兜底：成员数明显不合理说明解析已错位，直接跳过 ✗
			// （错位会让下面按天文数字循环 → 看起来像"卡死"，实则是死循环 ✓ 实测踩过 ✓）
			totalMembers := int(staticN) + int(instanceN) + int(directN) + int(virtualN)
			if totalMembers > 200000 {
				continue
			}
			// 跳过字段：encoded_field = field_idx_diff(uleb) + access_flags(uleb) =【2 个】uleb ✓
			// ★ 这里最容易错：字段是 2 个，方法是 3 个 ✗
			//   多读一个会把方法表整体错位 → 后面解析出天文数字 → 空转到超时 ✓（实测踩过 ✓）
			for k := 0; k < int(staticN)+int(instanceN) && p < len(data); k++ {
				if _, ok := safeUleb(); !ok {
					break
				}
				if _, ok := safeUleb(); !ok {
					break
				}
			}
			// 扫方法：encoded_method = method_idx_diff + access_flags + code_off =【3 个】uleb ✓
			// ★★ method_idx_diff 是【差值】不是绝对索引 ✗，且 direct/virtual 是两条独立差值链 ✓
			//   实测（classes2.dex，9085 个类）：当绝对索引用时虚方法只有 20.0% 的类名对得上 ✗
			//   改成差值累加后 100% ✓（不修的话结果里"类"和"方法"完全对不上 ✓）
			methodIdx := uint32(0)
			for k := 0; k < int(directN)+int(virtualN) && p < len(data); k++ {
				if k == int(directN) {
					methodIdx = 0 // 进入 virtual_methods，差值链重新开始 ✓
				}
				diff, ok := safeUleb()
				if !ok {
					break
				}
				methodIdx += diff
				if _, ok := safeUleb(); !ok { // accessFlags
					break
				}
				codeOff, ok := safeUleb()
				if !ok {
					break
				}
				if codeOff == 0 || int(codeOff)+16 > len(data) {
					continue
				}
				insnsSize := binary.LittleEndian.Uint32(data[int(codeOff)+12 : int(codeOff)+16])
				insnStart := int(codeOff) + 16
				insnEnd := insnStart + int(insnsSize)*2
				if insnEnd > len(data) {
					insnEnd = len(data)
				}

				var hitStrong, hitWeak []string
				callEquals := false
				seenHit := map[string]bool{}

				// ★★ 用正确的长度表遍历（dex_insn.go）✗ 不能按固定步长走 ✗
				//   早期版本 "invoke 就 +3 字节 / iget 就 +2 字节"，而它们实际是 6 / 4 字节 ✗
				//   结果走错位 → 严重漏检（连自己造的样本都检不出来 ✓）
				dexWalkInsns(data, insnStart, insnEnd, func(off int, op byte) {
					switch {
					case op == 0x1A: // const-string：u16 索引在 +2 ✓（不是 uleb ✗）
						if off+4 <= insnEnd {
							idx := uint32(binary.LittleEndian.Uint16(data[off+2:]))
							if s, okK := strongStrIdx[idx]; okK {
								if !seenHit["s"+s] {
									seenHit["s"+s] = true
									hitStrong = append(hitStrong, "字符串:"+s)
								}
							} else if s, okW := weakStrIdx[idx]; okW {
								if !seenHit["w"+s] {
									seenHit["w"+s] = true
									hitWeak = append(hitWeak, "字符串:"+s)
								}
							}
						}
					case op == 0x1B: // const-string/jumbo：u32 索引在 +2 ✓
						if off+6 <= insnEnd {
							idx := binary.LittleEndian.Uint32(data[off+2:])
							if s, okK := strongStrIdx[idx]; okK {
								if !seenHit["s"+s] {
									seenHit["s"+s] = true
									hitStrong = append(hitStrong, "字符串:"+s)
								}
							}
						}
					case op == 0x1C || op == 0x1F || op == 0x20 || op == 0x22 || op == 0x23 ||
						op == 0x24 || op == 0x25:
						// const-class / check-cast / instance-of / new-instance / new-array
						// → 类型引用（索引在 +2 ✓）
						if off+4 <= insnEnd {
							ti := uint32(binary.LittleEndian.Uint16(data[off+2:]))
							if n, okK := strongTypeIdx[ti]; okK {
								if !seenHit["t"+n] {
									seenHit["t"+n] = true
									hitStrong = append(hitStrong, "类型:"+n)
								}
							}
						}
					case op >= 0x52 && op <= 0x6D:
						// iget/iput/sget/sput → 字段引用 ✓（索引在 +2 ✓）
						if off+4 <= insnEnd {
							fi := uint32(binary.LittleEndian.Uint16(data[off+2:]))
							if n, okK := strongFieldIdx[fi]; okK {
								if !seenHit["f"+n] {
									seenHit["f"+n] = true
									hitStrong = append(hitStrong, "字段:"+n)
								}
							}
						}
					case op >= 0x6E && op <= 0x72, op >= 0x74 && op <= 0x78, op == 0xFC, op == 0xFD:
						// invoke-* / invoke-*/range / invoke-custom → 方法引用（索引在 +2 ✓）
						if off+4 <= insnEnd {
							miIdx := uint32(binary.LittleEndian.Uint16(data[off+2:]))
							if n, okK := strongMethodIdx[miIdx]; okK {
								if !seenHit["m"+n] {
									seenHit["m"+n] = true
									hitStrong = append(hitStrong, "方法:"+n)
								}
							}
							if interestingCalls[miIdx] {
								callEquals = true
							}
						}
					}
				})

				// ★ 只有命中「签名专有特征」才报告 ✓
				//   弱特征（getPackageInfo / PackageManager 等）几乎每个 App 都调，
				//   拿它们当依据会让结果满屏都是、等于没结果 ✗ → 只用于加分 ✓
				if len(hitStrong) == 0 {
					continue
				}
				mn := h.methodFull(methodIdx)
				score := len(hitStrong)*10 + len(hitWeak)*3
				low := strings.ToLower(mn) + strings.ToLower(className)
				for _, s := range sigSuspiciousNames {
					if strings.Contains(low, s) {
						score += 5
						break
					}
				}
				if callEquals && len(hitStrong) > 0 {
					score += 8 // 引用了签名且在做比对 → 最可疑 ✓
				}
				all = append(all, sigHit{
					dexIdx: di, cls: className, method: mn, score: score,
					strong: dedupStr(hitStrong), weak: dedupStr(hitWeak), compare: callEquals,
				})
			}
		}
	}

	if len(all) == 0 {
		return jsonString(map[string]any{
			"ok":   false,
			"提示": "没找到明显的签名校验点。可能：① 校验在 so 里（用 so_info / so_search 搜 \"signature\" 字符串 ✓）② 校验用加固壳自己做的（先 unpack_dex 脱壳再对本结果重跑 ✓）③ 这个 App 确实没做自校验 ✓",
		}), true
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].score != all[j].score {
			return all[i].score > all[j].score
		}
		return all[i].method < all[j].method
	})

	n := topN
	if len(all) < n {
		n = len(all)
	}
	list := make([]map[string]any, 0, n)
	for i := 0; i < n; i++ {
		hit := all[i]
		item := map[string]any{
			"可疑度": hit.score,
			"类":   hit.cls,
			"方法":  hit.method,
			"dex": fmt.Sprintf("#%d", hit.dexIdx+1),
		}
		if len(hit.strong) > 0 {
			item["签名特征"] = hit.strong
		}
		if len(hit.weak) > 0 {
			item["弱特征"] = hit.weak
		}
		if hit.compare {
			item["在做比对"] = true
		}
		list = append(list, item)
	}

	res := map[string]any{
		"ok":     true,
		"文件":     path,
		"dex 数":  len(units),
		"可疑方法数": len(all),
		"最可疑的":   list,
		"怎么改":   "第 1 名基本就是它 ✓ 用 apktool_decode 解开 → 找到对应 smali 的 .method → 把方法体改成「直接返回成功」或删掉调用点 → smali_build_apk 回编 ✓；改完如果还闪退，把第 2、第 3 名也一起处理 ✓",
		"注意":    "有些 App 会在 Application.attachBaseContext 或静态代码块里校验（那种方法名可能看不出特征 ✓ 所以这里按「引用签名特征 + 在做比对」打分，而不是只看名字 ✓）",
	}
	if outFile != "" {
		var sb strings.Builder
		sb.WriteString("# 签名校验定位结果\n")
		sb.WriteString(fmt.Sprintf("文件: %s   dex 数: %d   可疑方法: %d\n\n", path, len(units), len(all)))
		for i, h := range all {
			sb.WriteString(fmt.Sprintf("%2d. [%d] %s\n    方法: %s\n", i+1, h.score, h.cls, h.method))
			if len(h.strong) > 0 {
				sb.WriteString(fmt.Sprintf("    签名特征: %s\n", strings.Join(h.strong, " | ")))
			}
			if len(h.weak) > 0 {
				sb.WriteString(fmt.Sprintf("    弱特征  : %s\n", strings.Join(h.weak, " | ")))
			}
			if h.compare {
				sb.WriteString("    ★ 该方法在做比对（equals/hashCode）\n")
			}
			sb.WriteString("\n")
		}
		if err := os.WriteFile(outFile, []byte(sb.String()), 0o644); err == nil {
			res["完整结果"] = outFile
		}
	}
	return jsonString(res), false
}

func dedupStr(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= 12 {
			break
		}
	}
	return out
}
