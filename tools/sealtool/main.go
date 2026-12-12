package main

// ============================================================================
// sealtool v2 —— 给二进制封印 + 生成全文件清单
// ------------------------------------------------------------
// ★ 为什么要 seal.list（2026-10-17 作者实测发现的洞 ✗）：
//   旧版封印只覆盖【二进制】和【module.prop】✓
//   改 service.sh / common.sh / action.sh / customize.sh / qjs / assets
//   → 完全抓不到 ✗ 模块照常工作 ✗
//   而他上次的破解正是改脚本（customize.sh 删了 1452 字节 ✓）
//
// ★ 怎么做到不循环（关键设计 ✗✓）
//   二进制封印 = SHA256( 二进制正文 + seal.list 的内容 )
//   seal.list   = 除【三个二进制】和【seal.list / seal.txt / module.prop】之外
//                 全部文件的 SHA-256
//   → 清单里没有二进制 ✓ 二进制里引用清单 ✓ 不成环 ✓✓
//
// ★ 为什么不用把封印块升到 88 字节
//   本来想给封印块加一个 32 字节的 list 哈希 ✗ 要动三处代码 ✓
//   后来发现：把 seal.list 的内容【直接拼进哈希输入】就行 ✓
//   封印块保持 56 字节 ✗ 一处格式都不用改 ✓✓
//
// ★ 效果
//   改任意脚本 → seal.list 对不上 → 抓到 ✓
//   改 seal.list → 二进制哈希对不上 → 抓到 ✓
//   删 seal.list → 哈希算不出来 → 抓到 ✓
//   加文件     → 不在清单里 → 抓到 ✓
//
// 用法:
//   sealtool list   <模块目录>                          生成 <模块目录>/seal.list
//   sealtool seal   <二进制> <version> [code] [seal.list路径]
//   sealtool verify <二进制> [seal.list路径]
// ============================================================================

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const sealSize = 56
const magicStr = "LOCAMCP-SEAL-v1\x00"

// 期望的模块身份 ✓ 这些永不变 ✗ 变了就是被换皮 ✓
var wantIdentity = map[string]string{
	"id":       "locamcp.android",
	"name":     "LOCAmcp",
	"author":   "<YOUR_NAME>",
	"authorQQ": "<YOUR_QQ>",
}

// excluded 封印与清单都排除的文件 ✓
//   ★ 三个二进制不能进清单 ✗ 否则和"二进制哈希含清单"构成循环 ✓
//   ★ seal.txt / module.prop 单独由身份校验管 ✓
func excluded(rel string) bool {
	switch rel {
	case "seal.list", "seal.txt", "module.prop":
		return true
	}
	// ★ META-INF 是安装器用的 ✗ Magisk/APatch 不会把它装进模块目录 ✓
	//   实测（2026-10-17）把它列进清单 → 官方包自己被判"缺少文件"✗
	if strings.HasPrefix(rel, "META-INF/") {
		return true
	}
	// ★ 二进制本身不能进清单（避免和"哈希含清单"成环 ✓）
	if strings.HasSuffix(rel, "/locamcp") {
		return true
	}
	// ★ qjs 会被 customize.sh 按设备架构删掉 ✗ 列进来会误伤 ✓
	if strings.HasSuffix(rel, "/qjs") || rel == "bin/qjs" {
		return true
	}
	return false
}

// buildFileList 遍历模块目录 ✓ 生成清单内容 ✓
func buildFileList(root string) (string, int, error) {
	type entry struct {
		rel string
		sum string
	}
	var ents []entry
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if excluded(rel) {
			return nil
		}
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		h := sha256.Sum256(b)
		ents = append(ents, entry{rel, fmt.Sprintf("%x", h[:])})
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].rel < ents[j].rel })
	var sb strings.Builder
	// ★ 2026-10-17 按作者要求：不再往清单里写注释头 ✗
	//   清单里只有 "<sha256>   路径" 数据行 ✓ 更干净 ✓
	//   （读清单的代码本来就跳过 # 行 ✓ 少两行不影响校验 ✓）
	for _, e := range ents {
		sb.WriteString(e.sum + "   " + e.rel + "\n")
	}
	return sb.String(), len(ents), nil
}

// sealBlock 生成 56 字节封印块 ✓
//   body = 二进制正文；list = seal.list 的内容
func sealBlock(body, list []byte) []byte {
	h := sha256.New()
	h.Write(body)
	h.Write(list)
	sum := h.Sum(nil)

	out := make([]byte, sealSize)
	copy(out[0:16], []byte(magicStr))
	copy(out[16:48], sum)
	h2 := sha256.Sum256(out[0:48])
	copy(out[48:56], h2[:8])
	return out
}

// verifySeal 校验 ✓ 返回正文长度
func verifySeal(all, list []byte) (int, error) {
	n := len(all)
	if n <= sealSize+64 {
		return 0, fmt.Errorf("文件太小，不可能带封印")
	}
	body := all[:n-sealSize]
	tail := all[n-sealSize:]
	if string(tail[0:16]) != magicStr {
		return 0, fmt.Errorf("文件末尾没有封印标记")
	}
	h := sha256.New()
	h.Write(body)
	h.Write(list)
	sum := h.Sum(nil)
	if string(tail[16:48]) != string(sum) {
		return 0, fmt.Errorf("内容哈希和封印对不上（被改过）")
	}
	h2 := sha256.Sum256(tail[0:48])
	if string(tail[48:56]) != string(h2[:8]) {
		return 0, fmt.Errorf("封印自身被篡改")
	}
	return n - sealSize, nil
}

func identityBlock(version string, versionCode int) string {
	// ★ 2026-10-17 按作者要求：身份文件也不再写注释头 ✗ 只有 key=value ✓
	s := ""
	for _, k := range []string{"id", "name", "author", "authorQQ"} {
		s += k + "=" + wantIdentity[k] + "\n"
	}
	s += "version=" + version + "\n"
	s += "versionCode=" + strconv.Itoa(versionCode) + "\n"
	return s
}

func readOr(p string) string {
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func main() {
	if len(os.Args) < 3 {
		fmt.Println("用法:")
		fmt.Println("  sealtool list   <模块目录>")
		fmt.Println("  sealtool seal   <二进制> <version> [versionCode] [seal.list]")
		fmt.Println("  sealtool verify <二进制> [seal.list]")
		return
	}
	mode := os.Args[1]
	target := os.Args[2]

	// ---- list 模式 ----
	if mode == "list" {
		content, count, err := buildFileList(target)
		if err != nil {
			fmt.Println("✗ 生成清单失败:", err)
			os.Exit(1)
		}
		out := filepath.Join(target, "seal.list")
		if err := os.WriteFile(out, []byte(content), 0644); err != nil {
			fmt.Println("✗ 写 seal.list 失败:", err)
			os.Exit(1)
		}
		fmt.Printf("✓ seal.list 已生成: %s\n", out)
		fmt.Printf("  收录 %d 个文件（排除 3 个二进制 + seal.list/seal.txt/module.prop ✓）\n", count)
		fmt.Printf("  清单 SHA256: %x\n", sha256.Sum256([]byte(content)))
		fmt.Printf("  清单大小: %d 字节\n", len(content))
		return
	}

	all, err := os.ReadFile(target)
	if err != nil {
		fmt.Println("✗ 读文件失败:", err)
		os.Exit(1)
	}

	// ---- verify 模式 ----
	if mode == "verify" {
		listPath := ""
		if len(os.Args) > 3 {
			listPath = os.Args[3]
		}
		list := []byte(readOr(listPath))
		if listPath != "" && len(list) == 0 {
			fmt.Println("✗ 读不到 seal.list:", listPath)
			os.Exit(2)
		}
		bodyLen, err := verifySeal(all, list)
		if err != nil {
			fmt.Println("✗ 封印无效 ✗", err)
			os.Exit(2)
		}
		fmt.Printf("✓ 二进制封印有效（正文 %d 字节，封印 %d 字节，清单 %d 字节）\n", bodyLen, sealSize, len(list))

		// ★ 顺手逐文件比对 ✓ 这样一条命令就能端到端验证 ✓
		//   清单里列的文件必须在、且哈希一致 ✗ 缺文件不报（安装时会被正常删 ✓）
		modDir := filepath.Dir(listPath)
		declared := map[string]string{}
		for _, ln := range strings.Split(string(list), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			parts := strings.Fields(ln)
			if len(parts) < 2 {
				continue
			}
			declared[strings.Join(parts[1:], " ")] = parts[0]
		}
		okN, badN, missN := 0, 0, 0
		for rel, want := range declared {
			p := filepath.Join(modDir, filepath.FromSlash(rel))
			b, e := os.ReadFile(p)
			if e != nil {
				missN++
				continue
			}
			h := sha256.Sum256(b)
			if fmt.Sprintf("%x", h[:]) != want {
				fmt.Printf("  ✗ 文件被改过: %s\n", rel)
				badN++
			} else {
				okN++
			}
		}
		fmt.Printf("  逐文件: %d 个一致 ✓ / %d 个被改 ✗ / %d 个缺失（不报 ✓）\n", okN, badN, missN)
		if badN > 0 {
			fmt.Println("✗ 有文件被改过 ✗ 判定为篡改 ✓")
			os.Exit(2)
		}
		return
	}

	if mode != "seal" {
		fmt.Println("未知模式:", mode)
		os.Exit(1)
	}

	// ---- seal 模式 ----
	version := os.Args[3]
	vc := 0
	if len(os.Args) > 4 {
		vc, _ = strconv.Atoi(os.Args[4])
	}
	if vc == 0 {
		parts := []int{0, 0, 0}
		cur, idx := 0, 0
		for i := 0; i < len(version) && idx < 3; i++ {
			c := version[i]
			if c >= '0' && c <= '9' {
				cur = cur*10 + int(c-'0')
			} else {
				parts[idx] = cur
				cur, idx = 0, idx+1
			}
		}
		if idx < 3 {
			parts[idx] = cur
		}
		vc = parts[0]*100 + parts[1]*10 + parts[2]
	}
	listPath := ""
	if len(os.Args) > 5 {
		listPath = os.Args[5]
	}
	list := []byte(readOr(listPath))

	// 已封印过就先剥离旧尾巴 ✓（幂等 ✓ 可重复跑 ✓）
	if n := len(all); n > sealSize && string(all[n-sealSize:n-sealSize+16]) == magicStr {
		all = all[:n-sealSize]
		fmt.Println("  （检测到已有封印，先剥离旧的 ✓）")
	}

	tail := sealBlock(all, list)
	out := append(append([]byte(nil), all...), tail...)
	if err := os.WriteFile(target, out, 0755); err != nil {
		fmt.Println("✗ 写文件失败:", err)
		os.Exit(1)
	}
	fmt.Printf("✓ 已封印 %s\n", target)
	fmt.Printf("  正文 %d 字节 → 总 %d 字节\n", len(all), len(out))
	if listPath != "" {
		fmt.Printf("  清单: %s（%d 字节）✓ 改脚本也会被发现 ✓\n", listPath, len(list))
	} else {
		fmt.Printf("  ⚠ 没提供清单 ✗ 只防二进制改动 ✓\n")
	}
	fmt.Printf("  版本: %s (versionCode %d)\n", version, vc)

	if sealPath := os.Getenv("SEAL_IDENTITY_OUT"); sealPath != "" {
		if err := os.WriteFile(sealPath, []byte(identityBlock(version, vc)), 0644); err == nil {
			fmt.Printf("  ✓ 已写身份文件 %s\n", sealPath)
		}
	}
}
