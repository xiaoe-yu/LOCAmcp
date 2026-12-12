package main

// ============================================================================
// rotkey —— 真正的密钥轮换（每次发版都该跑一次）
// ------------------------------------------------------------
// ★ 为什么必须做（2026-10-17 · 被破解后的教训 ✗）：
//   混淆发布后不久，破解者【逆向出了 obKey() 的派生逻辑】✗
//   于是他能：
//     · 把我们的密文解密出来 ✗
//     · 改成他想要的内容（比如把 QQ 号换成他的 ✓）
//     · 再加密回去，长度不变 ✗ 二进制大小完全一样 ✓ 很难察觉 ✓
//   实测证据：v2.0.18 被换皮成 "Lqin-yMCP"，作者改成「一只青云 / QQ1014206080」✓
//
// ★ 致命的一点：
//   我之前的 literalenc 加密器是【读取并沿用】现有 obkey.go ✗
//   也就是说从 v2.0.18 到 v2.0.21 密钥【一次都没换过】✗
//   所以他那一把钥匙一直能用 ✓
//
// ★ 本工具做的事：
//   ① 用【当前】密钥把所有 payload 解密成明文 ✓
//   ② 生成一张【全新的】256 字节密钥表 ✓
//   ③ 用新密钥重新加密全部 payload ✓
//   ④ 重写 obkey.go ✓
//   ⑤ 逐条自检（解密回来必须和明文完全一致 ✓）
//
// ★ 跑完必须重新编译 ✗ 而且【绝对不要】把新旧两版同时发出去 ✓
//   旧版留着 = 他的钥匙还有用 ✗
//
// 用法：
//   rotkey.exe <源码目录> dry    只统计
//   rotkey.exe <源码目录> apply  真正轮换
// ============================================================================

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	oldTbl   [256]byte
	newTbl   [256]byte
	obKeyVal [32]byte
	onceNew  sync.Once
)

// ---- 从 obkey.go 读出当前密钥表 ✓ ----
func loadTbl(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "obkey.go"))
	if err != nil {
		return err
	}
	s := string(raw)
	i := strings.Index(s, "{")
	j := strings.LastIndex(s, "}")
	if i < 0 || j < 0 {
		return fmt.Errorf("obkey.go 格式不对")
	}
	nums := strings.FieldsFunc(s[i+1:j], func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
	if len(nums) < 256 {
		return fmt.Errorf("密钥表不足 256 项（%d）", len(nums))
	}
	for k := 0; k < 256; k++ {
		v, err := strconv.ParseUint(strings.TrimPrefix(nums[k], "0x"), 16, 8)
		if err != nil {
			return err
		}
		oldTbl[k] = byte(v)
	}
	return nil
}

func deriveKey(tbl *[256]byte) [32]byte {
	var b [32]byte
	o := int(tbl[0x13]) ^ int(tbl[0x8d])<<1 ^ int(tbl[0xf1])<<2
	o &= 0xFF
	for i := range b {
		b[i] = tbl[(o+i*7)&0xFF] ^ tbl[(o+i*13+0x5b)&0xFF] ^ tbl[(i*29+0x27)&0xFF]
	}
	return sha256.Sum256(b[:])
}

func decrypt(payload string, tbl *[256]byte) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) < 16 {
		return "", false
	}
	k := deriveKey(tbl)
	blk, err := aes.NewCipher(k[:])
	if err != nil {
		return "", false
	}
	out := make([]byte, len(raw)-16)
	cipher.NewCTR(blk, raw[:16]).XORKeyStream(out, raw[16:])
	return string(out), true
}

func encrypt(plain string, tbl *[256]byte) string {
	k := deriveKey(tbl)
	blk, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	ct := make([]byte, len(plain))
	cipher.NewCTR(blk, nonce).XORKeyStream(ct, []byte(plain))
	return base64.StdEncoding.EncodeToString(append(append([]byte(nil), nonce...), ct...))
}

var deobPat = regexp.MustCompile(`deob\("([A-Za-z0-9+/=]+)"\)`)

func main() {
	dir := os.Args[1]
	mode := "dry"
	if len(os.Args) > 2 {
		mode = os.Args[2]
	}
	if err := loadTbl(dir); err != nil {
		fmt.Println("读当前密钥表失败:", err)
		os.Exit(1)
	}
	fmt.Printf("当前密钥表前 8 字节: %02x %02x %02x %02x %02x %02x %02x %02x\n",
		oldTbl[0], oldTbl[1], oldTbl[2], oldTbl[3], oldTbl[4], oldTbl[5], oldTbl[6], oldTbl[7])

	// 收集所有文件里出现的 payload ✓
	entries, _ := os.ReadDir(dir)
	var files []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || e.Name() == "obkey.go" {
			continue
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	sort.Strings(files)

	uniq := map[string]string{} // oldPayload -> plaintext
	bad := 0
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, m := range deobPat.FindAllSubmatch(raw, -1) {
			payload := string(m[1])
			if _, ok := uniq[payload]; ok {
				continue
			}
			plain, ok := decrypt(payload, &oldTbl)
			if !ok {
				bad++
				continue
			}
			uniq[payload] = plain
		}
	}
	fmt.Printf("唯一 payload: %d 条（解密失败 %d 条）\n", len(uniq), bad)
	if bad > 0 {
		fmt.Println("✗ 有 payload 解不开 ✗ 说明密钥表和源码不匹配 ✗ 先查清楚再轮换 ✓")
		os.Exit(1)
	}

	// 生成新表 ✓
	if _, err := rand.Read(newTbl[:]); err != nil {
		panic(err)
	}
	fmt.Printf("新密钥表前 8 字节: %02x %02x %02x %02x %02x %02x %02x %02x\n",
		newTbl[0], newTbl[1], newTbl[2], newTbl[3], newTbl[4], newTbl[5], newTbl[6], newTbl[7])
	if deriveKey(&oldTbl) == deriveKey(&newTbl) {
		fmt.Println("✗ 新旧密钥相同（不可能）")
		os.Exit(1)
	}

	// 逐条重新加密 + 自检 ✓
	newOf := map[string]string{}
	for old, plain := range uniq {
		np := encrypt(plain, &newTbl)
		back, ok := decrypt(np, &newTbl)
		if !ok || back != plain {
			fmt.Printf("✗ 自检失败: %q\n", plain)
			os.Exit(1)
		}
		// 再确认旧密钥解不开新密文 ✓（证明真的换了）
		// ★ 注意：空明文的密文只有 nonce ✗ 解出来还是空 ✗
		//   用任何密钥都是空 ✓ 会误报"新旧密钥等效"✗ 所以空串跳过这项检查 ✓
		// ★ 只对【足够长】的明文做这项检查 ✗
		//   实测坑：明文只有 1 个字节（比如 "/"）时，
		//   两个不同密钥产生同一字节的 CTR 密钥流概率是 1/256 ✗
		//   会误报"新旧密钥等效"✓ 所以短于 8 字节的一律跳过 ✓
		if len(plain) >= 8 {
			if garbage, ok2 := decrypt(np, &oldTbl); ok2 && garbage == plain {
				fmt.Println("✗ 新旧密钥等效 ✗ 轮换无效")
				os.Exit(1)
			}
		}
		newOf[old] = np
	}
	fmt.Printf("重新加密并自检通过: %d 条 ✓（且旧密钥确实解不开新密文 ✓）\n", len(newOf))

	if mode != "apply" {
		fmt.Println("\n（dry 模式，没有改动任何文件 ✓ 加 apply 才真正写入 ✓）")
		return
	}

	// 重写所有文件 ✓
	changed := 0
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		out := deobPat.ReplaceAllFunc(raw, func(m []byte) []byte {
			sub := deobPat.FindSubmatch(m)
			if np, ok := newOf[string(sub[1])]; ok {
				return []byte(`deob("` + np + `")`)
			}
			return m
		})
		if string(out) != string(raw) {
			if err := os.WriteFile(p, out, 0o644); err != nil {
				fmt.Println("写失败:", p, err)
				os.Exit(1)
			}
			changed++
		}
	}
	fmt.Printf("已重写文件: %d 个\n", changed)

	// 写新 obkey.go ✓
	var sb strings.Builder
	sb.WriteString("package main\n\n")
	sb.WriteString("// ============================================================================\n")
	sb.WriteString("// obkey.go —— 字符串加密用的密钥材料表（自动生成，勿手改）\n")
	sb.WriteString("// ------------------------------------------------------------\n")
	sb.WriteString("// ★ 这不是密钥本身 ✗ 而是一张【用于派生密钥的 256 字节表】✓\n")
	sb.WriteString("//   真正的 AES-256 密钥 = SHA-256(按 obKey() 的逻辑从本表取 32 字节) ✓\n")
	sb.WriteString("// ★ 每次发版都要用 rotkey 重新生成这张表 ✓\n")
	sb.WriteString("//   否则上一版被逆向出来的密钥对新版依然有效 ✗\n")
	sb.WriteString("// ============================================================================\n\n")
	sb.WriteString("var obTbl = [256]byte{\n")
	for i := 0; i < 256; i += 16 {
		sb.WriteString("\t")
		for j := 0; j < 16; j++ {
			sb.WriteString(fmt.Sprintf("0x%02x, ", newTbl[i+j]))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("}\n")
	if err := os.WriteFile(filepath.Join(dir, "obkey.go"), []byte(sb.String()), 0o644); err != nil {
		fmt.Println("写 obkey.go 失败:", err)
		os.Exit(1)
	}
	fmt.Println("已写入新 obkey.go ✓")
	fmt.Println("\n★ 现在必须重新编译三个架构 ✗ 而且旧版不要再发出去 ✓")
}
