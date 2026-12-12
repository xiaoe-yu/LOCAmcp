// dectool —— 把 LOCAmcp 源码里的 deob("...") 全量还原成明文
// 用法: dectool <源目录> <输出目录>
// 只处理 .go 文件；跳过 .bak；obkey.go 原样复制（密钥表本身不是 deob 串）
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var obTbl [256]byte

func loadKey(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "obkey.go"))
	if err != nil {
		return err
	}
	s := string(raw)
	i, j := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if i < 0 || j < 0 {
		return fmt.Errorf("obkey.go 格式不对")
	}
	nums := strings.FieldsFunc(s[i+1:j], func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r'
	})
	if len(nums) < 256 {
		return fmt.Errorf("密钥表不足 256 项: %d", len(nums))
	}
	for k := 0; k < 256; k++ {
		v, err := strconv.ParseUint(strings.TrimPrefix(nums[k], "0x"), 16, 8)
		if err != nil {
			return err
		}
		obTbl[k] = byte(v)
	}
	return nil
}

func obBlock() cipher.Block {
	var b [32]byte
	o := int(obTbl[0x13]) ^ int(obTbl[0x8d])<<1 ^ int(obTbl[0xf1])<<2
	o &= 0xFF
	for i := range b {
		b[i] = obTbl[(o+i*7)&0xFF] ^ obTbl[(o+i*13+0x5b)&0xFF] ^ obTbl[(i*29+0x27)&0xFF]
	}
	k := sha256.Sum256(b[:])
	blk, _ := aes.NewCipher(k[:])
	return blk
}

var deobRe = regexp.MustCompile(`deob\("([A-Za-z0-9+/=]*)"\)`)

func decrypt(payload string, blk cipher.Block, cache map[string]string) string {
	if v, ok := cache[payload]; ok {
		return v
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) < 16 {
		cache[payload] = ""
		return ""
	}
	out := make([]byte, len(raw)-16)
	cipher.NewCTR(blk, raw[:16]).XORKeyStream(out, raw[16:])
	s := string(out)
	cache[payload] = s
	return s
}

// goQuote 把明文转成合法的 Go 字符串字面量（保留可读性，正确转义）
func goQuote(s string) string {
	return strconv.Quote(s)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Println("用法: dectool <源目录> <输出目录>")
		os.Exit(1)
	}
	src, dst := os.Args[1], os.Args[2]
	if err := loadKey(src); err != nil {
		fmt.Println("加载密钥失败:", err)
		os.Exit(1)
	}
	blk := obBlock()
	if err := os.MkdirAll(dst, 0755); err != nil {
		fmt.Println("建目录失败:", err)
		os.Exit(1)
	}

	cache := map[string]string{}
	totalFiles, totalDeob, fail := 0, 0, 0

	entries, _ := os.ReadDir(src)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.Contains(name, ".bak") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			continue
		}
		s := string(raw)

		// 统计解密失败（非 UTF8）的，避免把二进制串写进源码
		localFail := 0
		out := deobRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := deobRe.FindStringSubmatch(m)
			plain := decrypt(sub[1], blk, cache)
			totalDeob++
			// 控制字符或非法 UTF8 → 保持原样（这类多为二进制比较，不该改成字符串）
			if strings.ContainsAny(plain, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f") {
				localFail++
				return m
			}
			return goQuote(plain)
		})
		fail += localFail
		os.WriteFile(filepath.Join(dst, name), []byte(out), 0644)
		totalFiles++
	}

	// go.mod / go.sum 原样复制
	for _, f := range []string{"go.mod", "go.sum"} {
		if b, err := os.ReadFile(filepath.Join(src, f)); err == nil {
			os.WriteFile(filepath.Join(dst, f), b, 0644)
		}
	}

	fmt.Printf("完成: %d 个 .go 文件, %d 处 deob 还原, %d 处保留原样(二进制串)\n", totalFiles, totalDeob, fail)
}
