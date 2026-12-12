package main

// ============================================================================
// 全量字符串字面量加密器（AST 版）
// ------------------------------------------------------------
// 背景：项目原来的 deob() 约定【只包 ASCII 字符串】✗
//       中文（错误提示 / 工具描述 / 网页界面）从来没被加密过 ✓
//       实测：源码里 715 处含中文的字面量仍是明文 ✓
//       后果：攻击者搜一下「卡密」就能定位到授权代码 ✗
//
// 本工具把【所有】字符串字面量都换成 deob("...") ✓
//
// ★ 为什么用 AST 而不是正则：
//   必须精确排除这几类【不能动】的字符串 ✗
//     · import 路径         "crypto/aes"
//     · 结构体 tag          `json:"name"`
//     · const 声明里的串    （deob 不是常量表达式 ✗ 编译不过）
//     · 已经是 deob(...) 参数的串（否则会二次加密 ✗）
//     · deob/obKey/obBlock 函数体内部的串（会自我递归 ✗）
//
// 用法：
//   literalenc.exe <源码目录> dry    只统计，不改文件
//   literalenc.exe <源码目录> apply  真正改写
// ============================================================================

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

var (
	obKeyOnce sync.Once
	obKeyVal  [32]byte
)

// ---- 密钥表（从 obkey.go 读进来）----
var obTbl [256]byte

func loadKeyTable(dir string) error {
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
		obTbl[k] = byte(v)
	}
	return nil
}

func obKey() [32]byte {
	obKeyOnce.Do(func() {
		var b [32]byte
		o := int(obTbl[0x13]) ^ int(obTbl[0x8d])<<1 ^ int(obTbl[0xf1])<<2
		o &= 0xFF
		for i := range b {
			b[i] = obTbl[(o+i*7)&0xFF] ^ obTbl[(o+i*13+0x5b)&0xFF] ^ obTbl[(i*29+0x27)&0xFF]
		}
		obKeyVal = sha256.Sum256(b[:])
	})
	return obKeyVal
}

func enc(plain string, blk cipher.Block) string {
	nonce := make([]byte, 16)
	rand.Read(nonce)
	ct := make([]byte, len(plain))
	cipher.NewCTR(blk, nonce).XORKeyStream(ct, []byte(plain))
	return base64.StdEncoding.EncodeToString(append(append([]byte(nil), nonce...), ct...))
}

type edit struct {
	lo, hi int // 字节偏移
	text   string
}

// constAllStrings 判断一个 const 声明是否「所有值都是字符串字面量」
//   只有这种才能安全地 const → var ✓
//   含 iota ✓ 数值 ✓ 表达式（如 "a"+"b"）✓ 一律返回 false ✗ 不碰 ✓
func constAllStrings(d *ast.GenDecl) bool {
	if d.Tok != token.CONST {
		return false
	}
	for _, s := range d.Specs {
		vs, ok := s.(*ast.ValueSpec)
		if !ok {
			return false
		}
		if len(vs.Values) == 0 {
			return false // 继承上一行的值 → 不碰 ✗
		}
		for _, v := range vs.Values {
			bl, ok := v.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return false
			}
		}
	}
	return true
}

func main() {
	dir := os.Args[1]
	mode := "dry"
	if len(os.Args) > 2 {
		mode = os.Args[2]
	}
	if err := loadKeyTable(dir); err != nil {
		fmt.Println("读密钥表失败:", err)
		os.Exit(1)
	}
	k := obKey()
	blk, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}

	entries, _ := os.ReadDir(dir)
	var files []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		if e.Name() == "obkey.go" {
			continue // 密钥表本身不能加密 ✗
		}
		files = append(files, filepath.Join(dir, e.Name()))
	}
	sort.Strings(files)

	totalLit := 0
	totalSkipped := 0
	totalNew := 0
	filesChanged := 0
	addedBytes := 0

	for _, path := range files {
		src, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			fmt.Printf("  ✗ 解析失败 %s: %v\n", filepath.Base(path), err)
			continue
		}

		// ---- 收集要跳过的位置 ----
		skip := map[token.Pos]bool{}         // 字面量起点 → 跳过
		var constSkip [][2]token.Pos         // 不能动的 const（含 iota / 非字符串值）
		var constToVar []token.Pos           // 全是字符串的 const → 转 var 后可以加密 ✓
		ast.Inspect(f, func(n ast.Node) bool {
			switch d := n.(type) {
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					// ★ 关键：deob() 不是常量表达式 ✗
					//   所以 const 里的字符串【必须先转成 var】才能加密 ✓
					//   只转「全部值都是字符串字面量」的 const ✗
					//   含 iota 或数值的一律不碰 ✓（转 var 会直接改语义 ✓）
					if constAllStrings(d) {
						constToVar = append(constToVar, d.Pos())
					} else {
						constSkip = append(constSkip, [2]token.Pos{d.Pos(), d.End()})
					}
				}
			case *ast.Field:
				if d.Tag != nil {
					skip[d.Tag.Pos()] = true // 结构体 tag 不能动 ✗
				}
			case *ast.ImportSpec:
				if d.Path != nil {
					skip[d.Path.Pos()] = true // import 路径不能动 ✗
				}
			case *ast.CallExpr:
				// 已经是 deob("...") 的，跳过 ✗（否则二次加密 ✓）
				if id, ok := d.Fun.(*ast.Ident); ok && (id.Name == "deob" || id.Name == "obDecrypt") {
					for _, a := range d.Args {
						if bl, ok := a.(*ast.BasicLit); ok {
							skip[bl.Pos()] = true
						}
					}
				}
			case *ast.FuncDecl:
				// deob / obKey / obBlock 函数体内部的串不能加密 ✗（自我递归 ✓）
				if d.Name != nil && (d.Name.Name == "deob" || d.Name.Name == "obKey" || d.Name.Name == "obBlock") {
					ast.Inspect(d.Body, func(m ast.Node) bool {
						if bl, ok := m.(*ast.BasicLit); ok {
							skip[bl.Pos()] = true
						}
						return true
					})
				}
			}
			return true
		})
		inConst := func(p token.Pos) bool {
			for _, r := range constSkip {
				if p >= r[0] && p <= r[1] {
					return true
				}
			}
			return false
		}

		var edits []edit
		// 先把「全字符串的 const」改成 var ✓（这样里面的串才能被 deob 包住 ✓）
		for _, p := range constToVar {
			off := fset.Position(p).Offset
			edits = append(edits, edit{off, off + 5, "var"}) // "const" 5 个字符 → "var"
		}
		ast.Inspect(f, func(n ast.Node) bool {
			bl, ok := n.(*ast.BasicLit)
			if !ok || bl.Kind != token.STRING {
				return true
			}
			totalLit++
			if skip[bl.Pos()] || inConst(bl.Pos()) {
				totalSkipped++
				return true
			}
			val, err := strconv.Unquote(bl.Value)
			if err != nil {
				totalSkipped++
				return true
			}
			if val == "" {
				totalSkipped++
				return true
			}
			payload := enc(val, blk)
			newText := `deob("` + payload + `")`
			lo := fset.Position(bl.Pos()).Offset
			hi := fset.Position(bl.End()).Offset
			edits = append(edits, edit{lo, hi, newText})
			addedBytes += len(newText) - (hi - lo)
			totalNew++
			return true
		})

		if len(edits) == 0 {
			continue
		}
		if mode != "apply" {
			filesChanged++
			continue
		}
		// 倒序应用，避免偏移错乱 ✓
		sort.Slice(edits, func(i, j int) bool { return edits[i].lo > edits[j].lo })
		out := make([]byte, len(src))
		copy(out, src)
		for _, e := range edits {
			if e.lo < 0 || e.hi > len(out) || e.lo > e.hi {
				fmt.Printf("  ✗ 偏移异常 %s: %d-%d\n", filepath.Base(path), e.lo, e.hi)
				continue
			}
			out = append(out[:e.lo], append([]byte(e.text), out[e.hi:]...)...)
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			fmt.Println("  ✗ 写失败:", path, err)
			continue
		}
		filesChanged++
	}

	fmt.Printf("字符串字面量总数: %d\n", totalLit)
	fmt.Printf("  跳过: %d（import 路径 / 结构体 tag / const / 已是 deob / 空串）\n", totalSkipped)
	fmt.Printf("  加密: %d\n", totalNew)
	fmt.Printf("涉及文件: %d\n", filesChanged)
	fmt.Printf("预计体积增加: 约 %d KB\n", addedBytes/1024)
	if mode != "apply" {
		fmt.Println("\n（dry 模式，没有改动任何文件 ✓ 加 apply 参数才会真正写入 ✓）")
	} else {
		fmt.Println("\n★ 已写入 ✓ 记得重新编译验证 ✓")
	}
}
