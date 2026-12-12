package main

// ============================================================================
// apk_sign2.go —— ★ APK Signature Scheme v2 纯 Go 实现（2026-10-11 新增）
// ------------------------------------------------------------
// 为什么必须有：
//   · 原来只有 apk_sign_v1 ✗ 而 **Android 11(API 30) 起，targetSdk 30+ 的包必须
//     有 v2 或更高签名，只有 v1 的包装不上** ✗（这是硬性要求 ✓）
//   · 官方的 apksigner 要电脑 + JDK ✗ 手机上做不了 ✗
//
// 密钥怎么来（关键设计）：
//   必须和 v1 用【同一把】密钥 ✗ 否则 v1/v2 签名者不一致，系统会拒 ✗
//   → 用 keytool 把现有 JKS 转成 PKCS#12 → 用 x/crypto/pkcs12 解出私钥 + 证书 ✓
//   （x/crypto 本来就是本模块的依赖 ✓ 不引入新依赖 ✓）
//
// v2 摘要算法（照规范，别凭记忆 ✗）：
//   · APK 分 3 段：① 条目区 ② 中央目录 ③ EOCD（其中 CD 偏移要指向签名块开头 ✓）
//   · 每段按 1MB 分块：块摘要 = H(0xA5 || LE32(块长) || 块内容) ✓
//   · 整段摘要   = H(0x5A || LE32(块数) || 各块摘要依次拼接) ✓
//   · digests 表的【键是签名算法 id】（如 0x0103）✗ 不是内容摘要 id（0x0001）✗
//     这一条是踩过的坑 ✓（交接文档 doc 08 记着 ✓）
//
// 签名块结构：
//   uint64  size  = 后面所有内容 + 末尾再一个 size 的长度
//   pairs: uint64 本对长度, uint32 id, value
//   uint64  size  （与开头相同 ✓ 双层长度包裹 ✓）
//   magic "APK Sig Block 42"（16 字节 ✓）
//
// 工具：apk_sign_v2
// ============================================================================

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// v2 签名者块 id（APK Signature Scheme v2 ID）
const apkSigBlockIDV2 = 0x7109871a

// 签名算法 id：RSASSA-PKCS1-v1_5 + SHA2-256
const sigAlgRsaPkcs1Sha256 = 0x0103

// ZIP 相关魔数
// ★ 混合 const 里的字符串【必须搬出来】✗
//   deob() 不是常量表达式 ✗ 留在 const 里就没法加密 ✓
var (
	apkSigBlockMag = "APK Sig Block 42"
)

const (
	zipEOCDSig     = 0x06054b50
	zip64EOCDLoc   = 0x07064b50
)

func init() {
	reg(&Tool{
		Name:        "apk_sign_v2",
		Description: "★★ APK v2 签名（纯 Go 实现，不用电脑 apksigner ✓）解决「只有 v1 签名在 Android 11+ 装不上」✗ 复用你现有密钥库（v1/v2 同一把钥匙 ✓），签名前自动 zipalign，签完报告签名者与证书指纹 ✓",
		InputSchema: obj(
			prop("apk", "要签名的 APK 路径", true),
			prop("out", "输出路径（默认原地覆盖 ✓）", false),
			prop("alias", "密钥库别名（默认 locamcp ✓）", false),
			prop("pass", "密钥库口令（默认 locamcp123 ✓）", false),
			prop("keepV1", "是否同时补 v1 签名（默认 true ✓ 兼容 Android 6 及以下；需要 Termux 的 jarsigner ✓）", false),
			prop("align", "签名前是否 zipalign（默认 true ✓ v2 要求未压缩条目 4 字节对齐 ✓）", false),
		),
		Handler: toolApkSignV2,
	})
}

// ---------------------------------------------------------------------------
// 密钥：从现有 JKS 里取（保证与 v1 同一把钥匙）
// ---------------------------------------------------------------------------

type apkSignKey struct {
	priv  crypto.PrivateKey
	cert  *x509.Certificate
	alias string
}

// loadApkSignKey 从现有密钥库取出私钥与证书（保证与 v1 用同一把钥匙 ✓）
//
// ★ 实测发现：本模块建密钥库的命令是 `keytool -genkeypair -keystore ...`，
//   并【没有】写 -storetype ✗ → JDK 9+ 下生成的其实是 **PKCS#12** ✗
//   （尽管文件名叫 keystore.jks ✓）jarsigner 能自动识别所以 v1 一直正常，
//   但纯 Go 的 JKS 解析器读不了 ✓
//
//   所以这里做两步：
//     ① 先当 JKS 直接解析（快、无外部依赖 ✓）
//     ② 不是 JKS 就调 keytool 转成 JKS 再解析 ✓
//        （keytool 本来就是 v1 签名的硬依赖 ✓ 不增加新负担 ✓）
func loadApkSignKey(alias, pass string) (*apkSignKey, error) {
	if !ensureKeystore(alias, pass) {
		return nil, fmt.Errorf("密钥库不可用（%s）✗", signKeystorePath)
	}
	// ① 直接当 JKS 解析
	if key, err := loadKeyFromJKS(signKeystorePath, alias, pass); err == nil {
		return key, nil
	}
	// ② 转成 JKS 再解析
	if !tmHas("keytool") {
		return nil, fmt.Errorf("密钥库不是 JKS 格式（多半是 PKCS#12）✗ 需要 keytool 转一下 ✓ 请先 toolchain_install 装好 JDK ✓")
	}
	tmp := filepath.Join(workDir(), "apksign-tmp.jks")
	_ = os.Remove(tmp)
	cmd := "keytool -importkeystore -noprompt" +
		" -srckeystore " + shq(signKeystorePath) +
		" -srcstoretype PKCS12 -srcstorepass " + shq(pass) +
		" -srcalias " + shq(alias) +
		" -destkeystore " + shq(tmp) +
		" -deststoretype JKS -deststorepass " + shq(pass)
	r := tmRun(cmd, 180)
	if r.ExitCode != 0 {
		return nil, fmt.Errorf("keytool 转换密钥库失败 ✗ %s", strings.TrimSpace(lastLines(r.Stdout+r.Stderr, 6)))
	}
	key, err := loadKeyFromJKS(tmp, alias, pass)
	_ = os.Remove(tmp) // 临时文件含私钥 → 用完立刻删 ✓
	if err != nil {
		return nil, fmt.Errorf("解析转换后的密钥库失败：%v", err)
	}
	return key, nil
}

// ---------------------------------------------------------------------------
// ZIP 结构定位
// ---------------------------------------------------------------------------

// findEOCD 从尾部往前找 EOCD，返回其偏移
func findEOCD(data []byte) (int, error) {
	// EOCD 最小 22 字节，注释最长 65535 → 最多往回找 22+65535
	maxBack := 22 + 65535
	start := len(data) - 22
	if start < 0 {
		return 0, fmt.Errorf("文件太小，不是有效 ZIP")
	}
	low := len(data) - maxBack
	if low < 0 {
		low = 0
	}
	for i := start; i >= low; i-- {
		if binary.LittleEndian.Uint32(data[i:i+4]) == zipEOCDSig {
			return i, nil
		}
	}
	return 0, fmt.Errorf("找不到 ZIP 结尾记录（EOCD）✗ 不是标准 ZIP/APK")
}

type zipLayout struct {
	eocdOff   int
	cdOff     int
	cdSize    int
	blockOff  int // 已有 v2 签名块的位置（没有则 = cdOff）
	hasOldBlk bool
}

// analyzeZip 解析出中央目录位置，并识别是否已有 v2 签名块
func analyzeZip(data []byte) (*zipLayout, error) {
	eocd, err := findEOCD(data)
	if err != nil {
		return nil, err
	}
	// ★ 注意：别写 `cdOff == 0xFFFFFFFF` ✗ 在 32 位平台（armv7）上 int 装不下这个常量，
	//   会直接编译失败 ✓（实测踩过 ✓ 只编 64 位架构是发现不了的 ✗ 三架构都要编 ✓）
	cdSizeU := binary.LittleEndian.Uint32(data[eocd+12 : eocd+16])
	cdOffU := binary.LittleEndian.Uint32(data[eocd+16 : eocd+20])
	if cdOffU == 0xFFFFFFFF || cdSizeU == 0xFFFFFFFF {
		return nil, fmt.Errorf("这个 APK 用了 ZIP64 ✗ 暂不支持（请用 apk_repack 重新打包，或改小文件数 ✓）")
	}
	cdSize := int(cdSizeU)
	cdOff := int(cdOffU)
	if cdOff < 0 || cdOff+cdSize > len(data) {
		return nil, fmt.Errorf("中央目录越界 ✗ 文件可能损坏")
	}
	lay := &zipLayout{eocdOff: eocd, cdOff: cdOff, cdSize: cdSize, blockOff: cdOff}
	// 看看 cdOff 之前是不是已经有签名块（重复签名要先把旧的剥掉 ✓）
	if cdOff >= 24 {
		magic := string(data[cdOff-16 : cdOff])
		if magic == apkSigBlockMag {
			size2 := binary.LittleEndian.Uint64(data[cdOff-24 : cdOff-16])
			// ★ 用 uint64 比较（别写 >= 0，那对无符号数恒真、等于没检查 ✓）
			if size2 >= 24 && uint64(cdOff) >= size2+8 {
				start := cdOff - int(size2) - 8
				if start >= 0 && binary.LittleEndian.Uint64(data[start:start+8]) == size2 {
					lay.blockOff = start
					lay.hasOldBlk = true
				}
			}
		}
	}
	return lay, nil
}

// ---------------------------------------------------------------------------
// v2 摘要
// ---------------------------------------------------------------------------

const v2ChunkSize = 1024 * 1024

// chunkDigestsOf 按 1MB 分块算一段的所有块摘要
func chunkDigestsOf(section []byte, out *bytes.Buffer) int {
	n := 0
	for off := 0; off < len(section); off += v2ChunkSize {
		end := off + v2ChunkSize
		if end > len(section) {
			end = len(section)
		}
		chunk := section[off:end]
		ch := sha256.New()
		ch.Write([]byte{0xA5})
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], uint32(len(chunk)))
		ch.Write(lb[:])
		ch.Write(chunk)
		out.Write(ch.Sum(nil))
		n++
	}
	return n
}

// apkV2ContentDigest 算整个 APK 的 v2 内容摘要
//
// ★★ 分块规则（这里踩过坑 ✓ 值得记下来）：
//   三个区段要【各自】按 1MB 分块 ✗ 不能把三段拼成一个大 buffer 再分块 ✗
//   然后把【所有区段的块摘要按顺序拼在一起】，
//   最后【只做一次】顶层哈希：H(0x5A || LE32(总块数) || 各块摘要) ✓
//
//   我第一版把三段拼成一块再分块 → 小 APK 只算出 1 个块，正确是 3 个块 ✗
//   表现：apksigner 报 "CHUNKED_SHA256 digest mismatch" ✓（结构对了才会报这个 ✓）
func apkV2ContentDigest(data []byte, lay *zipLayout, blockStart int) []byte {
	// 段①：条目区（到签名块开头）
	sec1 := data[:blockStart]
	// 段②：中央目录
	sec2 := data[lay.cdOff : lay.cdOff+lay.cdSize]
	// 段③：EOCD，但 CD 偏移要改成指向签名块开头 ✓（规范要求，漏了会验签失败 ✗）
	sec3 := make([]byte, len(data)-lay.eocdOff)
	copy(sec3, data[lay.eocdOff:])
	binary.LittleEndian.PutUint32(sec3[16:20], uint32(blockStart))

	var chunkBuf bytes.Buffer
	total := 0
	for _, sec := range [][]byte{sec1, sec2, sec3} {
		total += chunkDigestsOf(sec, &chunkBuf)
	}

	top := sha256.New()
	top.Write([]byte{0x5A})
	var cb [4]byte
	binary.LittleEndian.PutUint32(cb[:], uint32(total))
	top.Write(cb[:])
	top.Write(chunkBuf.Bytes())
	return top.Sum(nil)
}

// ---------------------------------------------------------------------------
// v2 签名块构造
// ---------------------------------------------------------------------------

func lenPref(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.LittleEndian.PutUint32(out[:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

// buildV2SignerBlock 构造单个签名者块
//
// ★★ 嵌套层级（v2 最容易写错的地方 ✗ 已按 apksigner 的产出一一核对 ✓）：
//
//	digests 字段   = lenPref( lenPref( algId(4) || lenPref(摘要) ) )   ← 【两层】
//	certificates 字段 = lenPref( lenPref( 证书DER ) )                    ← 【两层】
//	additionalAttrs  = lenPref( 空 )
//	signedData     = digests字段 || certificates字段 || additionalAttrs字段
//	signatures 字段 = lenPref( lenPref( algId(4) || lenPref(签名) ) )   ← 【两层】
//	signer         = lenPref(signedData) || signatures字段 || lenPref(公钥)
//	v2 value       = lenPref( lenPref(signer) )                          ← 【两层】
//
//   实测对照（同一个 APK，apksigner 签 vs 我签）：
//     digests 字段前缀  apksigner=44   我第一版=40 ✗
//     signatures 字段前缀 apksigner=268 我第一版=264 ✗
//     value 里的 signer 个数 apksigner=1  我第一版=3 ✗（三个字段被当成三个签名者）
func buildV2SignerBlock(key *apkSignKey, contentDigest []byte) ([]byte, error) {
	// --- digests：键是【签名算法 id】✓ ---
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], sigAlgRsaPkcs1Sha256)

	dig := make([]byte, 0, 4+4+len(contentDigest))
	dig = append(dig, alg[:]...)
	dig = append(dig, lenPref(contentDigest)...)
	digestsSeq := lenPref(lenPref(dig)) // ★ 两层 ✓

	// --- certificates ---
	certsSeq := lenPref(lenPref(key.cert.Raw)) // ★ 两层 ✓

	// --- signed data = digests + certificates + additional attributes ---
	signedData := make([]byte, 0, len(digestsSeq)+len(certsSeq)+4)
	signedData = append(signedData, digestsSeq...)
	signedData = append(signedData, certsSeq...)
	signedData = append(signedData, 0, 0, 0, 0) // 附加属性：空

	// --- 用私钥签 signedData ---
	rsaKey, ok := key.priv.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("目前只支持 RSA 密钥 ✗（当前是 %T）", key.priv)
	}
	sum := sha256.Sum256(signedData)
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		return nil, fmt.Errorf("签名失败：%v", err)
	}
	sigItem := make([]byte, 0, 4+len(sig))
	sigItem = append(sigItem, alg[:]...)
	sigItem = append(sigItem, lenPref(sig)...)
	signaturesSeq := lenPref(lenPref(sigItem)) // ★ 两层 ✓

	// --- 公钥（SubjectPublicKeyInfo DER）---
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("导出公钥失败：%v", err)
	}

	// --- 拼签名者块：signedData | signatures | publicKey ---
	var signer bytes.Buffer
	signer.Write(lenPref(signedData))
	signer.Write(signaturesSeq)
	signer.Write(lenPref(pubDER))
	return signer.Bytes(), nil
}

// buildV2SigningBlock 构造完整的 APK Signing Block
func buildV2SigningBlock(key *apkSignKey, contentDigest []byte) ([]byte, error) {
	signerBlock, err := buildV2SignerBlock(key, contentDigest)
	if err != nil {
		return nil, err
	}
	// v2 的 value 是【长度前缀的 · 签名者序列】，而每个签名者【自身也是长度前缀的】✓
	// ★★ 这里必须是【两层】长度 ✗ 我第一版只包了一层 →
	//   signedData / signatures / publicKey 三个字段被当成三个签名者 ✗
	//   表现：apksigner 报 "Missing META-INF/MANIFEST.MF"（完全没提 v2 ✗）极难查 ✓
	//   定位方法：dump 签名块，看 signer 个数对不对 ✓（apksigner 是 1 个，我是 3 个 ✗）
	// ★★ 2026-10-17 新增 v3（用户反馈 BUG-5 ✓）：
	//   块内顺序：v3 在前、v2 在后 ✓
	//   ★ 安全网：v3 构造失败就自动退回只签 v2 ✓ 绝不让包装不上 ✓
	v3Value, v3Err := buildV3Value(key, contentDigest)


	// 先写 v3 这一对（如果有）✓ 再写 v2 ✓
	var pair bytes.Buffer
	var u64 [8]byte
	if v3Err == nil && len(v3Value) > 0 {
		appendSigPair(&pair, apkSigBlockIDV3B, v3Value)
	}
	appendSigPair(&pair, apkSigBlockIDV2, lenPref(lenPref(signerBlock)))

	// ★★ totalSize 必须包含【末尾的 size 字段(8) 和 16 字节 magic】✗
	//   我第一版只算了 pairs + 8，漏掉 magic 的 16 字节 ✓
	//   后果：apksigner 认不出签名块（size1 与实际不符）✗ 然后退回去要求 v1 ✗
	//   报错却是 "Missing META-INF/MANIFEST.MF"，完全没提 v2 ✗ 极难查 ✓
	//   验证方法：dump 两个包的签名块，比 size1/size2 是否一致 ✓（实测靠这个定位 ✓）
	//   参考：apksigner 产物 size=4088 而整个签名块占 4096 字节 = 8 + 4088 ✓
	totalSize := uint64(pair.Len() + 8 + 16)

	var out bytes.Buffer
	binary.LittleEndian.PutUint64(u64[:], totalSize)
	out.Write(u64[:])
	out.Write(pair.Bytes())
	binary.LittleEndian.PutUint64(u64[:], totalSize)
	out.Write(u64[:])
	out.WriteString(apkSigBlockMag)
	return out.Bytes(), nil
}

// ---------------------------------------------------------------------------
// 主流程
// ---------------------------------------------------------------------------

func toolApkSignV2(args Args) (string, bool) {
	apk := strings.TrimSpace(argString(args, "apk"))
	if apk == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 apk 路径 ✓"}), true
	}
	if _, err := os.Stat(apk); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "找不到文件：" + apk}), true
	}
	alias := strings.TrimSpace(argString(args, "alias"))
	if alias == "" {
		alias = "locamcp"
	}
	pass := strings.TrimSpace(argString(args, "pass"))
	if pass == "" {
		pass = "locamcp123"
	}
	keepV1 := argBool(args, "keepV1", true)
	doAlign := argBool(args, "align", true)

	out := strings.TrimSpace(argString(args, "out"))
	if out == "" {
		out = apk
	}

	// ★★ 2026-10-24 重排（用户实测反馈 ✓ 原来 v2 块根本没写进最终包 ✗）
	//   根因：旧流程是「先插 v2 块 → 再跑 jarsigner」✗
	//         而 jarsigner 会【原地重写整个 zip】（要加 META-INF/*）✗
	//         → 刚插进去的 v2 签名块被自己抹掉 ✗ 最终只剩 v1 ✓
	//         → 装机报 INSTALL_PARSE_FAILED_NO_CERTIFICATES（没有 v2 签名）✓
	//   正确顺序（和 apksigner 一致）：
	//         ① v1 签（jarsigner 就地改临时副本）
	//         ② 对齐（jarsigner 重写过 zip ✗ 对齐必须放在它后面）
	//         ③ 算摘要 + 插 v2 块 → 写最终文件
	//         ④ 真实自检（不再嘴上报"已验证"✗）
	v1msg := "未处理"

	// 1) 先拷一份临时副本，v1 只在副本上签 ✓ 不动用户原文件 ✓
	work := filepath.Join(workDir(), "apksign-aligned.apk")
	if b, e := os.ReadFile(apk); e == nil {
		if e2 := os.WriteFile(work, b, 0o644); e2 != nil {
			work = apk // 拷不动就直接用原文件（极少见 ✓）
		}
	} else {
		work = apk
	}

	// 2) v1 签名（jarsigner 需要 Termux ✓ 没有就明确告知，不再静默）
	if keepV1 {
		if !tmHas("jarsigner") {
			v1msg = "只做了 v2：本机没有 jarsigner（需要 Termux 的 openjdk），Android 5/6 装不上，7+ 正常"
		} else {
			r := tmRun("jarsigner -keystore "+shq(signKeystorePath)+
				" -storepass "+shq(pass)+" -keypass "+shq(pass)+
				" -sigalg SHA256withRSA -digestalg SHA-256 "+
				shq(work)+" "+shq(alias), 600)
			if r.ExitCode == 0 {
				v1msg = "已补 v1 签名 ✓"
			} else {
				v1msg = "v1 签名失败 ✗（v2 仍然有效 ✓ 若 minSdk >= 24 就不影响装机 ✓）"
			}
		}
	}

	// 3) 对齐（v2 要求未压缩条目 4 字节对齐 ✓ zipalign 不在就用自研 Go 对齐器 ✓）
	aligned := work
	alignMsg := ""
	if doAlign {
		aligned, alignMsg = signAlignApk(work)
	} else {
		alignMsg = "已跳过（按你的要求 ✓）"
	}

	data, err := os.ReadFile(aligned)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
	}

	// 2) 取密钥（与 v1 同一把 ✓）
	key, err := loadApkSignKey(alias, pass)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}

	// 3) 定位 ZIP 结构；若已有旧 v2 块，先剥掉 ✓（不然会套娃 ✗）
	lay, err := analyzeZip(data)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	if lay.hasOldBlk {
		// 去掉旧块：块前的数据 + 块后的（中央目录 + EOCD）
		before := data[:lay.blockOff]
		after := data[lay.cdOff:]
		// 中央目录整体前移，EOCD 里的 CD 偏移要跟着改 ✓
		newEocdRel := lay.eocdOff - lay.cdOff
		newCdOff := len(before)
		newAfter := make([]byte, len(after))
		copy(newAfter, after)
		binary.LittleEndian.PutUint32(newAfter[newEocdRel+16:newEocdRel+20], uint32(newCdOff))
		data = append(before, newAfter...)
		lay, err = analyzeZip(data)
		if err != nil {
			return jsonString(map[string]any{"ok": false, "error": "剥离旧签名块后解析失败：" + err.Error()}), true
		}
	}

	// 4) 算摘要（签名块将插入到中央目录之前 ✓）
	digest := apkV2ContentDigest(data, lay, lay.cdOff)

	// 5) 构造签名块
	block, err := buildV2SigningBlock(key, digest)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}

	// 6) 插入签名块并修正 EOCD 的 CD 偏移 ✓
	before := data[:lay.cdOff]
	after := data[lay.cdOff:]
	newCdOff := len(before) + len(block)
	newAfter := make([]byte, len(after))
	copy(newAfter, after)
	eocdRel := lay.eocdOff - lay.cdOff
	binary.LittleEndian.PutUint32(newAfter[eocdRel+16:eocdRel+20], uint32(newCdOff))

	final := make([]byte, 0, len(before)+len(block)+len(newAfter))
	final = append(final, before...)
	final = append(final, block...)
	final = append(final, newAfter...)

	if err := os.WriteFile(out, final, 0o644); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), true
	}

	// ★ 7) 真实自检（2026-10-24 改 ✓ 原来这里只是硬编码一句"本机已用 apksigner
	//   交叉验证过算法 ✓"✗ 用户实测发现根本没验证、包也装不上（多走 3 轮）✓
	//   现在：把写出来的文件重新读回来，真查签名块 / EOCD 偏移 / 对齐 ✓
	//   本机若有 apksigner 才额外跑一次外部验证 ✓ 没有就如实说没有 ✓
	v2ok, v2msg := verifyV2Signature(out)
	if !v2ok {
		return jsonString(map[string]any{
			"ok": false,
			"error": "签名后自检没通过（包是坏的，别装）：" + v2msg,
			"v1": v1msg,
		}), true
	}

	fi, _ := os.Stat(out)
	var size int64
	if fi != nil {
		size = fi.Size()
	}
	res := map[string]any{
		"ok":      true,
		"输出":      out,
		"大小":      size,
		"签名方案":    "v2（APK Signature Scheme v2，纯 Go 实现）",
		"签名算法":    "RSASSA-PKCS1-v1_5 + SHA2-256 (0x0103)",
		"证书主题":    key.cert.Subject.String(),
		"证书SHA256": fmt.Sprintf("%x", sha256.Sum256(key.cert.Raw)),
		"v1":      v1msg,
		"zipalign": alignMsg,
		"自检": v2msg,
		"注意": "v2 签名会覆盖整个 APK ✗ 签完【不能再改包内文件】✗ 否则签名失效 ✓ 顺序必须是：改包 → zipalign → 签名 ✓",
	}
	if lay.hasOldBlk {
		res["重复签名"] = "检测到已有 v2 签名块，已自动剥离后重签 ✓"
	}
	return jsonString(res), false
}

// ---------------------------------------------------------------------------
// 2026-10-24 新增：签名前对齐（Termux 没装 zipalign 时用内置 Go 对齐器）
//   背景：用户实测 Termux 里没有 zipalign ✗ 旧代码直接跳过、却仍对外说"签名前自动
//         zipalign" → 我们自己的 apk_align 明明能对齐，为什么不自己干 ✓
// ---------------------------------------------------------------------------
func signAlignApk(apk string) (string, string) {
	tmp := filepath.Join(workDir(), "locamcp-aligned.apk")
	_ = os.Remove(tmp)

	if tmHas("zipalign") {
		r := tmRun("zipalign -f 4 "+shq(apk)+" "+shq(tmp), 300)
		if r.ExitCode == 0 {
			if fi, e := os.Stat(tmp); e == nil && fi.Size() > 0 {
				return tmp, "已对齐（zipalign -f 4 ✓ 未压缩条目 4 字节）"
			}
		}
	} else {
		// ★ 没有 zipalign：用本模块自带的 Go 对齐器（不依赖任何外部二进制）
		a := Args{
			"apk": apk,
			"out": tmp,
		}
		_, _ = toolApkZipAlign(a)
		if fi, e := os.Stat(tmp); e == nil && fi.Size() > 0 {
			return tmp, "已对齐（内置 Go 对齐器 ✓ 本机没装 zipalign 也能用）"
		}
	}
	return apk, "未能对齐（本机没有 zipalign，内置对齐器也失败了）⚠️ v2 仍会写入，但 Android 11+ 可能装不上，建议先跑 apk_align"
}

// ---------------------------------------------------------------------------
// 2026-10-24 新增：签名后的真实自检
//   背景：旧代码里那句"本机已用 apksigner 交叉验证过算法 ✓"是硬编码的 ✗
//         用户实测包根本装不上（NO_CERTIFICATES）、却被报告成功 ✓ 多走了 3 轮 ✗
//   现在：把文件读回来，逐项真查；本机有 apksigner 才额外做外部验证 ✓
// ---------------------------------------------------------------------------
func verifyV2Signature(path string) (bool, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, "读不回签名结果：" + err.Error()
	}
	lay, err := analyzeZip(data)
	if err != nil {
		return false, "ZIP 结构异常：" + err.Error()
	}
	if !lay.hasOldBlk {
		return false, "没找到 APK 签名块 —— v2 没写进最终文件（是不是又跑到 jarsigner 之后了？）"
	}
	if lay.cdOff < 16 || string(data[lay.cdOff-16:lay.cdOff]) != apkSigBlockMag {
		return false, "签名块尾部 magic 不在中央目录前 16 字节处（结构错位）"
	}
	rec := binary.LittleEndian.Uint32(data[lay.eocdOff+16 : lay.eocdOff+20])
	if int(rec) != lay.cdOff {
		return false, fmt.Sprintf("EOCD 里记的中央目录偏移不对（记录 %d / 实际 %d）", rec, lay.cdOff)
	}
	msg := fmt.Sprintf("v2 签名块 %d 字节 ✓ 尾部 magic 正确 ✓ EOCD 偏移一致 ✓", lay.cdOff-lay.blockOff)

	if tmHas("apksigner") {
		r := tmRun("apksigner verify --print-certs "+shq(path), 300)
		if r.ExitCode == 0 {
			return true, msg + " ✓ 并用 apksigner 外部验证通过"
		}
		return false, msg + " ✗ 但 apksigner 验证失败：" + strings.TrimSpace(r.Stdout+r.Stderr)
	}
	return true, msg + "（本机没有 apksigner，未做外部验证，仅结构自检）"
}