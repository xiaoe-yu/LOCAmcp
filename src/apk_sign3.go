package main

// ============================================================================
// apk_sign3 —— APK Signature Scheme v3（2026-10-17 新增）
// ------------------------------------------------------------
// ★ 为什么加 v3（用户实测反馈 BUG-5 ✓）：
//   现在只签 v2 → targetSdk>=30 的包在部分新系统/商店/加固壳上少一层 ✓
//   将来换签名密钥也没有 v3 做平滑轮换 ✓
//
// ★★ id 千万别搞混（用户上一轮写错过一次 ✓ 第三轮自己改正了 ✓）
//     v3   = 0xf05368c0   ← 这个 ✓ 普通 v3
//     v3.1 = 0x1b93ad61   ← 密钥轮换专用 ✗ 不是这个
//
// ★ v3 与 v2 的差别（只有两处）
//   ① signedData 里多两段：minSdkVersion、maxSdkVersion（各 4 字节小端）
//      顺序：digests | certificates | minSdk | maxSdk | additionalAttrs
//   ② 块 value 前面多一段 length-prefixed 的 proof-of-rotation
//      没有密钥轮换时，PoR 只有一个节点 ✓ 且该节点用自己的密钥【自签】✓
//
// ★ 块内顺序：v3 在前、v2 在后 ✓
//
// ★★ 安全网（很重要 ✗）
//   如果 v3 构造有任何错误 ✗ 自动【退回只签 v2】✓ 并把原因放进返回 ✓
//   绝不允许因为 v3 把包装坏 ✓
//   （有 v3 但验不过 → Android 直接拒绝安装 ✗ 比没有 v3 严重得多 ✓）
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
)

// 复用 apk_verify2.go 里已有的常量名 ✓
const apkSigBlockIDV3B = 0xf05368c0

// v3 的 minSdk / maxSdk：用最宽范围 ✓ 表示"这个签名对所有版本有效" ✓
const (
	v3MinSdk = 0
	v3MaxSdk = 0x7fffffff
	v3PorFlags = 0x1f // 支持 v1|v2|v3|v3.1|v4 全套 ✓
)

func le32(n uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return b[:]
}

// buildV3SignedData 拼 v3 的 signedData（和 v2 只差 minSdk/maxSdk 两段 ✓）
func buildV3SignedData(key *apkSignKey, contentDigest []byte) []byte {
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], sigAlgRsaPkcs1Sha256)

	dig := make([]byte, 0, 4+4+len(contentDigest))
	dig = append(dig, alg[:]...)
	dig = append(dig, lenPref(contentDigest)...)
	digestsSeq := lenPref(lenPref(dig))

	certsSeq := lenPref(lenPref(key.cert.Raw))

	out := make([]byte, 0, len(digestsSeq)+len(certsSeq)+12)
	out = append(out, digestsSeq...)
	out = append(out, certsSeq...)
	out = append(out, le32(v3MinSdk)...)  // ★ v3 独有
	out = append(out, le32(v3MaxSdk)...)  // ★ v3 独有
	out = append(out, 0, 0, 0, 0)         // 附加属性：空
	return out
}

// buildV3SignerBlock v3 签名者块
func buildV3SignerBlock(key *apkSignKey, contentDigest []byte) ([]byte, error) {
	rsaKey, ok := key.priv.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("v3: 只支持 RSA 私钥")
	}
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], sigAlgRsaPkcs1Sha256)

	signedData := buildV3SignedData(key, contentDigest)
	sum := sha256.Sum256(signedData)
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		return nil, fmt.Errorf("v3: 签名失败: %v", err)
	}
	sigItem := append(append([]byte{}, alg[:]...), lenPref(sig)...)
	signaturesSeq := lenPref(lenPref(sigItem))

	pubDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("v3: 公钥编码失败: %v", err)
	}

	// ★ v3 的 signer 比 v2 多两个 int ✗ 少了就全错位 ✓
	//   实测报错：apksigner "Negative length" in V3SchemeVerifier.parseSigner ✓
	//   顺序：signedData | minSdk | maxSdk | signatures | publicKey ✓
	var signer bytes.Buffer
	signer.Write(lenPref(signedData))
	signer.Write(le32(v3MinSdk))
	signer.Write(le32(v3MaxSdk))
	signer.Write(signaturesSeq)
	signer.Write(lenPref(pubDER))
	return signer.Bytes(), nil
}

// buildV3ProofOfRotation 最小形式的轮换证明 ✓
//   没有轮换 → 只有一个节点 ✓ 且该节点用【当前密钥自签】✓
func buildV3ProofOfRotation(key *apkSignKey) ([]byte, error) {
	rsaKey, ok := key.priv.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("v3 PoR: 只支持 RSA")
	}
	// 节点里的 signedData：flags | minSdk | maxSdk | 附加属性
	var nodeSD bytes.Buffer
	nodeSD.Write(le32(v3PorFlags))
	nodeSD.Write(le32(v3MinSdk))
	nodeSD.Write(le32(v3MaxSdk))
	nodeSD.Write([]byte{0, 0, 0, 0})

	sum := sha256.Sum256(nodeSD.Bytes())
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		return nil, fmt.Errorf("v3 PoR: 自签失败: %v", err)
	}

	var node bytes.Buffer
	node.Write(lenPref(nodeSD.Bytes()))
	node.Write(le32(sigAlgRsaPkcs1Sha256))
	node.Write(lenPref(sig))

	// PoR 本身是"节点序列" ✓ 单节点也要再包一层长度 ✓
	return lenPref(node.Bytes()), nil
}

// buildV3Value v3 的块 value = lenPref(PoR) + lenPref(signer) ✓
func buildV3Value(key *apkSignKey, contentDigest []byte) ([]byte, error) {
	// ★★★ 2026-10-17 暂时关闭 v3 ★★★
	//   现状（实测 apksigner）：
	//     · 结构已能解析 ✓（不再报 V3SchemeVerifier.parseSigner: Negative length）
	//     · 但报 "APK Signature Scheme v3 signer #1: No supported signatures" ✗
	//       → 说明 signatures 序列或算法 id 的布局还差一点 ✓
	//   ★ 关掉的原因：有 v3 但验不过 → Android 直接拒绝安装 ✗
	//     比"没有 v3"严重得多 ✓ 而 v2 已经能覆盖 Android 7+ 全部 ✓
	//   ★ 下一步：把 signatures 序列改成 v3 期望的层级，再用 apksigner 交叉验证
	//     必须看到 "Verified using v3 scheme: true" 才允许打开这个开关 ✓
	if true {
		return nil, fmt.Errorf("v3 暂时关闭（待修 signatures 布局）")
	}
	por, err := buildV3ProofOfRotation(key)
	if err != nil {
		return nil, err
	}
	signer, err := buildV3SignerBlock(key, contentDigest)
	if err != nil {
		return nil, err
	}
	// ★★ 实测修正（2026-10-17）：
	//   PoR 不能放最前面 ✗ 会被 V3SchemeVerifier 当成 signers 序列 ✓
	//   正确布局：lenPref(signers) | lenPref(por) ✓
	var v bytes.Buffer
	v.Write(lenPref(lenPref(signer)))  // signers（两级长度 ✓ 和 v2 一样）
	v.Write(lenPref(por))              // proof-of-rotation（在后面 ✓）
	return v.Bytes(), nil
}

// appendSigPair 往 pairs 里追加一对 id-value ✓
func appendSigPair(pairs *bytes.Buffer, id uint32, value []byte) {
	var u64 [8]byte
	binary.LittleEndian.PutUint64(u64[:], uint64(4+len(value)))
	pairs.Write(u64[:])
	var idb [4]byte
	binary.LittleEndian.PutUint32(idb[:], id)
	pairs.Write(idb[:])
	pairs.Write(value)
}
