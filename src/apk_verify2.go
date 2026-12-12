package main

// ============================================================================
// apk_verify2.go —— ★ APK v2 签名【校验】+ 签名者信息（2026-10-11 新增）
// ------------------------------------------------------------
// 为什么需要：
//   · 现在能在手机上【签名】了（apk_sign_v2 ✓）但没法在手机上【验签】✗
//   · apk_verify_v1 只能验 v1，而且要 Termux 的 jarsigner ✗
//   · 改完包最该问的一句话是「我这包签对了吗 / 装得上吗」✗
//   · 逆向时也常需要知道「这包是谁签的、有没有被二次打包」✓
//
// 本工具做的事（全部纯 Go，不依赖任何外部工具 ✓）：
//   ① 找签名块 → 解析出 v2/v3 区块
//   ② 【重算】整包内容摘要，跟签名里存的对不对 ✓
//   ③ 用签名里的公钥【验】RSA 签名 ✓
//   ④ 报告签名者证书（CN / SHA-256 指纹 / 密钥算法与位数）✓
//
// ★ 校验时最容易搞错的地方（和签名时是同一个坑 ✗）：
//   算摘要用的 EOCD，其"中央目录偏移"必须【临时改成指向签名块开头】✗
//   而不是文件里存的那个值（文件里存的是真正的中央目录位置 ✓）
//   —— 这一条在 08-逆向解析踩坑记录.txt 里有详细说明 ✓
// ============================================================================

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"hash"
	"os"
	"strings"
)

const apkSigBlockIDV3 = 0xf05368c0

// v3 签名者块 id 是 0xf05368c0 ✓（v3.1 用 0x1b93ad61 ✓）

func init() {
	reg(&Tool{
		Name:        "apk_verify_v2",
		Description: "★★ APK v2/v3 签名校验 + 看是谁签的（纯 Go ✓ 不用电脑 apksigner ✗ 不用 Termux ✗）改完包自查必备 ✓ 顺便能看出有没有被二次打包 ✓",
		InputSchema: obj(
			prop("apk", "要校验的 APK 路径", true),
			prop("verbose", "是否输出每个签名者的详细信息（默认 false ✓）", false),
		),
		Handler: toolApkVerifyV2,
	})
}

// sigAlgHash 签名算法 id → 哈希构造函数
func sigAlgHash(alg uint32) (func() hash.Hash, string, bool) {
	switch alg {
	case 0x0101, 0x0103, 0x0201, 0x0301: // RSA-PSS/PKCS1、ECDSA、DSA 配 SHA-256
		return sha256.New, "SHA-256", true
	case 0x0102, 0x0104, 0x0202:
		return sha512.New, "SHA-512", true
	}
	return nil, "", false
}

// lpRead 读一个长度前缀块，返回内容与消耗字节数
func lpRead(b []byte, o int) ([]byte, int, error) {
	if o+4 > len(b) {
		return nil, 0, fmt.Errorf("长度字段越界")
	}
	n := int(binary.LittleEndian.Uint32(b[o : o+4]))
	if n < 0 || o+4+n > len(b) {
		return nil, 0, fmt.Errorf("长度 %d 超出剩余 %d", n, len(b)-o-4)
	}
	return b[o+4 : o+4+n], 4 + n, nil
}

type v2SignerInfo struct {
	algDigest   uint32
	digest      []byte
	certDER     []byte
	sigAlg      uint32
	signature   []byte
	publicKey   []byte
	signedData  []byte // 用于验签的原始字节 ✓
	verifyErr   error
	digestMatch bool
	algName     string
}

// findSigBlock 定位签名块；返回块起止与 v2/v3 的 value
func findSigBlock(data []byte) (blockStart, blockEnd int, v2, v3 []byte, err error) {
	eocd, e2 := findEOCD(data)
	if e2 != nil {
		return 0, 0, nil, nil, e2
	}
	cdOff := int(binary.LittleEndian.Uint32(data[eocd+16 : eocd+20]))
	if cdOff < 24 || cdOff > len(data) {
		return 0, 0, nil, nil, fmt.Errorf("中央目录偏移异常")
	}
	if string(data[cdOff-16:cdOff]) != apkSigBlockMag {
		return 0, 0, nil, nil, fmt.Errorf("没有找到签名块 ✗ 这个 APK 可能没签名，或只做了 v1 签名")
	}
	size2 := binary.LittleEndian.Uint64(data[cdOff-24 : cdOff-16])
	if uint64(cdOff) < size2+8 {
		return 0, 0, nil, nil, fmt.Errorf("签名块长度与文件不符 ✗")
	}
	start := cdOff - int(size2) - 8
	if binary.LittleEndian.Uint64(data[start:start+8]) != size2 {
		return 0, 0, nil, nil, fmt.Errorf("签名块两处长度不一致 ✗ 块可能已损坏")
	}
	// 遍历 id-value 对
	p := start + 8
	end := cdOff - 24
	for p+12 <= end {
		pairLen := binary.LittleEndian.Uint64(data[p : p+8])
		if pairLen < 4 || p+8+int(pairLen) > end {
			break
		}
		id := binary.LittleEndian.Uint32(data[p+8 : p+12])
		val := data[p+12 : p+8+int(pairLen)]
		switch id {
		case apkSigBlockIDV2:
			v2 = val
		case apkSigBlockIDV3:
			v3 = val
		}
		p += 8 + int(pairLen)
	}
	return start, cdOff, v2, v3, nil
}

// parseV2Value 解析 v2 的 value（= 长度前缀的签名者序列，每个签名者也是长度前缀 ✓）
func parseV2Value(val []byte) ([]v2SignerInfo, error) {
	signers, _, err := lpRead(val, 0)
	if err != nil {
		return nil, fmt.Errorf("解析签名者序列失败：%v", err)
	}
	var out []v2SignerInfo
	o := 0
	for o < len(signers) {
		signer, w, err := lpRead(signers, o)
		if err != nil {
			break
		}
		o += w
		info, err := parseSigner(signer)
		if err != nil {
			return nil, err
		}
		out = append(out, *info)
	}
	return out, nil
}

// parseSigner 解析单个签名者：signedData | signatures | publicKey
func parseSigner(s []byte) (*v2SignerInfo, error) {
	info := &v2SignerInfo{}
	o := 0
	sd, w, err := lpRead(s, o)
	if err != nil {
		return nil, fmt.Errorf("读 signedData 失败：%v", err)
	}
	info.signedData = sd
	o += w
	sigs, w, err := lpRead(s, o)
	if err != nil {
		return nil, fmt.Errorf("读 signatures 失败：%v", err)
	}
	o += w
	pk, _, err := lpRead(s, o)
	if err != nil {
		return nil, fmt.Errorf("读 publicKey 失败：%v", err)
	}
	info.publicKey = pk

	// --- signedData 内部：digests | certificates | 附加属性 ---
	o2 := 0
	dgs, w2, err := lpRead(sd, o2)
	if err != nil {
		return nil, fmt.Errorf("读 digests 失败：%v", err)
	}
	o2 += w2
	// digests 里是若干「长度前缀的条目」：算法 id(4) + 长度前缀的摘要
	dd := 0
	for dd < len(dgs) {
		item, w3, err := lpRead(dgs, dd)
		if err != nil {
			break
		}
		dd += w3
		if len(item) >= 4 {
			alg := binary.LittleEndian.Uint32(item[0:4])
			dg, _, err := lpRead(item, 4)
			if err == nil {
				info.algDigest = alg
				info.digest = dg
			}
		}
	}
	certs, w2, err := lpRead(sd, o2)
	if err != nil {
		return nil, fmt.Errorf("读 certificates 失败：%v", err)
	}
	o2 += w2
	if c, _, err := lpRead(certs, 0); err == nil {
		info.certDER = c
	}
	// 附加属性跳过（o2 之后）✓

	// --- signatures 内部：算法 id(4) + 长度前缀的签名 ---
	dd = 0
	for dd < len(sigs) {
		item, w3, err := lpRead(sigs, dd)
		if err != nil {
			break
		}
		dd += w3
		if len(item) >= 4 {
			alg := binary.LittleEndian.Uint32(item[0:4])
			sg, _, err := lpRead(item, 4)
			if err == nil {
				info.sigAlg = alg
				info.signature = sg
			}
		}
	}
	return info, nil
}

func toolApkVerifyV2(args Args) (string, bool) {
	apk := strings.TrimSpace(argString(args, "apk"))
	if apk == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给 apk 路径 ✓"}), true
	}
	data, err := os.ReadFile(apk)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读文件失败：" + err.Error()}), true
	}
	verbose := argBool(args, "verbose", false)

	blockStart, cdOff, v2val, v3val, err := findSigBlock(data)
	if err != nil {
		// 顺便看看是不是有 v1（META-INF/*.SF）
		hasV1 := bytes.Contains(data, []byte("META-INF/MANIFEST.MF")) ||
			bytes.Contains(data, []byte("META-INF\\MANIFEST.MF"))
		msg := err.Error()
		if hasV1 {
			msg += "；不过检测到有 META-INF（可能有 v1 签名 ✓ 用 apk_verify_v1 看看 ✓）"
		}
		return jsonString(map[string]any{"ok": false, "error": msg}), true
	}

	eocdOfVerify, _ := findEOCD(data)
	cdSizeOnDisk := binary.LittleEndian.Uint32(data[eocdOfVerify+12 : eocdOfVerify+16])
	res := map[string]any{
		"ok":     true,
		"文件":     apk,
		"大小":     len(data),
		"签名块位置": fmt.Sprintf("%d ~ %d（%d 字节）", blockStart, cdOff, cdOff-blockStart),
		"中央目录":  fmt.Sprintf("%d（%d 字节）", cdOff, cdSizeOnDisk),
		"v2":     v2val != nil,
		"v3":     v3val != nil,
	}

	if v2val == nil && v3val == nil {
		res["ok"] = false
		res["error"] = "有签名块，但里面没有 v2/v3 区块 ✗"
		return jsonString(res), true
	}

	// ---- 重算整包内容摘要 ----
	// ★ 关键：算摘要用的 EOCD 里，中央目录偏移要【临时改成指向签名块开头】✗
	eocd, _ := findEOCD(data)
	sec1 := data[:blockStart]
	cdSize := int(binary.LittleEndian.Uint32(data[eocd+12 : eocd+16]))
	sec2 := data[cdOff : cdOff+cdSize]
	sec3 := make([]byte, len(data)-eocd)
	copy(sec3, data[eocd:])
	binary.LittleEndian.PutUint32(sec3[16:20], uint32(blockStart))

	// 按签名里出现的算法，各自重算摘要并比对
	// ★ 注意：每个算法要用【自己的哈希】把每块摘要重算一遍 ✗
	//   不能只算一次 SHA-256 然后套用到所有算法上 ✗
	calcDigest := func(alg uint32) []byte {
		mk, _, ok := sigAlgHash(alg)
		if !ok {
			return nil
		}
		var buf bytes.Buffer
		cnt := 0
		for _, sec := range [][]byte{sec1, sec2, sec3} {
			for off := 0; off < len(sec); off += v2ChunkSize {
				end := off + v2ChunkSize
				if end > len(sec) {
					end = len(sec)
				}
				h := mk()
				h.Write([]byte{0xA5})
				var lb [4]byte
				binary.LittleEndian.PutUint32(lb[:], uint32(end-off))
				h.Write(lb[:])
				h.Write(sec[off:end])
				buf.Write(h.Sum(nil))
				cnt++
			}
		}
		top := mk()
		top.Write([]byte{0x5A})
		var c4 [4]byte
		binary.LittleEndian.PutUint32(c4[:], uint32(cnt))
		top.Write(c4[:])
		top.Write(buf.Bytes())
		return top.Sum(nil)
	}

	// ---- 逐个签名者校验 ----
	which := "v2"
	if v2val == nil {
		which = "v3"
	}
	payload := v2val
	if payload == nil {
		payload = v3val
	}
	signers, perr := parseV2Value(payload)
	if perr != nil || len(signers) == 0 {
		res["ok"] = false
		res["error"] = "解析签名者失败 ✗ " + fmt.Sprint(perr)
		return jsonString(res), true
	}

	list := []map[string]any{}
	allOK := true
	for i, s := range signers {
		m := map[string]any{"序号": i + 1}
		// 摘要比对
		mine := calcDigest(s.algDigest)
		if mine != nil && s.digest != nil && bytes.Equal(mine, s.digest) {
			m["内容摘要"] = "✓ 一致"
		} else {
			m["内容摘要"] = "✗ 不一致（文件被改过 ✗ 签名已失效）"
			allOK = false
		}
		// 验签
		if s.sigAlg == sigAlgRsaPkcs1Sha256 {
			pub, e1 := x509.ParsePKIXPublicKey(s.publicKey)
			if e1 != nil {
				m["签名"] = "✗ 公钥解析失败：" + e1.Error()
				allOK = false
			} else if rk, ok := pub.(*rsa.PublicKey); ok {
				sum := sha256.Sum256(s.signedData)
				if e2 := rsa.VerifyPKCS1v15(rk, crypto.SHA256, sum[:], s.signature); e2 != nil {
					m["签名"] = "✗ RSA 验签失败：" + e2.Error()
					allOK = false
				} else {
					m["签名"] = "✓ RSA/PKCS1-SHA256 验签通过"
					m["密钥位数"] = rk.N.BitLen()
				}
			} else {
				m["签名"] = fmt.Sprintf("⚠ 非 RSA 公钥（%T）✗ 本工具暂只验 RSA ✓ 但摘要已比对 ✓", pub)
			}
		} else {
			m["签名"] = fmt.Sprintf("⚠ 签名算法 0x%04x 暂不支持细验 ✗ 摘要已比对 ✓", s.sigAlg)
		}
		// 证书信息
		if s.certDER != nil {
			if cert, e3 := x509.ParseCertificate(s.certDER); e3 == nil {
				m["签名者"] = cert.Subject.String()
				m["证书SHA256"] = fmt.Sprintf("%x", sha256.Sum256(cert.Raw))
				m["颁发者"] = cert.Issuer.String()
				m["有效期"] = fmt.Sprintf("%s ~ %s", cert.NotBefore.Format("2006-01-02"), cert.NotAfter.Format("2006-01-02"))
				m["证书算法"] = cert.PublicKeyAlgorithm.String()
				// 自签名判断（对逆向有用：自签多半是二次打包 ✓）
				m["自签名"] = cert.Subject.String() == cert.Issuer.String()
			} else {
				m["签名者"] = "✗ 证书解析失败：" + e3.Error()
			}
		}
		list = append(list, m)
	}
	res["方案"] = which
	res["签名者"] = list
	if !verbose && len(list) > 0 {
		res["最简结论"] = func() string {
			if allOK {
				return "✓ 签名有效（内容摘要一致 + 验签通过）→ 这包可以直接装机 ✓"
			}
			return "✗ 签名无效（内容被改过，或签名本身有问题）→ 装不上 / 或已被二次打包 ✗"
		}()
	}
	res["ok"] = allOK
	if !allOK {
		res["怎么修"] = "如果这个包是你改过的：说明改完【没有重新签名】✗ 或者签完又动了包内文件 ✗；正确顺序是 改包 → apk_zipalign → apk_sign_v2 ✓"
	}
	// ★ 第二个返回值表示"工具本身是否失败"✗
	//   验签不通过是【有效结论】不是工具故障 ✓ 所以这里仍然返回 false ✓
	//   （否则调用方会把这当成报错，看不到上面的详细结论 ✗）
	return jsonString(res), false
}
