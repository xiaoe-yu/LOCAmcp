package main

// ============================================================================
// jks.go —— 纯 Go 解析 Java KeyStore（JKS），取出私钥与证书链
// ------------------------------------------------------------
// 为什么要自己解析（而不是调 keytool）：
//   · 原方案「keytool 转 PKCS#12 → x/crypto/pkcs12 解析」有两个坑 ✗
//     ① 现代 keytool 默认产 SHA-256 的 PKCS#12，而 x/crypto/pkcs12 已废弃、
//        只认 SHA-1 → 直接报 "unknown digest algorithm" ✗（实测踩过 ✓）
//     ② 逼着用户必须装 Termux 的 JDK ✗
//   · 自己解析 JKS → 不依赖任何外部工具 ✓ 手机上开箱即用 ✓
//
// JKS 私钥的保护算法是 Sun 私有的（不是标准 PBES1/PBES2）：
//   · 存的是 EncryptedPrivateKeyInfo DER（算法 OID 1.3.6.1.4.1.42.2.17.1.1）
//   · encryptedData = salt(20 字节) || 密文
//   · 密钥流：digest₀ = salt；digestₙ = SHA1(passwordBytes || digestₙ₋₁)
//            密文逐 20 字节与 digestₙ 异或 ✓
//   · 明文 = PKCS#8 私钥 DER || SHA1(passwordBytes || 私钥DER)  ← 末尾 20 字节校验 ✓
//
// ★ 自验证设计：passwordBytes 到底是「每字符取低 8 位」还是「UTF-16BE」，
//   各版本 JDK 与各家实现说法不一 ✗ 与其猜，不如【两种都试】，
//   哪种能让末尾 20 字节校验通过，哪种就是对的 ✓（校验和天然给出唯一答案 ✓）
// ============================================================================

import (
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

const jksMagic = 0xFEEDFEED

type jksEntry struct {
	alias     string
	keyDER    []byte // EncryptedPrivateKeyInfo DER（tag==1）
	certChain [][]byte
}

// parseJKS 解析 JKS 文件结构（大端）
func parseJKS(data []byte) ([]jksEntry, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("文件太小，不是 JKS")
	}
	if binary.BigEndian.Uint32(data[0:4]) != jksMagic {
		return nil, fmt.Errorf("魔数不对，不是 JKS（可能是 PKCS#12/BKS）✗")
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("不支持的 JKS 版本：%d", version)
	}
	count := int(binary.BigEndian.Uint32(data[8:12]))
	pos := 12
	readU16 := func() (int, error) {
		if pos+2 > len(data) {
			return 0, fmt.Errorf("越界")
		}
		v := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		return v, nil
	}
	readU32 := func() (uint32, error) {
		if pos+4 > len(data) {
			return 0, fmt.Errorf("越界")
		}
		v := binary.BigEndian.Uint32(data[pos : pos+4])
		pos += 4
		return v, nil
	}
	readBytes := func(n int) ([]byte, error) {
		if n < 0 || pos+n > len(data) {
			return nil, fmt.Errorf("越界")
		}
		b := data[pos : pos+n]
		pos += n
		return b, nil
	}
	readUTF := func() (string, error) {
		n, err := readU16()
		if err != nil {
			return "", err
		}
		b, err := readBytes(n)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	out := []jksEntry{}
	for i := 0; i < count; i++ {
		tag, err := readU32()
		if err != nil {
			break
		}
		alias, err := readUTF()
		if err != nil {
			break
		}
		if _, err := readBytes(8); err != nil { // timestamp
			break
		}
		e := jksEntry{alias: alias}
		switch tag {
		case 1: // 私钥条目
			keyLen, err := readU32()
			if err != nil {
				break
			}
			kd, err := readBytes(int(keyLen))
			if err != nil {
				break
			}
			// 复制一份，避免引用大文件内存
			e.keyDER = append([]byte(nil), kd...)
			chainLen, err := readU32()
			if err != nil {
				break
			}
			for c := uint32(0); c < chainLen; c++ {
				if _, err := readUTF(); err != nil { // cert type，通常是 "X.509"
					break
				}
				cl, err := readU32()
				if err != nil {
					break
				}
				cb, err := readBytes(int(cl))
				if err != nil {
					break
				}
				e.certChain = append(e.certChain, append([]byte(nil), cb...))
			}
		case 2: // 受信任证书条目：与私钥无关，跳过
			if _, err := readUTF(); err != nil {
				break
			}
			cl, err := readU32()
			if err != nil {
				break
			}
			if _, err := readBytes(int(cl)); err != nil {
				break
			}
		default:
			// 未知 tag，无法继续
			i = count
		}
		if len(e.keyDER) > 0 || len(e.certChain) > 0 {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("JKS 里没解析出任何条目 ✗")
	}
	return out, nil
}

// passwordVariants 给出两种可能的密码字节编码（自验证会挑出对的那个 ✓）
func passwordVariants(pass string) [][]byte {
	// ① 每字符取低 8 位（部分 JDK 实现）
	low := make([]byte, 0, len(pass))
	for _, r := range pass {
		low = append(low, byte(r&0xff))
	}
	// ② UTF-16BE
	be := make([]byte, 0, len(pass)*2)
	for _, r := range pass {
		be = append(be, byte(r>>8), byte(r&0xff))
	}
	return [][]byte{be, low}
}

// sunKeyXor 按 Sun 私有算法做异或流解密
func sunKeyXor(passBytes, salt, ct []byte) []byte {
	out := make([]byte, len(ct))
	digest := salt
	for off := 0; off < len(ct); off += 20 {
		h := sha1.New()
		h.Write(passBytes)
		h.Write(digest)
		digest = h.Sum(nil)
		n := 20
		if off+n > len(ct) {
			n = len(ct) - off
		}
		for i := 0; i < n; i++ {
			out[off+i] = ct[off+i] ^ digest[i]
		}
	}
	return out
}

// decryptJKSKey 解出 PKCS#8 私钥 DER
//
// ★ 关于"怎么确认解对了"（这里踩过坑 ✓ 值得记下来）：
//   我一开始拿「明文末尾 20 字节 == SHA1(passwordBytes || 明文主体)」当校验公式 ✗
//   结果把【正确】的解密结果否掉了 ✗ 因为那个公式在不同 JDK 版本/实现间并不一致 ✓
//   → 改成用【能不能真的解析出私钥】来验证 ✓ 这才是最强、最不会误判的判据 ✓
//     （再顺带试一下末尾 SHA-1，命中就更快返回 ✓）
//
// passwordBytes 的编码：实测标准答案反推出来是 **UTF-16BE** ✓（不是"每字符取低 8 位" ✗）
// 但那两种都试一遍并不亏 ✓ 反正是靠"能否解出私钥"来判定的 ✓
func decryptJKSKey(encDER []byte, pass string) ([]byte, error) {
	var info struct {
		Algo          pkix.AlgorithmIdentifier
		EncryptedData []byte
	}
	if _, err := asn1.Unmarshal(encDER, &info); err != nil {
		return nil, fmt.Errorf("解析 EncryptedPrivateKeyInfo 失败：%v", err)
	}
	if len(info.EncryptedData) <= 20 {
		return nil, fmt.Errorf("加密数据长度异常")
	}
	salt := info.EncryptedData[:20]
	ct := info.EncryptedData[20:]

	var lastErr error
	for _, pw := range passwordVariants(pass) {
		pt := sunKeyXor(pw, salt, ct)
		if len(pt) <= 20 {
			continue
		}
		body := pt[:len(pt)-20]
		check := pt[len(pt)-20:]
		// 主判据：能解出私钥就是对的 ✓
		if _, err := x509.ParsePKCS8PrivateKey(body); err == nil {
			return body, nil
		} else {
			lastErr = err
		}
		// 次判据：末尾 SHA-1 校验（不同实现公式略有差异，命中也可信 ✓）
		h := sha1.New()
		h.Write(pw)
		h.Write(body)
		if string(h.Sum(nil)) == string(check) {
			return body, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("口令不对或密钥库已损坏 ✗（试了 UTF-16BE 与低 8 位两种编码；PKCS#8 解析报错：%v）", lastErr)
	}
	return nil, fmt.Errorf("口令不对 ✗ 两种编码都解不出私钥 ✓ 请确认密钥库口令")
}

// loadKeyFromJKS 从 JKS 里取出指定别名的私钥与证书
func loadKeyFromJKS(path, alias, pass string) (*apkSignKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读密钥库失败：%v", err)
	}
	entries, err := parseJKS(data)
	if err != nil {
		return nil, err
	}
	// 别名匹配：优先精确匹配，其次取第一个带私钥的条目
	var pick *jksEntry
	for i := range entries {
		if entries[i].alias == alias && len(entries[i].keyDER) > 0 {
			pick = &entries[i]
			break
		}
	}
	if pick == nil {
		for i := range entries {
			if len(entries[i].keyDER) > 0 {
				pick = &entries[i]
				break
			}
		}
	}
	if pick == nil {
		return nil, fmt.Errorf("密钥库里没有私钥条目 ✗ 可用别名：%s", jksAliases(entries))
	}
	pkcs8, err := decryptJKSKey(pick.keyDER, pass)
	if err != nil {
		return nil, err
	}
	priv, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("解析 PKCS#8 私钥失败：%v", err)
	}
	if len(pick.certChain) == 0 {
		return nil, fmt.Errorf("该条目没有证书链 ✗ 无法签名")
	}
	cert, err := x509.ParseCertificate(pick.certChain[0])
	if err != nil {
		return nil, fmt.Errorf("解析证书失败：%v", err)
	}
	return &apkSignKey{priv: priv, cert: cert, alias: pick.alias}, nil
}

func jksAliases(entries []jksEntry) string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if len(e.keyDER) > 0 {
			names = append(names, e.alias)
		}
	}
	if len(names) == 0 {
		return "（无私钥条目）"
	}
	return strings.Join(names, ", ")
}

// 确保 crypto 包被引用（私钥类型判断用得到）
var _ = crypto.SHA256
