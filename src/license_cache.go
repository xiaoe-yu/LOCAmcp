package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"sync"
	"time"
)
// cardFpSalt 卡密指纹盐（混淆存放 ✓ 值与服务器一致 ✓）
var cardFpSalt = "locamcp-2026-xiaoe-loca-salt-v1"

// ---------------- 卡密指纹缓存（彻底摆脱 QQ 收藏依赖）----------------
//
// 服务器 /cards.json 只下发「卡密指纹」（sha256(盐+卡号)），不含明文卡号。
// 模块把它缓存到本地：服务器正常时走服务器（能真绑定设备），
// 服务器挂了就用本地缓存离线校验 —— 这样既不用依赖腾讯微云那份明文列表，
// 也不会因为服务器抖动就让买家激活不了。

var (
	cardCachePath = "/data/adb/locamcp-mcp/cards.cache.json"
	// cardFpSalt ★ 2026-09-25：改为混淆形式（明文盐+公开快照=可爆破弱卡密 ✗）
)

type fpCard struct {
	H   string `json:"h"`   // sha256(salt+card)
	Lv  string `json:"lv"`  // 等级
	Exp string `json:"exp"` // 到期
	Dev string `json:"dev"` // 已绑定设备（归一化，无横线）
}

type fpFile struct {
	V       int      `json:"v"`
	Updated string   `json:"updated"`
	Sv        string   `json:"sv,omitempty"`        // 服务端状态版本号：内容一变就变 ✓
	FetchedAt int64    `json:"fetchedAt,omitempty"`     // 本机拉取时间 ✓（服务端不下发 ✓）
	Cards   []fpCard `json:"cards"`
}

var (
	fpMu    sync.RWMutex
	fpCache *fpFile
)

func fpHash(card string) string {
	sum := sha256.Sum256([]byte(cardFpSalt + card))
	return hex.EncodeToString(sum[:])
}

// refreshCardCache 从服务器拉取指纹并落盘；成功返回 true
func refreshCardCache() bool {
	cli := newHTTPClient(15 * time.Second)
	resp, err := cli.Get(cardFpURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil || len(b) == 0 {
		return false
	}
	var f fpFile
	if json.Unmarshal(b, &f) != nil || len(f.Cards) == 0 {
		return false
	}
	fpMu.Lock()
	fpCache = &f
	fpMu.Unlock()
	// ★ 落盘时带上本机拉取时间 ✓（判断快照是否过期用 ✓）
	f.FetchedAt = time.Now().Unix()
	if nb, err := json.Marshal(&f); err == nil {
		_ = os.WriteFile(cardCachePath, nb, 0600)
	}
	return true
}

// loadCardCache 读取本地缓存（内存优先，其次磁盘）
func loadCardCache() *fpFile {
	fpMu.RLock()
	if fpCache != nil {
		c := fpCache
		fpMu.RUnlock()
		return c
	}
	fpMu.RUnlock()
	b, err := os.ReadFile(cardCachePath)
	if err != nil {
		return nil
	}
	var f fpFile
	if json.Unmarshal(b, &f) != nil || len(f.Cards) == 0 {
		return nil
	}
	fpMu.Lock()
	fpCache = &f
	fpMu.Unlock()
	return &f
}

// cardAuthOffline 用本地指纹缓存离线校验卡密
// 返回 (结果JSON, 是否已处理)；缓存里没有这张卡时返回 ("", false) → 调用方继续兜底
func cardAuthOffline(card string) (string, bool, bool) {
	f := loadCardCache()
	// ★★★ 2026-09-25 修（商业漏洞）：快照过期一律不用 ✗
	//   以前：快照是永不过期的全量名单 ✗ → 停卡后本地照样放行 ✗（能白嫖 ✗）
	//   现在：超过有效期（默认 24h）或拉不到 → 直接不认 ✓
	if !cardCacheFresh() {
		licLog("离线校验：快照缺失或已过期 → 拒绝使用（联网一次即可）")
		return "", false, false
	}
	if f == nil {
	if f == nil { licLog("离线校验：无缓存") }
		return "", false, false
	}
	h := fpHash(card)
	licLog("离线校验 card=" + card + " hash前缀=" + h[:8] + " 缓存条数=" + strconv.Itoa(len(f.Cards)))
	for _, c := range f.Cards {
		if c.H != h {
			continue
		}
		pd, pg, qq := prices()
		// 到期判断
		epoch := parseExpiry(c.Exp)
		if epoch > 0 && time.Now().Unix() > epoch {
			return jsonString(map[string]any{"error": licExpPrefix + c.Exp, "contact": "QQ" + qq}), true, true
		}
		// 设备判断（服务器已经绑过的话，离线也要拦住换机）
		mine := deviceCode()
		if c.Dev != "" && normalizeDevice(c.Dev) != mine {
			return jsonString(map[string]any{
				"error":       "此卡密已绑定设备 " + prettyDev(c.Dev) + "，本机设备码 " + prettyDev(mine) + "。换机请联系作者解绑",
				"boundDevice": prettyDev(c.Dev),
				"deviceCode":  prettyDev(mine),
				"contact":     "QQ" + qq,
			}), true, true
		}
		lv := c.Lv
		if lv == "" {
			lv = "diamond"
		}
		exp := c.Exp
		if exp == "" {
			exp = "永久"
		}
		licState.Lock()
		licState.active = true
		licState.viaFallback = false
		licState.card = card
		licState.level = lv
		licState.expText = exp
		licState.expEpoch = epoch
		licState.switchOn = true
		licState.lastCheck = time.Now().Unix()
		licState.Unlock()
		licLog("离线校验：命中并激活")
		saveLicenseCache(cardHash(card), exp, epoch, lv)
		return jsonString(map[string]any{
			"ok": true, "message": licActOK + "（离线校验）", "cardTail": cardTail(card),
			"deviceCode": prettyDev(mine), "boundDevice": prettyDev(c.Dev),
			"level": lv, "levelName": levelName(lv), "expire": exp,
			"priceDiamond": pd, "priceGlory": pg, "contact": "QQ" + qq,
		}), false, true
	}
	licLog("离线校验：缓存里没有这张卡")
	return "", false, false
}


// licLog 简单日志（写进模块日志目录，失败就算了）
func licLog(s string) {
	f, err := os.OpenFile("/data/adb/locamcp-mcp/logs/license.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(time.Now().Format("2006-01-02 15:04:05") + " " + s + "\n")
}
