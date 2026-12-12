package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var licenseCachePath = "/data/adb/locamcp-mcp/license.dat"

// deviceCode：给买家看的短设备码（8 位，去掉易混字符）；买卡时把它给作者即可锁定到本机
func deviceCode() string {
	h := sha256.Sum256([]byte("locamcp-dev|" + deviceID()))
	var alpha = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		out[i] = alpha[int(h[i])%len(alpha)]
	}
	return string(out)
}

// prettyDev：设备码分组显示，方便买家手抄（A3K9-2F7Q）
func prettyDev(s string) string {
	s = normalizeDevice(s)
	if len(s) != 8 {
		return s
	}
	return s[:4] + "-" + s[4:]
}

// normalizeDevice：统一大写、去掉分隔符
func normalizeDevice(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "\u3000", "")
	return s
}

// splitBind：卡密@设备码 → 拆分；没有 @ 就是普通卡密（不绑设备）
func splitBind(s string) (string, string) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "@"); i >= 0 {
		return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
	}
	return s, ""
}

var deviceIDPath = "/data/adb/locamcp-mcp/device.id"

var (
	cacheSecret = "LocaMCP-cache-secret-7f3a9c-xiaoe2026"
	msgCached   = "已从本地缓存恢复激活（离线可用）"
	msgCleared  = "已清除本地激活缓存"
	msgDeact    = "卡密已被停用，本地缓存已清除"
)

type licenseCache struct {
	Card     string `json:"card"`
	Level    string `json:"level"`
	ExpText  string `json:"expText"`
	ExpEpoch int64  `json:"expEpoch"`
	Ts       int64  `json:"ts"`
	Bind     string `json:"bind,omitempty"`
	Sig      string `json:"sig"`
}

func deviceID() string {
	// ★★★ 2026-10-17 重大修复（作者实测"重启后 activated=false"✓）★★★
	//
	// 原来的顺序：getprop → ro.serialno → 文件 → 随机生成
	// 问题：前两个在【不同时机返回值可能不同】✗
	//   （开机早期 / 权限未就绪 / APatch 环境下都可能拿到空或变体 ✓）
	// → deviceID() 变化 ✗
	// → license.dat 里的 cacheSig 是 HMAC(…+deviceID()) ✓ 立刻失配 ✓
	// → loadLicenseCache() 判定签名不对 →【删掉文件】✗✓
	// → 用户看到 activated=false，必须重新输卡密 ✓
	//
	// 现在：★ 优先用【已持久化的文件】✓ 只要写过一次就永远稳定 ✓
	if b, err := os.ReadFile(deviceIDPath); err == nil && len(b) > 0 {
		return strings.TrimSpace(string(b))
	}
	// 文件还没有（首次运行）→ 依次尝试系统来源，拿到就立刻落盘 ✓
	if out := strings.TrimSpace(runShell("settings get secure android_id 2>/dev/null", 8).Stdout); out != "" && out != "null" {
		os.MkdirAll(filepath.Dir(deviceIDPath), 0o700)
		os.WriteFile(deviceIDPath, []byte(out), 0o600)
		return out
	}
	if sn := strings.TrimSpace(property("ro.serialno")); sn != "" {
		os.MkdirAll(filepath.Dir(deviceIDPath), 0o700)
		os.WriteFile(deviceIDPath, []byte(sn), 0o600)
		return sn
	}
	// 都拿不到 → 随机生成并落盘 ✓ 之后就一直用它 ✓
	buf := make([]byte, 16)
	rand.Read(buf)
	id := hex.EncodeToString(buf)
	os.MkdirAll(filepath.Dir(deviceIDPath), 0o700)
	os.WriteFile(deviceIDPath, []byte(id), 0o600)
	return id
}

func cacheSig(c licenseCache) string {
	mac := hmac.New(sha256.New, []byte(cacheSecret+"|"+deviceID()))
	fmt.Fprintf(mac, "%s|%s|%d|%s|%d", c.Card, c.Level, c.ExpEpoch, c.ExpText, c.Ts)
	return hex.EncodeToString(mac.Sum(nil))
}

func saveLicenseCache(card, expText string, expEpoch int64, level string) {
	os.MkdirAll(filepath.Dir(licenseCachePath), 0o700)
	licState.Lock()
	bd := licState.bound
	licState.Unlock()
	c := licenseCache{Card: card, Level: level, ExpText: expText, ExpEpoch: expEpoch, Ts: time.Now().Unix(), Bind: bd}
	c.Sig = cacheSig(c)
	b, _ := json.Marshal(c)
	tmp := licenseCachePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		os.Rename(tmp, licenseCachePath)
	}
}

func clearLicenseCache() { os.Remove(licenseCachePath) }

func loadLicenseCache() bool {
	b, err := os.ReadFile(licenseCachePath)
	if err != nil {
		return false
	}
	var c licenseCache
	if json.Unmarshal(b, &c) != nil || c.Card == "" {
		clearLicenseCache()
		return false
	}
	if c.Sig != cacheSig(c) {
		clearLicenseCache()
		return false
	}
	if c.Level == "" {
		// 迁移：旧版本可能把明文卡密写进了文件 → 立刻改写成指纹（保持等级/到期不变）
		if !strings.HasPrefix(c.Card, "sha256:") && !strings.HasPrefix(c.Card, "SHA256:") {
			hashed := cardHash(c.Card)
			saveLicenseCache(hashed, c.ExpText, c.ExpEpoch, c.Level)
			c.Card = hashed
		}

		c.Level = "glory"
	}
	licState.Lock()
	licState.active = true
	licState.card = c.Card
	licState.level = c.Level
	licState.expText = c.ExpText
	licState.expEpoch = c.ExpEpoch
	licState.switchOn = true
	licState.bound = c.Bind
	licState.lastCheck = c.Ts
	licState.Unlock()
	return true
}

func licCard() string {
	licState.Lock()
	defer licState.Unlock()
	return licState.card
}

func init() {
	reg(&Tool{Name: "card_logout", Description: "清除本地卡密激活缓存（购买请联系QQ<YOUR_QQ>）", InputSchema: obj(), Handler: toolCardLogout})

	go func() {
		loadLicenseCache()
		time.Sleep(5 * time.Second)
		body, err := fetchLicense()
		if err != nil {
			return
		}
		d, perr := parseLicense(body)
		if perr != nil {
			return
		}
		licState.Lock()
		card := licState.card
		active := licState.active
		licState.Unlock()
		if !active {
			return
		}
		effKey, okC := matchCard(d, card)
		if !d.switchOn || !okC {
			// 宽限期：清单异常/卡被误删时，不要立刻停掉已激活的买家（避免大规模误伤）
			// 上次校验成功后 7 天内继续放行；超过宽限期才真正停用
			const graceDays = 7
			last := licState.lastCheck
			fresh := last > 0 && time.Now().Unix()-last < int64(graceDays)*86400
			if fresh {
				eventsAdd("license", "本轮授权校验未通过，已进入 7 天宽限期（不影响使用）；请确认卡密是否还在清单里")
				// 刷新一次心跳时间，避免长期未联网时被误判
				licState.Lock()
				cd, lv, et, ee := licState.card, licState.level, licState.expText, licState.expEpoch
				licState.Unlock()
				if cd != "" {
					saveLicenseCache(cd, et, ee, lv)
				}
				return
			}
			clearLicenseCache()
			licState.Lock()
			licState.active = false
			licState.level = ""
			licState.Unlock()
			eventsAdd("license", "卡密已被下架/停用（且已超过 7 天宽限期），本机高级功能已关闭")
		} else if lv := d.levels[effKey]; lv != "" {
			// 校验通过 → 刷新心跳时间（这样宽限期从最近一次成功校验开始算）
			saveLicenseCache(card, licState.expText, licState.expEpoch, lv)
			licState.Lock()
			licState.level = lv
			licState.Unlock()
		} else {
			saveLicenseCache(card, licState.expText, licState.expEpoch, licState.level)
		}
	}()
}

func toolCardLogout(Args) (string, bool) {
	clearLicenseCache()
	licState.Lock()
	licState.active = false
	licState.card = ""
	licState.level = ""
	licState.expText = ""
	licState.expEpoch = 0
	licState.Unlock()
	return jsonString(map[string]any{"ok": true, "message": msgCleared, "contact": "QQ<YOUR_QQ>"}), false
}

var _ = msgCached
var _ = msgDeact
