package main

// ============================================================================
// license_revalidate.go —— 授权复核（2026-09-25 修商业漏洞）
// ----------------------------------------------------------------------------
// ★ 漏洞：cards.cache.json 是"全量快照"而且"永不过期"
//   → 卡被停用后，本地照样放行 ✗（老用户停卡还能一直白嫖 ✗✗）
// ★ 本文件做三件事：
//   ① 快照有有效期（默认 24h）：过期强制重拉；拉不到 = 不认 ✓
//   ② 定期向服务端复核当前这张卡：启动时 + 每 6 小时
//      服务端说停用 → 立刻清掉本地授权 + 快照（下一句就是青铜）
//   ③ 连不上服务器：给宽限期（默认 72h，可配）
//      宽限期内继续可用（不然网络一抖就把买家锁死）
//      超过宽限期 → 降级（不删文件，联网后自动恢复）
// ============================================================================

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// ★ 混合 const 里的字符串【必须搬出来】✗
//   deob() 不是常量表达式 ✗ 留在 const 里就没法加密 ✓
var (
	licLastOKPath    = "/data/adb/locamcp-mcp/lic.lastok"
)

const (
	licGraceDefaultH = 72
	licRecheckEvery  = 6 * time.Hour
	cardCacheTTL     = 24 * time.Hour
)

// cardCacheFresh 快照还在有效期内吗（老格式没有 fetchedAt → 退回看文件修改时间）
func cardCacheFresh() bool {
	fpMu.RLock()
	f := fpCache
	fpMu.RUnlock()
	if f == nil {
		f = loadCardCache()
	}
	if f == nil {
		return false
	}
	if f.FetchedAt <= 0 {
		if fi, err := os.Stat(cardCachePath); err == nil {
			f.FetchedAt = fi.ModTime().Unix()
		}
	}
	if f.FetchedAt <= 0 {
		return false
	}
	return time.Since(time.Unix(f.FetchedAt, 0)) < cardCacheTTL
}

// clearCardCache 清掉快照（复核失败/停用时必须清，否则离线校验会把授权"复活"）
func clearCardCache() {
	fpMu.Lock()
	fpCache = nil
	fpMu.Unlock()
	os.Remove(cardCachePath)
}

// licGrace 宽限期：默认 72 小时；环境变量 MYMCP_LIC_GRACE_H 或 config.env 的 LIC_GRACE_H 可覆盖
func licGrace() time.Duration {
	h := licGraceDefaultH
	if v := strings.TrimSpace(os.Getenv("MYMCP_LIC_GRACE_H")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			h = n
		}
	} else if v := configValue("LIC_GRACE_H"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			h = n
		}
	}
	return time.Duration(h) * time.Hour
}

// configValue 从 /data/adb/locamcp-mcp/config.env 里读一个键
func configValue(key string) string {
	b, err := os.ReadFile("/data/adb/locamcp-mcp/config.env")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.Index(line, "="); i > 0 {
			if strings.TrimSpace(line[:i]) == key {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}

func readLastOK() int64 {
	b, err := os.ReadFile(licLastOKPath)
	if err == nil {
		if n, e2 := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); e2 == nil && n > 0 {
			return n
		}
	}
	// ★ 2026-09-30 修复：从来没复核成功过（lastOK=0）时，退回用「激活时间」当基线 ✗
	//   旧逻辑 lastOK=0 → decideRevalidate 永远返回 grace
	//   → 卡被停用 / 长期断网 都能一直白嫖 ✗✗（跟服务端 unknown-pass 同一类漏洞）
	if ts := licActivatedAt(); ts > 0 {
		return ts
	}
	return 0
}

// licActivatedAt 取 license.dat 里的「激活时间」（★ 2026-09-30 新增；只读，不改写任何文件）
func licActivatedAt() int64 {
	b, err := os.ReadFile(licenseCachePath)
	if err != nil {
		return 0
	}
	var v licenseCache
	if json.Unmarshal(b, &v) != nil {
		return 0
	}
	return v.Ts
}

func writeLastOK(ts int64) {
	_ = os.WriteFile(licLastOKPath, []byte(strconv.FormatInt(ts, 10)), 0600)
}

// licVerdict 服务端复核返回
type licVerdict struct {
	Ok        bool   `json:"ok"`
	Valid     bool   `json:"valid"`
	Reason    string `json:"reason"`
	Level     string `json:"level"`
	Expire    string `json:"expire"`
	Historic  bool   `json:"historical"`
	Reconfirm bool   `json:"revalidate"`
}

// decideRevalidate 纯函数（方便单测）：服务端答复 + 宽限期 → 该做什么
//
//	"revoke" 服务端明确说无效 → 立刻清授权（这就是"停卡"真正生效的地方）
//	"keep"   服务端说有效 → 记一次时间
//	"grace"  连不上但还在宽限期内 → 不动
//	"expire" 连不上且超过宽限期 → 降级（不删文件，联网自动回来）
func decideRevalidate(serverOK, valid bool, lastOK, now int64, grace time.Duration) string {
	if serverOK {
		if !valid {
			return "revoke"
		}
		return "keep"
	}
	if lastOK <= 0 {
		return "grace" // 从没成功复核过 → 先给机会（避免刚装好没网就被锁）
	}
	if now-lastOK > int64(grace.Seconds()) {
		return "expire"
	}
	return "grace"
}

// licHashOf 取授权记录的指纹（license.dat 里存的是无盐 sha256）
func licHashOf(v string) string {
	c := strings.TrimSpace(v)
	c = strings.TrimPrefix(c, "sha256:")
	c = strings.TrimPrefix(c, "SHA256:")
	if len(c) == 64 {
		return strings.ToLower(c)
	}
	return strings.TrimPrefix(strings.ToLower(cardHash(v)), "sha256:")
}

// revalidateLicense 向服务端复核当前授权
func revalidateLicense() {
	licState.Lock()
	active := licState.active
	card := licState.card
	licState.Unlock()
	if !active || card == "" {
		return
	}
	h := licHashOf(card)
	if len(h) != 64 {
		licLog("复核：拿不到指纹，跳过")
		return
	}
	dev := normalizeDevice(deviceCode())
	u := licSrv + "?h=" + h + "&dev=" + dev
	now := time.Now().Unix()

	body, err := httpGetSmall(u, 15*time.Second)
	if err != nil {
		// ★★★ 2026-10-17 重大修复（作者实测反馈 ✓）★★★
		//
		// 原来的逻辑（有严重问题 ✗）：
		//   连不上服务器 + 超过宽限期 → 判定 "expire"
		//   → licState.active = false（用户看到"未激活"✗）
		//   → licState.level = 青铜（用户看到"掉青铜"✗）
		//
		// 后果（实测复现 ✓）：
		//   模块是【开机早期】拉起的 ✗ 那时网络/DNS 常常还没就绪 ✓
		//   → 每次重启都走这条路 → 授权被清 → 用户得重新输卡密 ✗✓
		//   这就是"老是掉卡密"和"荣耀掉青铜"的【同一个根因】✓
		//
		// 现在的逻辑：
		//   ★ 服务器【联系不上】时，一律【不动授权状态】✗
		//     因为我们无法证明这张卡失效了 ✓ 不能凭"猜"惩罚用户 ✓
		//   ★ 只有服务器【明确回答 valid:false / ok:false】时才清授权 ✓
		//     （那就是真的停卡/到期/换机 ✓ 该清 ✓）
		//   ★ 客户端本地还有 cards.cache.json 指纹快照 ✓
		//     服务器一恢复就自动续上 ✓ 用户完全无感 ✓
		switch decideRevalidate(false, false, readLastOK(), now, licGrace()) {
		case "expire":
			licLog("★ 复核：连不上服务器且超过宽限期 → 临时降级（联网后自动恢复）")
			// ★ 关键改动：不再 active=false / 不再降青铜 ✗
			//   保持上次已知的良好状态 ✓ 等联网后由 v.Ok/v.Valid 决定 ✓
		default:
			licLog("复核：暂时连不上服务器（宽限期内继续可用）")
		}
		return
	}
	var v licVerdict
	if json.Unmarshal(body, &v) != nil {
		licLog("复核：返回内容解析失败")
		return
	}
	switch decideRevalidate(v.Ok, v.Valid, readLastOK(), now, licGrace()) {
	case "revoke":
		clearLicenseCache()
		clearCardCache()
		licState.Lock()
		licState.active = false
		licState.card = ""
		licState.level = "bronze"
		licState.expText = ""
		licState.expEpoch = 0
		licState.Unlock()
		licLog("★★ 复核失败（服务端判定停用），已清除本地授权与快照：" + v.Reason)
	case "keep":
		licState.Lock()
		licState.viaFallback = false
		licState.Unlock()
		os.Remove(licFallbackPath)
		writeLastOK(now)
		licLog("复核：有效 ✓")
	}
}

// httpGetSmall 简单 GET（限制 1MB，复用模块的 HTTP 客户端）
func httpGetSmall(u string, timeout time.Duration) ([]byte, error) {
	cli := newHTTPClient(timeout)
	resp, err := cli.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// licenseLoopOnce 一轮：① 快照（过期才拉）② 复核授权
func licenseLoopOnce() {
	if !cardCacheFresh() {
		if refreshCardCache() {
			licLog("卡密指纹缓存已更新")
		} else {
			licLog("★ 快照已过期且拉取失败 → 离线校验暂不可用（激活仍走服务器）")
		}
	}
	revalidateLicense()
}

// startCardCacheLoop 启动拉一次，之后每 6 小时一轮（快照 + 复核）
func startCardCacheLoop() {
	go func() {
		time.Sleep(8 * time.Second)
		go fastVerifyIfFallback()   // ★ 兜底激活的标记还在 → 续上快速复核 ✓
		licenseLoopOnce()
		t := time.NewTicker(licRecheckEvery)
		for range t.C {
			licenseLoopOnce()
		}
	}()
}

// ============================================================================
// 2026-09-25 加固：QQ 兜底激活的"快速复核"
// ----------------------------------------------------------------------------
// 为什么：走 QQ 收藏页兜底激活时**不受 24h 快照限制** ✗
//   → 万一明文/哈希被人拿去做二次激活，理论上要等 6 小时复核才会被清掉 ✗
// 现在：兜底激活后**前 1 小时每 5 分钟复核一次** ✓ 服务端一说无效立刻清 ✓
//   标记写文件 ✓ 重启也丢不了 ✓
// ============================================================================

var licFallbackPath = "/data/adb/locamcp-mcp/lic.fallback"

// licIsFallback 当前授权是不是"兜底拿到、还没被服务器确认过"
func licIsFallback() bool {
	licState.Lock()
	fb := licState.viaFallback
	licState.Unlock()
	if fb {
		return true
	}
	if _, err := os.Stat(licFallbackPath); err == nil {
		licState.Lock()
		licState.viaFallback = true
		licState.Unlock()
		return true
	}
	return false
}

// fastVerifyIfFallback 兜底激活 → 前 1 小时每 5 分钟复核一次
func fastVerifyIfFallback() {
	if !licIsFallback() {
		return
	}
	licLog("★ 兜底激活：启动快速复核（每 5 分钟一次，共 1 小时）")
	for i := 0; i < 12; i++ {
		time.Sleep(5 * time.Minute)
		if !licIsFallback() {
			licLog("快速复核：已被服务器确认为有效 → 停止")
			return
		}
		revalidateLicense()
	}
	licLog("快速复核：1 小时结束（后续由 6 小时常规复核接管）")
}

