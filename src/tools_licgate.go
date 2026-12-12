package main

// ============================================================================
// tools_licgate —— 每次调用工具前校验卡密状态（2026-10-17 新增）
// ------------------------------------------------------------
// 作者需求：第一次对话先验证卡密状态 ✓ 每次对话前都先调用卡密状态 ✓
//
// ★ 为什么不能"每次都打服务器"✗
//   一个用户一天聊 200 次 → 200 个请求 ✓ 2 核服务器扛不住 ✓
//   而且断网/服务器抖一下就把用户卡死 ✗ 体验极差 ✓
//
// ★ 实际做法（三层）
//   ① 高频操作（每次工具调用）：只读一个内存时间戳 ✓ 微秒级 ✓ 不联网 ✓
//   ② 30 分钟到点：回源一次 /card?card=…&dev=… ✓ 拿权威结果 ✓
//   ③ 回源失败（断网/服务器故障）：【不拦】✗ 继续放行 ✓
//      只有服务器【明确说 valid:false】（停卡/到期/换机）才拦 ✓
//      这样网络抖动不会误伤用户 ✓ 而真被停卡的人 30 分钟内就失效 ✓
//
// ★ 效果
//   原来：6 小时才重验一次 ✗ 停卡后最多还能用 6 小时 ✓
//   现在：最多 30 分钟 ✓ 而且每次工具调用都过一道闸 ✓
//
// ★ 注意（防破解的天花板 ✗ 说清楚）
//   这个闸门在客户端 ✓ 破解者可以 NOP 掉 ✓
//   真正挡得住的是【云端改包】（算法不在本地 ✓）
//   这个闸门的作用是让"停卡/到期"立刻生效 ✓ 不是防破解主力 ✓
// ============================================================================

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	licGateMu   sync.Mutex
	licGateNext time.Time // 下次该回源的时间 ✓
	licGateBad  string    // 非空 = 已被服务器明确判定无效 ✓（空 = 放行）
)

// licGateEvery 回源间隔 ✓
//
//	★ 30 分钟 ✓ 停卡最晚 30 分钟生效 ✓ 服务器压力也可控 ✓
const licGateEvery = 30 * time.Minute

// licFreeTools 这些工具【不受卡密闸门拦】✓
//
//	· 激活/状态/退出：没卡时唯一的出路，必须能用 ✓
//	· 自救 4 件套：和 attest 白名单对齐 ✓ 断网/掉卡时还能自救 ✓
//	（network_ping 也在里面 ✓ 和 attestBypassAlways 保持一致 ✓）
var licFreeTools = map[string]bool{
	"card_auth":     true,
	"card_status":     true,
	"card_logout":     true,
	"network_ping": true,
	"diagnostics":     true,
	"shell_exec":     true,
	"self_heal":     true,
	"seal_check": true, // ★ 2026-10-25：自检封印（改了文件要能当场查出来 ✓）
}

// licGateFor 每次工具调用前过一道 ✓ 返回（拒绝原因, 是否放行）
// ★★ 2026-10-25 第二轮（作者要求）：**必须有授权凭证才能用工具** ✗
//
//	原来的问题（作者实测 ✗）：
//	  · 没有 license.dat（licCard() 空）→ 直接放行 ✗
//	    → "删掉 license.dat 照样能用"✗
//	  · 删/改 lic.lastok → 完全没反应 ✗
//	    （因为 lastok 只影响 license_revalidate 的宽限期 ✓ 不是这道闸门 ✓）
//	现在：凭证必须在 ✓ 而且文件必须真的存在 ✓（删了立刻失效 ✓）
//	★ 网络失败【不在这里拦】✗ 交给 attestGate 统一报"需要联网"✓
//	  这样离线时用户只会看到一条一致的信息 + 自救指引 ✓
func licGateFor(tool string) (string, bool) {
	if licFreeTools[tool] {
		return "", true
	}
	licGateMu.Lock()
	defer licGateMu.Unlock()

	// ① 每次都查：凭证还在不在 ✓（内存里有卡、文件被删了 → 立刻失效 ✓）
	card := strings.TrimSpace(licCard())
	if card == "" {
		licGateBad = "未激活 ✗ 请先用 card_auth 输入卡密（购买/续费 QQ<YOUR_QQ>）"
		return licGateBad, false
	}
	if st, err := os.Stat(licenseCachePath); err != nil || st.Size() == 0 {
		licGateBad = "本地授权凭证缺失（license.dat 不在或被清空）✗ 请重新用 card_auth 激活（QQ<YOUR_QQ>）"
		return licGateBad, false
	}
	dev := strings.TrimSpace(deviceCode())
	if dev == "" {
		licGateBad = "读不到设备码 ✗ 模块环境异常，请跑 self_heal 或重装（QQ<YOUR_QQ>）"
		return licGateBad, false
	}

	// ② 已经被明确判无效 → 直接拦 ✓ 但每 30 分钟允许一次"复活检查"✗
	// （作者解绑/续费后不用重启模块 ✓）
	if licGateBad != "" && time.Now().Before(licGateNext) {
		return licGateBad, false
	}
	// ③ 还没到回源时间 ✓ 直接放行（这条路径只读内存 ✓ 微秒级 ✓）
	if !licGateNext.IsZero() && time.Now().Before(licGateNext) {
		if licGateBad != "" {
			return licGateBad, false
		}
		return "", true
	}

	// ④ 到点了 → 回源 ✓
	licGateNext = time.Now().Add(licGateEvery)

	ok, reason := licGateAsk(card, dev)
	if ok {
		licGateBad = ""
		return "", true
	}
	if reason == "" {
		// 服务器没给明确结论（网络错/超时）→ 放行 ✗ 由 attestGate 统一拦并给提示 ✓
		licGateBad = ""
		return "", true
	}
	// 服务器明确判定无效 → 拦 ✓
	licGateBad = "卡密已失效：" + reason + "（请联系作者 QQ<YOUR_QQ>）"
	return licGateBad, false
}

// licGateAsk 问服务器一次 ✓
//
//	返回 (是否有效, 明确原因)
//	★ 注意：网络类失败必须返回 (true, "") ✗ 绝不能当成"无效"✓
func licGateAsk(card, dev string) (bool, string) {
	// ★ 复用 tools_cloud.go 里那个【直连 IP】的客户端 ✓
	//   模块常在开机早期跑 ✗ 那时 DNS 不可用（实测 [::1]:53 connection refused ✓）
	// ★ 2026-10-17 修正（原来把哈希当明文卡号发 ✗ 服务器回"卡密不存在"✓）
	//   licCard() 返回的是 "sha256:72c1f614…" ✓ 是【哈希】不是明文 ✗
	//   正确参数是 h=（无盐 sha256 ✓）与 license_revalidate.go 那条路一致 ✓
	hsh := strings.ToLower(strings.TrimSpace(card))
	hsh = strings.TrimPrefix(hsh, "sha256:")
	var u string
	if len(hsh) == 64 {
		u = "https://your-domain.example/card?h=" + escapeQ(hsh) + "&dev=" + escapeQ(dev)
	} else {
		u = "https://your-domain.example/card?card=" + escapeQ(card) + "&dev=" + escapeQ(dev)
	}
	cli := cloudClient(12 * time.Second)
	resp, err := cli.Get(u)
	if err != nil {
		// 网络失败 → 放行 ✗ 绝不误伤 ✓
		return true, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var v struct {
		OK    bool   `json:"ok"`
		Valid *bool  `json:"valid"`
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &v) != nil {
		// 返回解析不了 → 放行 ✓
		return true, ""
	}
	// ① 服务器说 valid:false（停卡 / 到期）→ 拦 ✓
	if v.Valid != nil && !*v.Valid {
		if v.Error != "" {
			return false, v.Error
		}
		return false, "卡密已停用或已到期"
	}
	// ② 服务器说 ok:false（卡不存在 / 已绑别的设备）→ 拦 ✓
	if !v.OK {
		if v.Error != "" {
			return false, v.Error
		}
		return false, "卡密校验未通过"
	}
	return true, ""
}

// escapeQ 极简 URL 参数转义 ✓（卡号和设备码都是字母数字 ✓ 够用 ✓）
func escapeQ(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '@' {
			b.WriteByte(c)
		} else {
			b.WriteString("%")
			b.WriteString(strings.ToUpper(hex2(c)))
		}
	}
	return b.String()
}

func hex2(c byte) string {
	var hx = "0123456789abcdef"
	return string([]byte{hx[c>>4], hx[c&0xf]})
}
