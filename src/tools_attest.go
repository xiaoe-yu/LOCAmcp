package main

// ============================================================================
// tools_attest —— 模块构建证明（2026-10-24 新增 ✓ 作者需求）
// ------------------------------------------------------------
// 作者原话：「调用功能的时候先确定一下服务器端的模块的密钥，如果密钥和本机
//             安装的模块不同那就报错、无法使用」
//
// ★ 做法：
//   本机算三个指纹（版本 / 二进制正文哈希 / seal.list 哈希）✓
//   用「正文+清单」派生签名密钥 ✓ 只有官方二进制的正文才得到同一个密钥 ✓
//   每 10 分钟带 时间戳+随机数+HMAC 去服务器问一次 ✓
//   服务器拿官方登记的指纹重算密钥验签 ✗ 对不上就是改过包 ✓
//
// ★ 能挡住什么 / 挡不住什么（写在这，别自欺欺人）
//   挡得住：改脚本、改二进制、换 module.prop、剥封印的包
//           → 服务器直接拒 → 网盘 / 云端改包 / 卡密复核 全部拿不到 ✗
//   挡不住：把本地这个闸门 NOP 掉的人 ✗ 纯本地工具（编辑/预览/shell）还能用
//           因为代码在他机器上 ✗ 这是原理性的 ✓ 只能让他"没有联网能力"✓
//
// ★ 断网怎么办（作者拍板：模块不支持断网运行 ✓）
//   上次成功证明后 30 分钟内断网 → 仍然可用 ✓（防网络抖动误伤）
//   超过 30 分钟没证明成功 → 拒绝 ✓ 提示"需要联网验证模块完整性"
// ============================================================================

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	attestMu   sync.Mutex
	attestLast time.Time // 上次成功证明的时间（只用于排查/日志，不再当"租期"用）
	attestBad  string    // 非空 = 服务器明确判非官方 → 永久拦
	attestBase = ""      // 仅测试用（空 = 用 licSrv）
)

// ★ 2026-10-25：attestLease / attestLeaseLen / attestLeaseSrv 三个【已删除】✗
//   原因：它们就是"断网 30 分钟仍可用"的实现 ✗ 作者要求必须联网 → 每次调用都验 ✓
//   现在唯一放行的例外是自救白名单（见 attestGateFor）✓

// attestHTTPClient 复用一个 http.Client ✓
// ★ 为什么必须复用：现在每次工具调用都要真连一次服务器 ✗
//
//	如果每次 new 一个 Transport → 每次都重新 TLS 握手（300ms+）✗
//	复用后走 keep-alive → 只剩一个 RTT（约 100~300ms）✓
var (
	attestCliOnce sync.Once
	attestCli     *http.Client
)

func attestHTTPClient() *http.Client {
	attestCliOnce.Do(func() {
		attestCli = cloudClient(8 * time.Second)
	})
	if attestCli == nil {
		return cloudClient(8 * time.Second)
	}
	return attestCli
}

// attestURLBase 测试里可以覆盖
func attestURLBase() string {
	if attestBase != "" {
		return attestBase
	}
	return licSrv
}

// attestFingerprint 算本机三个指纹 ✓（读自己 + 读 seal.list）
func attestFingerprint() (ver, bodyHash, listHash string, ok bool) {
	raw, err := os.ReadFile(sealSelfExePath)
	if err != nil || len(raw) <= sealBlockSize {
		return "", "", "", false
	}
	hb := sha256.Sum256(raw[:len(raw)-sealBlockSize])
	lb := sealListBytes()
	if len(lb) == 0 {
		return "", "", "", false
	}
	hl := sha256.Sum256(lb)
	return ServerVersion, hex.EncodeToString(hb[:]), hex.EncodeToString(hl[:]), true
}

// attestKey 和服务器端同一套派生 ✓
func attestKey(listHash, bodyHash string) []byte {
	s := sha256.Sum256([]byte("locamcp-attest-v1|" +
		strings.ToLower(listHash) + "|" + strings.ToLower(bodyHash)))
	return s[:]
}

// ============================================================================
// ★★ 2026-10-25 新增：自救通道白名单（作者要求）
// ------------------------------------------------------------
// 现象（上一轮真出事）：网络一抖，attest 拿不到结论 → 【所有】工具全被拦 ✗
//
//	包括 network_ping（测网络）/ shell_exec（重启服务）/ card_status（查授权）
//	/ diagnostics / self_heal（自检修复）→ 用户彻底失去自救能力 ✗
//	而屏幕上的提示只有一句"去官网重载"✗ 等于让人干等 ✓
//
// 现在分两级：
//
//	always（只读诊断类）→ 永不因为"构建证明"被拦 ✓
//	temp  （救急但要动系统）→ 只跳过"拿不到结论"的暂时性拦截 ✓
//	     服务器明确判 official:false（改过包）时【仍然拦】✓ 防破解这条线不动 ✓
//
// ★ 为什么 shell_exec / self_heal 不放进 always：
//
//	它们是 root 执行器 ✗ 被判"非官方修改"时还让跑 = 给改包的人留一个 root 后门 ✓
//	不值得 ✓ 但网络抖动这种暂时性故障必须放行 ✓
//
// ============================================================================
var attestBypassAlways = map[string]bool{
	"network_ping": true, // 测网络（连不上时最需要它 ✓）
	"card_status":     true, // 查授权状态（卡过期/被封时唯一能看的 ✓）
	"diagnostics":     true, // 一键自检（封印/身份/版本/授权 全在这 ✓）
	"seal_check": true, // ★ 2026-10-25：按需自检封印 + 当场上报 ✓
}

var attestBypassTemp = map[string]bool{
	"shell_exec": true, // 重启服务 / 清缓存 / 看日志
	"self_heal": true, // 补权限 / 目录 / 配置
}

// attestGateFor 按工具名决定要不要过构建证明 ✓
//
//	always  → 直接放行，连"明确非官方"都不拦（只读，不造成危害 ✓）
//	temp    → 只在"拿不到结论"时放行；attestBad 非空（明确非官方）时照拦 ✓
//	其它    → 走原来的 attestGate() ✓
func attestGateFor(tool string) (string, bool) {
	// 开源社区版：无需联网构建证明，一律放行。
	return "", true
}

// ── 缓存策略（★ 2026-10-25 第三轮：作者要求"只有第一次调用才请求"）──────────
//
//	上一版：每次工具调用都真连一次服务器 ✗ 一次对话 30 个工具 = 30 个请求 ✗
//	现在：本次进程内【第一次】调用验一次 ✓ 之后只读内存（0 网络 ✓）
//	  · 验过就缓存到进程结束（重启模块 / 重开机才重验 ✓）
//	  · 失败【不缓存】✗ 下次调用继续重试 ✓ 网络回来自然就通 ✓
//	  · 失败后 3 秒内不重复打网络（断网时不让每个调用都等 8 秒超时 ✓）
//	  · 想要"断网 N 分钟内锁"就把复验间隔设上（默认 0 = 只验第一次）：
//	      MYMCP_ATTEST_EVERY=300  或  config.env 里 ATTEST_EVERY=300
//	★★ 必须说清（不可兼得 ✗）：
//	    "只验第一次" ⟺ "断网后只要模块没重启就一直能用" ✓
//	    作者上一轮要的"断网立即锁死"只有【每次调用都验】才成立 ✗
//	    两个要求互相矛盾 ✓ 这里按作者最后一次要求：只验第一次 ✓
//
// ─────────────────────────────────────────────────────────────────────────
const attestFailBackoff = 3 * time.Second

var (
	attestOK       bool      // ★ 本次进程内验证通过过（缓存 → 不再每次请求 ✓）
	attestLastFail time.Time // 上次失败时间（失败退避用 ✓）
	attestLastErr  string    // 上次失败的提示（退避期间直接复用 ✓）
)

var (
	attestEveryOnce sync.Once
	attestEverySec  int
)

// attestEvery 复验间隔 ✓ 0 = 只在进程启动后的第一次调用验证（默认 ✓）
func attestEvery() time.Duration {
	attestEveryOnce.Do(func() {
		n := 0
		if v := strings.TrimSpace(os.Getenv("MYMCP_ATTEST_EVERY")); v != "" {
			if x, err := strconv.Atoi(v); err == nil && x >= 0 {
				n = x
			}
		} else if v := configValue("ATTEST_EVERY"); v != "" {
			if x, err := strconv.Atoi(v); err == nil && x >= 0 {
				n = x
			}
		}
		attestEverySec = n
	})
	return time.Duration(attestEverySec) * time.Second
}

// attestGate 每个工具调用前过一道 ✓ 先看内存缓存，必要时才真连服务器 ✓
func attestGate() (string, bool) {
	attestMu.Lock()
	if attestBad != "" {
		m := attestBad
		attestMu.Unlock()
		return m, false
	}
	if attestOK {
		if every := attestEvery(); every <= 0 || time.Since(attestLast) < every {
			attestMu.Unlock()
			return "", true // ★ 0 网络 —— 这就是"只有第一次请求" ✓
		}
	}
	if !attestLastFail.IsZero() && time.Since(attestLastFail) < attestFailBackoff {
		m := attestLastErr
		attestMu.Unlock()
		return m, false // 刚刚失败过 → 3 秒内不再打网络 ✓
	}
	attestMu.Unlock()

	msg, ok := attestVerify()

	attestMu.Lock()
	if ok {
		attestOK = true
		attestLast = time.Now()
		attestLastErr = ""
	} else {
		attestLastFail = time.Now()
		attestLastErr = msg
	}
	attestMu.Unlock()
	return msg, ok
}

// attestVerify 真连一次服务器 ✓（失败一律拦 ✓ 没有离线宽限 ✓）
func attestVerify() (string, bool) {
	ver, body, lst, ok := attestFingerprint()
	if !ok {
		return "读不到本机模块指纹 ✗ 模块文件不完整，请重新安装官方包（QQ<YOUR_QQ>）", false
	}

	dev := deviceCode()
	ts := time.Now().Unix()
	nb := make([]byte, 8)
	if _, err := rand.Read(nb); err != nil {
		binary.LittleEndian.PutUint64(nb, uint64(time.Now().UnixNano()))
	}
	nonce := hex.EncodeToString(nb)
	msg := fmt.Sprintf("%s|%s|%s|%s|%d|%s", dev, ver, body, lst, ts, nonce)
	mac := hmac.New(sha256.New, attestKey(lst, body))
	mac.Write([]byte(msg))
	sig := hex.EncodeToString(mac.Sum(nil))

	u := attestURLBase() + "?attest=1" +
		"&ver=" + escapeQ(ver) + "&body=" + escapeQ(body) + "&list=" + escapeQ(lst) +
		"&dev=" + escapeQ(dev) + "&ts=" + strconv.FormatInt(ts, 10) +
		"&nonce=" + escapeQ(nonce) + "&sig=" + escapeQ(sig)

	cli := attestHTTPClient()
	if attestBase != "" { // 仅测试：本地 httptest 走普通客户端
		cli = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := cli.Get(u)
	if err != nil {
		return attestFail("连不上授权服务器（网络不通 / 超时）")
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var v struct {
		OK       bool   `json:"ok"`
		Attested bool   `json:"attested"`
		Official *bool  `json:"official"`
		Error    string `json:"error"`
		Note     string `json:"note"`
		Reason   string `json:"reason"`
		Lease    int    `json:"lease"`
	}
	if json.Unmarshal(b, &v) != nil {
		return attestFail("授权服务器返回的不是 JSON（被劫持 / 服务异常 / 非官方域名）")
	}

	// ①-a 「版本还没登记」→ ★ 2026-10-25 起不再放行 ✗（作者要求必须联网且必须登记）
	//     提示写清楚"这是没登记，不是网络问题"✓ 免得又误判成断网 ✓
	if v.Reason == "unregistered" {
		return attestFail("当前版本还没在服务器登记（作者正在发版 ✓ 稍后重试即可 ✓）")
	}
	// ① 服务器明确判非官方（指纹/签名不对）→ 永久拦 ✓
	if v.Official != nil && !*v.Official {
		reason := v.Error
		if reason == "" {
			reason = "非官方构建"
		}
		attestMu.Lock()
		attestBad = "检测到非官方修改的模块 ✗ 已停止服务\n原因：" + reason +
			"\n请到 https://your-domain.example 下载官方包重新安装（QQ<YOUR_QQ>）"
		m := attestBad
		attestMu.Unlock()
		return m, false
	}
	// ② 通过 ✓（★ 不再续租：下次调用还要重新证明 ✓ 这就是"必须联网"的代价 ✓）
	if v.OK && v.Attested {
		attestMu.Lock()
		attestLast = time.Now()
		attestMu.Unlock()
		return "", true
	}
	// ③ 服务器还没建白名单（no-registry）→ ★ 2026-10-25 起不放行 ✗
	if v.OK && v.Note == "no-registry" {
		return attestFail("服务器还没建构建白名单（no-registry ✓ 请联系作者）")
	}
	// ④ 其它异常（5xx / 字段缺失）→ 一律拦 ✓
	return attestFail("授权服务器返回异常（没给 attested:true）")
}

// attestFail 拿不到"通过"结论 → 一律拦 ✓
// ★ 2026-10-25：这里原来有"30 分钟离线宽限"✗ 作者要求断网必须锁 ✓ 已删除 ✓
// ★ 提示里必须告诉用户"你还能自救"（那 5 个工具仍然可用 ✓）
func attestFail(why string) (string, bool) {
	return "需要联网验证模块完整性 ✗ " + why + "\n" +
		"★ 这几步现在还能用（不受联网校验影响 ✓）：\n" +
		"  ① diagnostics   一键自检（封印/身份/版本/授权 全查一遍）\n" +
		"  ② network_ping  测网络通不通（先确认是不是真断网）\n" +
		"  ③ card_status   查卡密状态（是不是卡过期/被停）\n" +
		"  ④ shell_exec    重启服务 / 清缓存（例如重启 locamcp 进程）\n" +
		"  ⑤ self_heal     一键修复（补权限/目录/配置）\n" +
		"联网恢复后【再调一次工具】就会自动重连 ✓ 不用重装 ✓ 不用重启手机 ✓\n" +
		"若提示「非官方修改」或「版本还没登记」，请到 https://your-domain.example 下载官方包重装（QQ<YOUR_QQ>）", false
}
