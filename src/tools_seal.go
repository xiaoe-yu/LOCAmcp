package main

// ============================================================================
// tools_seal —— 启动自检（封印校验 + 身份校验 + 上报）
// ------------------------------------------------------------
// ★ 为什么有它（2026-10-17 被破解后的应对 ✗）：
//   破解者把授权判断的指令改成 NOP ✗ 212 字节就绕过了 ✓
//   还有人把 module.prop 换皮成 Lqin-yMCP / 一只青云 / QQ1014206080 ✓
//
// ★ 三段检查（任一不过 → 拒绝服务 ✗ 但不碰用户数据 ✓）
//   ① 二进制封印：构建时把整包 SHA-256 烙在文件末尾 56 字节 ✓
//      运行时读 /proc/self/exe 自己算一遍 ✓ 不一致 = 被改过 ✓
//   ② module.prop 身份：id / name / author / authorQQ 必须和 seal.txt 一致 ✓
//      实测攻击就是把这几项换掉 ✓ 一改就发现 ✓
//   ③ 版本一致：module.prop 的 version / versionCode 必须等于 seal.txt ✓
//      实测攻击把版本改成 v9.9.9 / 999 ✓ 也能抓 ✓
//
// ★ 处理方式（重要 ✗ 不做任何破坏性动作 ✓）
//   · 不启动服务 → 工具一个都不注册 → 改版等于废的 ✓✓
//   · 打印清楚原因（给正常用户看 ✓）
//   · 上报服务器 → 服务器立刻发作者 QQ 邮箱 ✓（复用 locamcp-alert.py ✓）
//   · ★ 绝不删除/修改用户任何数据 ✓ 这是底线 ✓
// ============================================================================

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sealBlockSize = 56
)

// ★ 2026-10-17：sealMagic 从 const 挪到 var ✗ 为什么：
//
//	原来它和 sealBlockSize 挤在同一个 const 块里 → literalenc 不敢动 const
//	→ 二进制里能直接搜到 "LOCAMCP-SEAL-v1" ✗ 等于给破解者一个路标（"封印逻辑在这"）
//	挪成 var 后就能被 deob 包住 ✓ 二进制里搜不到了 ✓
//	★ 只挪位置、值不变 ✓ 下面的比较逻辑完全不受影响 ✓
var sealMagic = deob("4vPeYDtuwbB1443KhPwzYIUkpq+9m5VtOFKse0e0TuY=")

// 这几个路径用 var ✓ 方便本机测试时覆盖 ✓
var (
	sealSelfExePath = "/proc/self/exe"
	sealModuleDir   = "/data/adb/modules/locamcp.android"
	sealReportURL   = "https://your-domain.example/cloud/v1/tamper"
	// ★ 直连用的 IP ✗ 绕过开机早期不可用的 DNS ✓（实测报错：lookup ... on [::1]:53 connection refused）
	sealReportIP = "<YOUR_SERVER_IP>:443"
)

// sealCheckResult 自检结果
type sealCheckResult struct {
	OK       bool
	Reasons  []string
	Version  string
	BodyHash string
}

// checkSealBlock 校验文件末尾的 56 字节封印 ✓
func checkSealBlock(all, list []byte) (bool, string) {
	n := len(all)
	if n <= sealBlockSize+64 {
		return false, "文件太小，不可能带封印"
	}
	body := all[:n-sealBlockSize]
	tail := all[n-sealBlockSize:]
	if string(tail[0:16]) != sealMagic {
		return false, "文件末尾没有封印标记"
	}
	// ★ 关键：哈希输入 = 二进制正文 + seal.list 的内容 ✓
	//   这样改任何脚本都会让 seal.list 变 → 这里的哈希对不上 ✓
	//   而改 seal.list 想蒙混 ✗ 二进制哈希也变 ✗ 两头都堵死 ✓
	h := sha256.New()
	h.Write(body)
	h.Write(list)
	var bsum [32]byte
	copy(bsum[:], h.Sum(nil))
	if string(tail[16:48]) != string(bsum[:]) {
		return false, "内容哈希和封印对不上（被改过）"
	}
	h2 := sha256.Sum256(tail[0:48])
	if string(tail[48:56]) != string(h2[:8]) {
		return false, "封印自身被篡改"
	}
	return true, fmt.Sprintf("%x", bsum[:])
}

// readKVPairs 读 key=value 文件 ✓ 忽略 # 注释 ✓
func readKVPairs(p string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if i := strings.Index(ln, "="); i > 0 {
			out[strings.TrimSpace(ln[:i])] = strings.TrimSpace(ln[i+1:])
		}
	}
	return out
}

// sealSelfCheck 三段自检 ✓
func sealSelfCheck() sealCheckResult {
	res := sealCheckResult{}

	// ① 二进制封印 ✓
	raw, err := os.ReadFile(sealSelfExePath)
	if err != nil {
		res.Reasons = append(res.Reasons, "读不到自身二进制："+err.Error())
	} else if ok, detail := checkSealBlock(raw, sealListBytes()); !ok {
		res.Reasons = append(res.Reasons, "二进制封印失效："+detail)
	} else {
		res.BodyHash = detail
	}

	// ② ③ 身份与版本 ✓
	sealInfo := readKVPairs(filepath.Join(sealModuleDir, "seal.txt"))
	prop := readKVPairs(filepath.Join(sealModuleDir, "module.prop"))
	if len(sealInfo) == 0 {
		res.Reasons = append(res.Reasons, "缺少 seal.txt（模块包不完整，或用了非官方包）")
	}
	if len(prop) == 0 {
		res.Reasons = append(res.Reasons, "读不到 module.prop")
	}
	if len(sealInfo) > 0 && len(prop) > 0 {
		for _, k := range []string{"id", "name", "author", "authorQQ", "version", "versionCode"} {
			want := sealInfo[k]
			got := prop[k]
			if want == "" {
				continue
			}
			if got != want {
				res.Reasons = append(res.Reasons, fmt.Sprintf("module.prop 的 %s 被改过（应为 %q，实际 %q）", k, want, got))
			}
		}
	}

	// ④ 逐文件校验清单 ✓（新）
	if bad := verifyFileList(sealModuleDir, sealListBytes()); len(bad) > 0 {
		res.Reasons = append(res.Reasons, bad...)
	}

	res.Version = prop["version"]
	res.OK = len(res.Reasons) == 0
	return res
}

// sealReport 上报（尽力而为 ✓ 失败也不影响"拒绝服务"这个主判断 ✓）
// sealReport 上报（尽力而为 ✓ 失败也不影响"拒绝服务"这个主判断 ✓）
// 返回空字符串=成功 ✗ 非空=最后一次失败原因（会被写进 seal-error.txt ✓）
func sealReport(res sealCheckResult) string {
	if sealReportURL == "" {
		// ★ 2026-10-17 修：原来这里是一句【手写】的 deob(...) ✗ 不是 literalenc 生成的
		//   那个 payload 只有 12 字节 ✗ 根本解不出东西 ✗ deob() 只会返回空串 ✓
		//   正好"返回空=成功" ✓ 行为靠巧合才对 ✗ 现在直接 return "" ✓ 语义清楚 ✓
		//   （注释里不再写 payload 原文 ✗ 扫描器会把注释里的 deob(...) 也当真 ✓）
		return ""
	}
	payload := map[string]any{
		"kind":     "tamper",
		"version": res.Version,
		"hash":     res.BodyHash,
		"reasons": res.Reasons,
		"ts":         time.Now().Format("2006-01-02 15:04:05"),
		"module": "locamcp.android",
	}
	if dev := deviceID(); dev != "" {
		payload["dev"] = dev
	}
	if card := licCard(); card != "" {
		payload["card"] = card
	}
	body, _ := json.Marshal(payload)
	// ★★★ 关键修复（2026-10-17 实测确认 ✓）：
	//   报错原文：
	//     lookup your-domain.example on [::1]:53: read udp ... connection refused
	//   根因：Go 用纯 Go 解析器（CGO_ENABLED=0 ✓）读 /etc/resolv.conf ✗
	//         而 Android【开机早期】这个文件是指向 ::1 的空壳 ✗
	//         → DNS 必然失败 ✓ 于是 24 小时重试也没用 ✗
	//         而卡密校验是【后】跑的 ✓ 那时 DNS 已配好 ✓ 所以它正常 ✓
	//   修法：绕过 DNS ✗ 直连服务器 IP ✓
	//         TLS 的 SNI 和证书校验仍按 URL 里的 host（your-domain.example）✓
	//         所以证书依然有效 ✓✓
	cli := &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 10 * time.Second}
				// 先直连 IP ✓ 不走 DNS ✓
				if c, err := d.DialContext(ctx, "tcp", sealReportIP); err == nil {
					return c, nil
				}
				// 直连失败再退回正常解析 ✓（万一服务器换了 IP ✓）
				return d.DialContext(ctx, network, addr)
			},
		},
	}
	// ★★ 实测（2026-10-17 作者反馈 ✓）：
	//   改 module.prop 后 → 拒绝启动生效 ✓ seal-error.txt 也写了 ✓
	//   但服务器 nginx 日志里【0 条请求】✗ 说明卡在 HTTP POST 这一步 ✗
	//   → ① 失败原因也写进文件 ✓ 下次日志里直接能看到 ✓
	//     ② 重试拉长到 10 分钟（40 次 × 15 秒）✓
	//        覆盖开机后网络/DNS 迟迟不就绪的情况 ✓
	var lastErr string
	// ★★ APatch 用户实测（2026-10-17）✗：
	//   APatch 的 service.sh 也是开机早期跑的 ✓ 那时网络/DNS 还没就绪 ✗
	//   而且 APatch 可能会把长时间不退出的子进程杀掉 ✗
	//   → 改成【每 60 秒重试一次，最多 24 小时】✓ 并且每次都记一笔 ✓
	//     同时把待发内容落盘 ✓ 下次正常启动还能补发 ✓
	deadline := time.Now().Add(24 * time.Hour)
	for attempt := 1; time.Now().Before(deadline); attempt++ {
		resp, err := cli.Post(sealReportURL, "application/json", strings.NewReader(string(body)))
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				// ★ 2026-10-17 修：原来这里是一句【手写】的 deob(...) 当格式串 ✗
				//   那个 payload 只有 12 字节 ✗ deob 解出来是空串 ✗
				//   → Printf("", 1) 会打印 "%!(EXTRA int=1)" 这种垃圾 ✓ 实测过 ✓
				//   现在写明文字符串，literalenc 已经把它加密 ✓ 符合铁律③ ✓
				//   （注释里不再写 payload 原文 ✗ 扫描器会把注释里的 deob(...) 也当真 ✓）
				fmt.Printf("✓ 篡改已上报服务器（第 %d 次尝试）\n", attempt)
				os.Remove("/data/adb/locamcp-mcp/seal-pending.json")
				os.Remove("/storage/emulated/0/locamcp/seal-pending.json")
				return ""
			}
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
		} else {
			lastErr = err.Error()
		}
		// 每次失败都更新落盘记录 ✓ 这样你随时能看到最新错误 ✓
		pending := "上次失败原因：" + lastErr
		sealWriteBoth("/data/adb/locamcp-mcp/seal-pending.json", pending, 0644, false)
		sealWriteBoth("/storage/emulated/0/locamcp/seal-pending.json", pending, 0666, true)
		if attempt%20 == 1 {
			fmt.Printf("✗ 篡改上报失败（第 %d 次，60 秒后重试）：%s\n", attempt, lastErr)
		}
		time.Sleep(60 * time.Second)
	}
	return lastErr
}

// sealGuard 启动时调用 ✓ 返回 false 就该直接退出 ✓
func sealGuard() bool {
	res := sealSelfCheck()
	if res.OK {
		// 通过就把上次的错误记录清掉 ✓ 免得以后误导 ✓
		os.Remove("/data/adb/locamcp-mcp/seal-error.txt")
		os.Remove("/storage/emulated/0/locamcp/seal-error.txt")
		return true
	}

	// ★★ 把原因写到【用户看得到的地方】✗
	//   踩过的体验坑：拒绝启动只打印到 stdout ✗
	//   而模块是 service.sh 拉起的 ✓ stdout 用户根本看不到 ✓
	//   结果用户只感觉到"App 断开"✗ 完全不知道是模块被改了 ✓
	var msg strings.Builder
	msg.WriteString("LOCAmcp 模块被非官方修改过，已拒绝启动\n")
	msg.WriteString("时间: " + time.Now().Format("2006-01-02 15:04:05") + "\n\n")
	msg.WriteString("原因:\n")
	for _, r := range res.Reasons {
		msg.WriteString("  · " + r + "\n")
	}
	msg.WriteString("\n怎么办:\n")
	msg.WriteString("  1. 卸载本模块，到官方渠道重新下载安装包 ✓\n")
	msg.WriteString("     https://your-domain.example/\n")
	msg.WriteString("  2. 如果你只是改了 module.prop（比如改版本号）✗\n")
	msg.WriteString("     请改回来，或者直接用官方发布流程重新构建 ✓\n")
	msg.WriteString("\n作者: <YOUR_NAME>   官方 QQ: <YOUR_QQ>\n")
	msg.WriteString("（你的数据没有任何改动 ✓ 只是没有启动服务 ✓）\n")
	text := msg.String()

	// ① 模块私有目录 ✓（root 能看到 ✓）
	os.MkdirAll("/data/adb/locamcp-mcp", 0755)
	sealWriteBoth("/data/adb/locamcp-mcp/seal-error.txt", text, 0644, false)
	// ② 共享存储 ✓（文件管理器能看到 ✓）
	//   ★ 实测 2026-10-17：只调 os.WriteFile 会【静默失败】✗
	//     Android 11+ 里 root 直接写 /storage/emulated/0 常被 FUSE 挡成 EACCES ✗
	//     文件根本不出现 ✗ → 换成和「超长对话」同一套已验证的写法 ✓
	sealWriteBoth("/storage/emulated/0/locamcp/seal-error.txt", text, 0666, true)

	fmt.Println("======================================================")
	fmt.Println("  这个模块【被非官方修改过】✗ 已拒绝启动 ✓")
	fmt.Println("======================================================")
	for _, r := range res.Reasons {
		fmt.Println("  · " + r)
	}
	fmt.Println()
	fmt.Println("  请到官方渠道重新下载安装包 ✓")
	fmt.Println("  作者：<YOUR_NAME>   官方 QQ：<YOUR_QQ>")
	fmt.Println("  下载：https://your-domain.example/")
	fmt.Println("======================================================")
	fmt.Println("  ★ 你的数据没有被改动 ✓ 只是不启动服务 ✓")
	sealReport(res)
	return false
}

// ============================================================================
// ★★ 2026-10-25 新增：seal_check 工具（按需自检 + 当场上报）
// ------------------------------------------------------------
// 为什么要有：作者实测"改了包里的文件 → 既不拦也不报"✗ 原因有两个：
//
//	① seal.list 漏了 bin/qjs（sealtool list 把二进制全跳过 ✗ 已在打包脚本里补 ✓）
//	② 装完模块【没重启服务 / 没重启手机】→ 正在跑的进程还是旧的 ✓
//	   启动自检 sealGuard 只在进程启动时跑一次 ✗ 所以你改了也白改 ✓
//
// → 给一个能【当场验证】的工具 ✓ 改完文件跑一次就知道到底被抓到没有 ✓
//
//	★ 它和启动自检用同一个 sealSelfCheck() ✓ 结论完全一致 ✓
//	★ 发现异常 → 立刻上报服务器（服务器发作者 QQ 邮箱 ✓）
//	★ 放进自救白名单 ✓ 卡密 / 构建证明 / 运行时抽查都拦不住它 ✓
//
// ============================================================================
func toolSealCheck(args Args) (string, bool) {
	res := sealSelfCheck()
	out := map[string]any{"ok": res.OK, "版本": res.Version, "正文哈希": res.BodyHash}
	if res.OK {
		out["结论"] = "模块完整 ✓（二进制封印 / module.prop 身份 / 版本 / 逐文件 全部一致）"
		out["提示"] = "如果刚改过文件却没报错：多半是你改的文件不在 seal.list 里，或者改的是【安装目录之外的副本】✓"
		return jsonString(out), false
	}
	out["原因"] = res.Reasons
	go sealReport(res) // 异步上报 ✓ 失败会自动重试，不卡这次调用 ✓
	out["已上报"] = "已异步上报服务器 ✓（服务器会发作者 QQ 邮箱 ✓ 失败会自动重试 24 小时）"
	out["结论"] = "模块被改过 ✗ 已拒绝服务（启动自检同样会拒绝 ✓）"
	return jsonString(out), true
}

func init() {
	reg(&Tool{Name: "seal_check", Description: "按需自检模块完整性（二进制封印/身份/版本/逐文件）；发现被改会立刻上报服务器并发邮件通知作者", InputSchema: obj(), Handler: toolSealCheck})
}

var _ = strconv.Itoa

// ============================================================================
// ★★ 2026-10-25 新增：运行时抽查封印（作者要求"改了任何文件都要上报"）
// ------------------------------------------------------------
// 原来只在【启动时】查一次 ✗ 别人改完文件只要不重启，就既发现不了也拦不住 ✗
// 现在：服务跑着也会定期抽查 ✓
//
//	· 触发：距上次抽查 ≥ 30 分钟，或工具调用累计 ≥ 300 次 ✓
//	· 发现异常 → ① 立刻上报服务器（服务器会发作者 QQ 邮箱 ✓）
//	             ② attestBad 置位 → 本进程内永久停服务 ✓
//	· 成本：一次约 30~60ms（读自己 + 算 SHA-256 + 14 个模块文件）✓
//	  20~30 分钟一次 ✓ 完全可以忽略 ✓
//	· 自救 5 件套【不抽查】✓ 保持"出什么事都能自救"✓
//
// ============================================================================
var (
	sealRtMu    sync.Mutex
	sealRtNext  time.Time
	sealRtCalls int
)

const (
	// ★ 2026-11-28：固定 30 分钟 → 随机 5~15 分钟
	//   为什么：固定间隔能被破解者摸规律 —— 在两次检查的间隙把被改的文件还原回去 ✓
	//           → 随机间隔后无法预判下次检查点 ✗ 只能一直保持官方原样 ✓
	sealRtEveryMin = 5 * time.Minute
	sealRtEveryMax = 15 * time.Minute
	sealRtCallsMax = 300
)

// sealRtRandomDelay 下次抽查的随机延迟（5~15 分钟）✓
func sealRtRandomDelay() time.Duration {
	span := int64(sealRtEveryMax - sealRtEveryMin)
	return sealRtEveryMin + time.Duration(rand.Int63n(span))
}

// sealRuntimeDue 该不该抽查 ✓（时间到 或 调用次数到）
func sealRuntimeDue() bool {
	sealRtMu.Lock()
	defer sealRtMu.Unlock()
	now := time.Now()
	if sealRtNext.IsZero() {
		sealRtNext = now.Add(sealRtRandomDelay())
		sealRtCalls = 0
		return false
	}
	sealRtCalls++
	if now.Before(sealRtNext) && sealRtCalls < sealRtCallsMax {
		return false
	}
	sealRtNext = now.Add(sealRtRandomDelay())
	sealRtCalls = 0
	return true
}

// sealRuntimeCheck 抽查一次 → (拒绝原因, 是否可继续)
func sealRuntimeCheck() (string, bool) {
	res := sealSelfCheck()
	if res.OK {
		return "", true
	}
	// ① 本进程内立刻停服务（按"非官方修改"处理，永久）✓
	attestMu.Lock()
	attestBad = "检测到模块文件被修改 ✗ 已停止服务\n原因：" + strings.Join(res.Reasons, "；") +
		"\n请到 https://your-domain.example 下载官方包重新安装（QQ<YOUR_QQ>）"
	m := attestBad
	attestMu.Unlock()
	// ② 上报服务器（异步 ✓ 别卡住这次调用）→ 服务器会发作者 QQ 邮箱 ✓
	go sealReport(res)
	return m, false
}

// sealWriteBoth 写文件 ✓ 共享存储要特殊处理 ✓（否则 root 写会静默失败 ✗）
//
//	！返回错误但不阻断 ✓ 写到哪算哪 ✓
func sealWriteBoth(path, text string, mode int, shared bool) {
	dir := filepath.Dir(path)
	if shared {
		// ★ 和 convEnsureDir 完全一致的顺序 ✓ 这套实测能写进去 ✓
		if err := os.MkdirAll(dir, 0777); err != nil {
			fmt.Printf("  写共享存储失败（建目录）: %v\n", err)
			return
		}
		os.Chmod(dir, 0777)
		fixSharedOwnership(dir)
	}
	if err := os.WriteFile(path, []byte(text), os.FileMode(mode)); err != nil {
		fmt.Printf("  写 %s 失败: %v\n", path, err)
		return
	}
	if shared {
		os.Chmod(path, os.FileMode(mode))
		fixSharedOwnership(path)
	}
}

// sealAppend 追加内容 ✓
func sealAppend(path, extra string, mode int, shared bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if err := os.WriteFile(path, append(b, []byte(extra)...), os.FileMode(mode)); err != nil {
		return
	}
	if shared {
		os.Chmod(path, os.FileMode(mode))
		fixSharedOwnership(path)
	}
}

// ============================================================================
// seal.list 相关（2026-10-17 新增 ✗ 堵住"改脚本"这个洞 ✓）
// ------------------------------------------------------------
// 旧版封印只覆盖【二进制】和【module.prop】✗
// 改 service.sh / common.sh / action.sh / customize.sh / qjs / assets
// → 完全抓不到 ✗ 模块照常工作 ✓
// 而他上次的破解正是改脚本（customize.sh 删了 1452 字节 ✓）
//
// 现在：seal.list 记录除【3 个二进制 + seal.list + seal.txt + module.prop】
//       之外全部文件的 SHA-256 ✓
//       二进制封印的哈希输入 = 正文 + seal.list 内容 ✓
//       启动时：验二进制 → 再逐文件对清单 ✓
// ============================================================================

var sealListPath = "/data/adb/modules/locamcp.android/seal.list"

// sealListBytes 读 seal.list ✓ 读不到就返回空（会导致二进制哈希对不上 → 抓到 ✓）
func sealListBytes() []byte {
	if b, err := os.ReadFile(sealListPath); err == nil {
		return b
	}
	return nil
}

// verifyFileList 逐文件比对清单 ✓ 返回问题列表
func verifyFileList(moduleDir string, list []byte) []string {
	var bad []string
	if len(list) == 0 {
		return []string{"缺少 seal.list（模块包不完整，或被人删掉了）"}
	}
	declared := map[string]string{}
	for _, ln := range strings.Split(string(list), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		parts := strings.Fields(ln)
		if len(parts) < 2 {
			continue
		}
		// 格式: <sha256>   <相对路径>
		declared[strings.Join(parts[1:], " ")] = parts[0]
	}
	if len(declared) == 0 {
		return []string{"seal.list 是空的或被改坏了"}
	}
	// ① 清单里列的每个文件都要在、且哈希一致 ✓
	for rel, want := range declared {
		p := filepath.Join(moduleDir, filepath.FromSlash(rel))
		b, err := os.ReadFile(p)
		if err != nil {
			// ★ 缺少文件【不报】✗ 实测误伤：
			//   Magisk/APatch 不装 META-INF ✓ customize.sh 会按架构删 qjs ✓
			//   把它当篡改 → 官方包自己判自己 ✗✓
			//   删文件对破解者没用（模块会坏）✓ 所以只报"内容被改过"✓
			continue
		}
		h := sha256.Sum256(b)
		if fmt.Sprintf("%x", h[:]) != want {
			bad = append(bad, "文件被改过："+rel)
		}
	}
	// ② 不再检查"多出文件" ✗ 原因：
	//    Magisk / APatch 会往模块目录放 disable / skip_mount / remove / update
	//    这些控制文件 ✓ 如果一律当成篡改 ✗ 会把自己人误伤 ✗✓
	//    改脚本这个主要漏洞已经被清单覆盖 ✓ 所以这里只做"清单内文件必须一致"✓
	return bad
}
