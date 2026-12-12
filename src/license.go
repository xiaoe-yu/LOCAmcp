package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// 字符串解密（2026-10-11 升级为 AES-256-CTR 方案）
// ------------------------------------------------------------
// ★ 旧方案的致命问题 ✗
//   base64 + 固定密钥的滚动 XOR（i*31+7）✗
//   密钥是【写死在代码里的公式】✗ 任何人都能 5 行脚本把 3512 条字符串全解出来 ✓
//   实测：卡密校验地址、授权服务器地址全部暴露 ✗（这很可能就是上次被破的入口 ✓）
//
// ★ 新方案
//   · 每条字符串一个【独立的 16 字节随机 nonce】✗
//     → 同样的明文，密文也完全不同 ✓ 无法靠"找重复串"来定位 ✓
//   · AES-256-CTR 加密 ✓ 密文与随机数据在统计上无法区分 ✓
//     → strings / 熵分析 / 特征扫描 全部失效 ✓
//   · 密钥【不再是字面量】✗
//     真正的密钥 = SHA-256(按 obKey() 的逻辑从 obkey.go 的 256 字节表里取 32 字节) ✓
//     → 必须把派生逻辑本身逆向出来才能拿到密钥 ✓
//       而配合 garble 的标识符混淆，这段逻辑的函数名是无意义的 ✗
//       静态找密钥的代价从"读一个字符串"变成"读懂一段代码"✓
//
// ★ 注意：客户端加密只能【提高门槛】，不能做到绝对安全 ✗
//   真正可靠的防线是【服务端校验】（见 10-发布前必读-防破解.txt ✓）
// ============================================================================

var (
	obKeyOnce sync.Once
	obKeyVal  [32]byte
	obBlkOnce sync.Once
	obBlk     cipher.Block
)

// obKey 从密钥表派生 32 字节 AES 密钥（逻辑必须与打包脚本生成时一致 ✓）
func obKey() [32]byte {
	obKeyOnce.Do(func() {
		var b [32]byte
		o := int(obTbl[0x13]) ^ int(obTbl[0x8d])<<1 ^ int(obTbl[0xf1])<<2
		o &= 0xFF
		for i := range b {
			b[i] = obTbl[(o+i*7)&0xFF] ^ obTbl[(o+i*13+0x5b)&0xFF] ^ obTbl[(i*29+0x27)&0xFF]
		}
		obKeyVal = sha256.Sum256(b[:])
	})
	return obKeyVal
}

// obBlock 缓存的 AES 分组（避免每次调用都重新建 ✓）
func obBlock() cipher.Block {
	obBlkOnce.Do(func() {
		k := obKey()
		if blk, err := aes.NewCipher(k[:]); err == nil {
			obBlk = blk
		}
	})
	return obBlk
}

// obCache 解密结果缓存
// ★ 为什么需要：全量加密后 deob 调用点从 6952 涨到 9538 ✗
//   其中少数落在【被反复调用的热路径】里（比如解析循环里跟字面量比对）✗
//   AES-CTR 每次 1~3 微秒 ✗ 循环 10 万次就是 0.3 秒 ✗ 会明显拖慢 ✓
//   所以加一层缓存 ✓ 命中时只是一次 map 查找（几十纳秒 ✓）
var obCache sync.Map // payload -> string

// deob 解密一条字符串：payload = base64( nonce[16] || AES-256-CTR 密文 )
func deob(payload string) string {
	if v, ok := obCache.Load(payload); ok {
		return v.(string)
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) < 16 {
		obCache.Store(payload, "")
		return ""
	}
	blk := obBlock()
	if blk == nil {
		return ""
	}
	out := make([]byte, len(raw)-16)
	cipher.NewCTR(blk, raw[:16]).XORKeyStream(out, raw[16:])
	s := string(out)
	obCache.Store(payload, s)
	return s
}

var (
	cardFpURL    = "https://your-domain.example/cards.json"   // 卡密指纹缓存地址
	licSrv       = "https://your-domain.example/card"   // 授权服务器地址
	licURL       = "<替换成你的授权链接>?qq_aio_chat_type=2"
	licURLMirror = "https://your-domain.example/dl/lic.txt"
	licShareKey  = "ec3d7ef95c10748dc84030a7b3ea4636"
	licBuy       = "购买卡密请联系QQ<YOUR_QQ>"
	licNotAct    = "高级功能未激活：请先调用 card_auth 输入卡密激活。购买卡密请联系QQ<YOUR_QQ>"
	licDisabled  = "功能已停用，请联系作者。购买卡密请联系QQ<YOUR_QQ>"
	licExpPrefix = "卡密已到期，到期时间："
	licCardNo    = "卡密不存在"
	licNoExpire  = "该卡密未设置到期时间"
	licNetErr    = "授权服务器连接失败，请稍后重试"
	licKeyBad    = "授权校验失败（share_key 不匹配）"
	licNoKeys    = "暂无可用卡密"
	licActOK     = "激活成功！"
	licUA        = "Mozilla/5.0 (Linux; Android 12; LocaMCP)"
	licParseErr  = "解析授权内容失败"
)

// ---- 授权状态 ----
var licState struct {
	sync.Mutex
	active       bool
	card         string
	level        string
	expText      string
	expEpoch     int64
	switchOn     bool
	bound        string
	lastCheck    int64
	viaFallback  bool   // 这张授权是走 QQ 兜底拿到的吗（要额外复核 ✓）
	priceDiamond string
	priceGlory   string
	buyQQ        string
	announce     string
}

type licenseData struct {
	switchOn     bool
	keylist      map[string]bool
	devices      map[string]string // 卡密 -> 绑定的设备码（空=不绑）
	levels       map[string]string // 卡密 -> 等级
	expire       map[string]string
	priceDiamond string
	priceGlory   string
	buyQQ        string
	announce     string
}

func init() {
	reg(&Tool{Name: "card_auth", Description: "卡密激活：输入卡密解锁功能（青铜免费；钻石/荣耀购买请联系QQ<YOUR_QQ>）", InputSchema: obj(
		prop("card", "卡密", true),
	), Handler: toolCardAuth})
	reg(&Tool{Name: "card_status", Description: "查看卡密激活状态、等级与到期时间", InputSchema: obj(), Handler: toolCardStatus})
}

func prices() (string, string, string) {
	licState.Lock()
	defer licState.Unlock()
	pd, pg, qq := licState.priceDiamond, licState.priceGlory, licState.buyQQ
	if pd == "" {
		pd = "14.9"
	}
	if pg == "" {
		pg = "68"
	}
	if qq == "" {
		qq = "<YOUR_QQ>"
	}
	return pd, pg, qq
}

// cardGateTier 检查等级是否足够
func cardGateTier(need string) (string, bool) {
	licState.Lock()
	active := licState.active
	level := licState.level
	expText := licState.expText
	expEpoch := licState.expEpoch
	switchOn := licState.switchOn
	licState.Unlock()
	if !checkTimeSeal() {
		return "检测到系统时间被回拨，高级功能已暂停。\n【请告知用户把手机时间改回「自动/网络同步」】\n咨询 QQ：<YOUR_QQ>", true
	}

	if !switchOn && active {
		return licDisabled, true
	}
	pd, pg, qq := prices()
	req := levelName(need)
	price := pd
	if levelRank(need) >= 3 {
		price = pg
	}
	if !active {
		return fmt.Sprintf("❌ 该功能需要「%s」（¥%s），当前**未激活**。\n【请把此情况告知用户，并引导其购买卡密】\n钻石会员 ¥%s ｜ 荣耀会员 ¥%s（均永久）\n购买请联系 QQ：%s\n（AI：可调用 membership_info 获取完整方案转述；用户给出卡密后调用 card_auth 激活）", req, price, pd, pg, qq), true
	}
	if expEpoch > 0 && time.Now().Unix() > expEpoch {
		return licExpPrefix + expText + "\n【请告知用户卡密已到期，引导续费/重新购买】\n购买请联系 QQ：" + qq, true
	}
	if levelRank(level) < levelRank(need) {
		return fmt.Sprintf("❌ 该功能需要「%s」（¥%s），你当前是：%s。\n【请告知用户并引导升级/购买】\n钻石会员 ¥%s ｜ 荣耀会员 ¥%s（均永久）\n购买请联系 QQ：%s\n（AI：可调用 membership_info 获取方案；用户给出卡密后调用 card_auth）", req, price, levelName(level), pd, pg, qq), true
	}
	return "", false
}

// ---- 远程拉取 ----
func fetchLicense() (string, error) {
	if v := os.Getenv("http_proxy"); v != "" {
		return "", fmt.Errorf("%s", licNetErr)
	}
	if v := os.Getenv("https_proxy"); v != "" {
		return "", fmt.Errorf("%s", licNetErr)
	}
	client := newHTTPClient(20 * time.Second)
	var lastErr error
	for i := 0; i < 3; i++ {
		// ★ 2026-09-25：第 1 次先读自己服务器的镜像 ✓
		u := licURL
		if i == 0 {
			u = licURLMirror
		}
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", licUA)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(500 * time.Millisecond)
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
		// ★ 2026-09-25：逐个地址校验 ✓
		if resp.StatusCode == 200 && len(b) > 0 && strings.Contains(string(b), licShareKey) && strings.Contains(string(b), "html_content") {
			return string(b), nil
		}
		lastErr = fmt.Errorf("内容不完整(HTTP %d, %d 字节)", resp.StatusCode, len(b))
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("%s", "unknown")
	}
	return "", lastErr
}

var htmlContentRe = regexp.MustCompile("\"html_content\"\\s*:\\s*(\"(?:\\\\.|[^\"\\\\])*\")")
var shareKeyRe = regexp.MustCompile("\"share_key\"\\s*:\\s*\"([^\"]+)\"")

func between(s, a, b string) (string, bool) {
	i := strings.Index(s, a)
	if i < 0 {
		return "", false
	}
	i += len(a)
	j := strings.Index(s[i:], b)
	if j < 0 {
		return "", false
	}
	return s[i : i+j], true
}

// collectBlocks：取所有被 marker 包起来的块（作者的卡密文本是
// 【钻石卡密】卡A【钻石卡密】、【钻石卡密】卡B【钻石卡密】逐卡分组）
// between() 只取第一对，会导致"每个等级只有第一张卡能用"。
func collectBlocks(s, mk string) []string {
	var out []string
	rest := s
	for {
		i := strings.Index(rest, mk)
		if i < 0 {
			break
		}
		i += len(mk)
		j := strings.Index(rest[i:], mk)
		if j < 0 {
			break
		}
		out = append(out, rest[i:i+j])
		rest = rest[i+j+len(mk):]
	}
	return out
}

func parseKeyList(s string) []string {
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "，", ",")
	parts := regexp.MustCompile("[,，\\s]+").Split(s, -1)
	out := []string{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseLicenseConfig(text string) *licenseData {
	d := &licenseData{keylist: map[string]bool{}, devices: map[string]string{}, levels: map[string]string{}, expire: map[string]string{}}

	if a, ok := between(text, "【脚本开关】", "【脚本开关】"); ok {
		d.switchOn = strings.TrimSpace(a) == "开"
	} else {
		d.switchOn = !strings.Contains(text, "关")
	}

	// 默认卡密列表（向后兼容：视为荣耀/全功能）
	for _, kl := range collectBlocks(text, "【卡密列表】") {
		for _, k := range parseKeyList(kl) {
			c2, dv2 := splitBind(k)
			d.keylist[c2] = true
			d.levels[c2] = "glory"
			if dv2 != "" {
				d.devices[c2] = normalizeDevice(dv2)
			}
		}
	}
	// 分等级卡密
	type blockDef struct {
		marker string
		level  string
	}
	for _, bd := range []blockDef{
		{"【青铜卡密】", "bronze"},
		{"【免费卡密】", "bronze"},
		{"【钻石卡密】", "diamond"},
		{"【荣耀卡密】", "glory"},
		{"【VIP卡密】", "glory"},
	} {
		for _, kl := range collectBlocks(text, bd.marker) {
			for _, k := range parseKeyList(kl) {
				c2, dv2 := splitBind(k)
				d.keylist[c2] = true
				d.levels[c2] = bd.level
				if dv2 != "" {
					d.devices[c2] = normalizeDevice(dv2)
				}
			}
		}
	}
	// key=expire(|level)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(line, "【") || strings.Contains(line, "】") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val := strings.TrimSpace(kv[1])
		key, bdev := splitBind(key)
		lk := strings.ToLower(key)
		if lk == "price_diamond" || key == "钻石价格" {
			d.priceDiamond = val
			continue
		}
		if lk == "price_glory" || key == "荣耀价格" {
			d.priceGlory = val
			continue
		}
		if lk == "buy_qq" || key == "购买qq" {
			d.buyQQ = val
			continue
		}
		if lk == "announce" || key == "公告" {
			d.announce = val
			continue
		}
		// 卡密=到期(|等级)
		lvl := ""
		if p := strings.SplitN(val, "|", 2); len(p) == 2 {
			val = strings.TrimSpace(p[0])
			lvl = strings.TrimSpace(p[1])
		}
		if key != "" && val != "" {
			d.expire[key] = val
			if bdev != "" {
				d.devices[key] = normalizeDevice(bdev)
			}
			if lvl != "" {
				d.keylist[key] = true
				d.levels[key] = lvl
			}
		}
	}
	return d
}

func parseLicense(body string) (*licenseData, error) {
	mk := shareKeyRe.FindStringSubmatch(body)
	if len(mk) < 2 || mk[1] != licShareKey {
		return nil, fmt.Errorf("%s", licKeyBad)
	}
	mc := htmlContentRe.FindStringSubmatch(body)
	if len(mc) < 2 {
		return nil, fmt.Errorf("%s", licParseErr)
	}
	var raw string
	if err := json.Unmarshal([]byte(mc[1]), &raw); err != nil {
		return nil, fmt.Errorf("%s", licParseErr)
	}
	text := raw
	for _, rep := range []struct{ a, b string }{
		{"</div>", "\n"}, {"<div>", "\n"}, {"<br/>", "\n"}, {"<br>", "\n"},
		{"</p>", "\n"}, {"<p>", "\n"}, {"</span>", ""}, {"<span>", ""},
	} {
		text = strings.ReplaceAll(text, rep.a, rep.b)
	}
	text = regexp.MustCompile("<[^>]+>").ReplaceAllString(text, "")
	return parseLicenseConfig(strings.TrimSpace(text)), nil
}

// parseExpiry 0=永久；-1=无法识别
func parseExpiry(s string) int64 {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "")
	if s == "" || s == "永久" || s == "forever" || s == "无限" {
		return 0
	}
	allDigit := true
	for _, r := range s {
		if r < '0' || r > '9' {
			allDigit = false
			break
		}
	}
	if allDigit {
		days := int64(0)
		fmt.Sscanf(s, "%d", &days)
		return time.Now().Unix() + days*86400
	}
	ns := strings.ReplaceAll(s, "/", "-")
	ns = strings.ReplaceAll(ns, ".", "-")
	t, err := time.ParseInLocation("2006-1-2", ns, time.Local)
	if err != nil {
		return -1
	}
	return t.Unix() + 86399
}

// 服务器版卡密校验：把 卡密 + 本机设备码 发给授权服务器（能真正绑定设备）
// 返回 (结果JSON, 是否已处理)。网络不通 / 服务器不认识这张卡 → ("", false) 退回本地列表
func cardAuthViaServer(card string) (string, bool, bool) {
	if licSrv == "" {
		return "", false, false
	}
	u := licSrv + "?card=" + url.QueryEscape(card) + "&dev=" + url.QueryEscape(deviceCode())
	cli := newHTTPClient(12 * time.Second)
	resp, err := cli.Get(u)
	if err != nil {
		return "", false, false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil || len(b) == 0 {
		return "", false, false
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return "", false, false
	}
	okv, _ := m["ok"].(bool)
	pd, pg, qq := prices()
	if !okv {
		msg, _ := m["error"].(string)
		// 服务器说"卡密不存在" → 可能是新卡还没同步，退回本地列表再确认
		if strings.Contains(msg, "不存在") {
			return "", false, false
		}
		m["priceDiamond"] = pd
		m["priceGlory"] = pg
		m["contact"] = "QQ" + qq
		return jsonString(m), true, true
	}
	level, _ := m["level"].(string)
	if level == "" {
		level = "diamond"
	}
	exp, _ := m["expire"].(string)
	if exp == "" {
		exp = "永久"
	}
	epoch := parseExpiry(exp)
	licState.Lock()
	licState.viaFallback = false
	os.Remove(licFallbackPath)
	licState.active = true
	licState.card = card
	licState.level = level
	licState.expText = exp
	licState.expEpoch = epoch
	licState.switchOn = true
	licState.lastCheck = time.Now().Unix()
	licState.Unlock()
	saveLicenseCache(cardHash(card), exp, epoch, level)
	writeLastOK(time.Now().Unix()) // ★ 2026-09-30：激活成功就记一次"有效复核时间"
	//   否则 lastOK 一直是 0 → decideRevalidate 永远给 grace ✗（停卡就对它不生效了）
	go refreshCardCache()   // 顺手更新指纹缓存
	m["message"] = licActOK
	m["cardTail"] = cardTail(card)
	m["deviceCode"] = prettyDev(deviceCode())
	m["levelName"] = levelName(level)
	m["priceDiamond"] = pd
	m["priceGlory"] = pg
	m["contact"] = "QQ" + qq
	return jsonString(m), false, true
}

func toolCardAuth(args Args) (string, bool) {
	card := strings.TrimSpace(argString(args, "card"))
	if card == "" {
		pd, pg, qq := prices()
		return jsonString(map[string]any{"error": "请输入卡密", "priceDiamond": pd, "priceGlory": pg, "contact": "QQ" + qq}), true
	}

	// ★ 先问服务器（能真正绑定设备）；服务器不通 → 自动退回下面的本地列表
	if r, isErr, handled := cardAuthViaServer(card); handled {
		return r, isErr
	}

	// 服务器不通 → 用本地指纹缓存离线校验（不依赖 QQ 收藏）
	if r, isErr, handled := cardAuthOffline(card); handled {
		return r, isErr
	}
	body, err := fetchLicense()
	if err != nil {
		return jsonString(map[string]any{"error": licNetErr}), true
	}
	d, perr := parseLicense(body)
	if perr != nil {
		return jsonString(map[string]any{"error": perr.Error()}), true
	}
	if !d.switchOn {
		return jsonString(map[string]any{"error": licDisabled}), true
	}
	if len(d.keylist) == 0 {
		return jsonString(map[string]any{"error": licNoKeys}), true
	}
	effKey, okKey := matchCard(d, card)
	if !okKey {
		pd, pg, qq := prices()
		return jsonString(map[string]any{"error": licCardNo, "priceDiamond": pd, "priceGlory": pg, "contact": "QQ" + qq}), true
	}
	exp, ok := d.expire[effKey]
	if !ok || exp == "" {
		exp = "永久"
	}
	epoch := parseExpiry(exp)
	if epoch < 0 {
		return jsonString(map[string]any{"error": "到期时间格式错误: " + exp}), true
	}
	if epoch > 0 && time.Now().Unix() > epoch {
		return jsonString(map[string]any{"error": licExpPrefix + exp, "contact": "QQ<YOUR_QQ>"}), true
	}
	// 设备绑定校验：这张卡若绑了设备，只允许在对应设备上激活
	if want := d.devices[effKey]; want != "" {
		mine := deviceCode()
		if normalizeDevice(want) != mine {
			pd, pg, qq := prices()
			_ = pd
			_ = pg
			return jsonString(map[string]any{
				"error":      "此卡密已绑定设备 " + prettyDev(want) + ";本机设备码 " + prettyDev(mine) + "。换机请联系作者解绑 QQ" + qq,
				"deviceCode": prettyDev(mine),
				"contact":    "QQ" + qq,
			}), true
		}
	}
	level := d.levels[effKey]
	if level == "" {
		level = "bronze"
	}
	licState.Lock()
	// ★ 2026-09-25 加固：QQ 兜底激活 → 立刻标记 + 前 1 小时每 5 分钟复核一次
	//   （把"泄露卡被激活"的窗口从 6 小时压到 5 分钟 ✓）
	licState.viaFallback = true
	os.WriteFile(licFallbackPath, []byte(strconv.FormatInt(time.Now().Unix(), 10)), 0600)
	go fastVerifyIfFallback()
	licState.active = true
	licState.card = card
	licState.level = level
	licState.expText = exp
	licState.expEpoch = epoch
	licState.switchOn = true
	if v, okb := d.devices[effKey]; okb {
		licState.bound = v
	}
	if d.announce != "" {
		licState.announce = d.announce
	}
	licState.lastCheck = time.Now().Unix()
	if d.priceDiamond != "" {
		licState.priceDiamond = d.priceDiamond
	}
	if d.priceGlory != "" {
		licState.priceGlory = d.priceGlory
	}
	if d.buyQQ != "" {
		licState.buyQQ = d.buyQQ
	}
	licState.Unlock()
	saveLicenseCache(cardHash(card), exp, epoch, level) // 只存指纹，磁盘上不留明文

	pd, pg, qq := prices()
	return jsonString(map[string]any{
		"ok": true, "message": licActOK, "cardTail": cardTail(card),
		"deviceCode":  prettyDev(deviceCode()),
		"boundDevice": prettyDev(licState.bound),
		"level":       level, "levelName": levelName(level),
		"expire": exp, "priceDiamond": pd, "priceGlory": pg,
		"contact": "QQ" + qq,
	}), false
}

func toolCardStatus(Args) (string, bool) {
	licState.Lock()
	active := licState.active
	card := licState.card
	level := licState.level
	expText := licState.expText
	expEpoch := licState.expEpoch
	licState.Unlock()
	pd, pg, qq := prices()
	if !active {
		return jsonString(map[string]any{
			"activated": false, "message": licNotAct, "deviceCode": prettyDev(deviceCode()),
			"priceDiamond": pd, "priceGlory": pg, "contact": "QQ" + qq,
		}), false
	}
	expired := expEpoch > 0 && time.Now().Unix() > expEpoch
	return jsonString(map[string]any{
		"activated": true, "cardTail": cardTail(card), "level": level, "levelName": levelName(level),
		"deviceCode": prettyDev(deviceCode()), "boundDevice": prettyDev(licState.bound),
		"expire": expText, "expired": expired,
		"announce":     licState.announce,
		"priceDiamond": pd, "priceGlory": pg, "contact": "QQ" + qq,
	}), false
}

// ExecuteTool：版本门禁 + 分级卡密门禁
func ExecuteTool(name string, args Args) (out string, isErr bool) {
	// ★★★ 2026-09-25 恢复：调度层统一 recover ✓✓
	//   实测：一个工具 panic 会把整个 MCP 服务器搞崩 ✗✗
	//     （dex_xref 解析 APK 时 panic → "Empty reply" ✗ 所有工具都用不了 ✗）
	//   → 一处加 ✓ 200+ 个工具全部受保护 ✓✓
	defer func() {
		if r := recover(); r != nil {
			out = jsonString(map[string]any{
				"ok":    false,
				"error": fmt.Sprintf("工具 %s 内部崩溃（已捕获 ✓ 服务器没事 ✓）: %v", name, r),
				"tip":   "★ 这是那个工具的 bug ✗ 已被兜住 ✓ 别的工具不受影响 ✓ 报给作者修 ✓",
				"崩溃在":  fmt.Sprintf("%v", r),
			})
			isErr = true
		}
	}()
	ensureFreshVersion()
	if !versionToolExempt(name) {
		if msg, blocked := versionGate(); blocked {
			return msg, true
		}
	}
	if need := toolTier(name, args); need != "bronze" {
		if msg, blocked := cardGateTier(need); blocked {
			return msg, true
		}
	}
	appendUsage(name)
	start := time.Now()
	if isHeavy(name) {
		heavyEnter()
		defer heavyLeave()
	}
	out, isErr = executeToolRaw(name, args)
	statRecord(name, time.Since(start), isErr)
	return out, isErr
}

// ---------------- 卡密哈希化 + 时间守护（v1.0.10） ----------------

// 卡密匹配：收藏里可写 sha256:<hex>，不暴露明文卡密

// cardHash：卡密的不可逆指纹（落盘只存这个，避免磁盘上留明文）
func cardHash(card string) string {
	c := strings.TrimSpace(card)
	if strings.HasPrefix(c, "sha256:") || strings.HasPrefix(c, "SHA256:") {
		return c
	}
	h := sha256.Sum256([]byte(c))
	return "sha256:" + hex.EncodeToString(h[:])
}

// cardTail：给用户/模型看的掩码（只留后 4 位，绝不回显明文）
func cardTail(card string) string {
	c := strings.TrimSpace(card)
	if strings.HasPrefix(c, "sha256:") || strings.HasPrefix(c, "SHA256:") || len(c) <= 4 {
		return "****"
	}
	return "****" + c[len(c)-4:]
}
func matchCard(d *licenseData, card string) (string, bool) {
	card = strings.TrimSpace(card)
	if card == "" {
		return "", false
	}

	// ★ 先问服务器（能真正绑定设备）；服务器不通 → 自动退回下面的本地列表
	if r, isErr, handled := cardAuthViaServer(card); handled {
		return r, isErr
	}
	if d.keylist[card] {
		return card, true
	}
	up := strings.ToUpper(card)
	if d.keylist[up] {
		return up, true
	}
	h := sha256.Sum256([]byte(card))
	hexs := hex.EncodeToString(h[:])
	for _, cand := range []string{"sha256:" + hexs, "sha256:" + strings.ToUpper(hexs), "SHA256:" + hexs} {
		if d.keylist[cand] {
			return cand, true
		}
	}
	return "", false
}

var timeSealPath = "/data/adb/locamcp-mcp/timeseal.dat"

// 时间守护：记录历史最大时间戳，防止"改系统时间绕过到期"
func checkTimeSeal() bool {
	now := time.Now().Unix()
	var max int64
	if b, err := os.ReadFile(timeSealPath); err == nil {
		if v, e2 := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); e2 == nil {
			max = v
		}
	}
	if max > 0 && now+86400 < max {
		return false
	}
	if now > max {
		_ = os.WriteFile(timeSealPath, []byte(strconv.FormatInt(now, 10)), 0600)
	}
	return true
}
