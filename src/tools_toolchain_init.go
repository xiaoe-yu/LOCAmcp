package main

// ============================================================================
// tools_toolchain_init.go —— 一键初始化工具链（2026-09-25 新增）
// ----------------------------------------------------------------------------
// ★ 目标：用户**不用装 Termux**、不用敲命令 ✓ 说一句"装工具链"就完事 ✓
//   · 从官网/网盘把预打包的 Termux 工具链拉下来（163MB）
//   · SHA256 校验（防篡改/防半包）
//   · 用**模块自带的 7zz** 解到 /data/data/com.termux/files/（同路径 → 二进制直接用 ✓）
//   · 解完自动自检（java/javac/aapt2/apktool/jadx/dx 全跑一遍）
//   · 顺手把 android.jar 放到模块目录（apk_build 要用 ✓）
//   · 支持断点续传（Range）+ 多通道回退 ✓ 进度可查 ✓
// ============================================================================

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ★ 混合 const 里的字符串【必须搬出来】✗
//   deob() 不是常量表达式 ✗ 留在 const 里就没法加密 ✓
var (
	tcBundleSHA   = "39fa3d7eb55e3a3f2f536ae052b0d2b2b3a1cc59fd56281e9dfcbab058501622"
	tcBundlePath  = "/data/local/tmp/toolchain-termux.tar.zst"
	tcProgPath    = "/data/adb/locamcp-mcp/toolchain_init.progress"
	tcInitLock    = "/data/adb/locamcp-mcp/toolchain_init.lock"
	tcPrefixDir   = "/data/data/com.termux/files"
	tcUsrDir      = "/data/data/com.termux/files/usr"
	tcAndroidJar  = "/data/adb/locamcp-mcp/android.jar"
)

const (
	tcBundleBytes = 170425501
)

var tcURLs = []string{
	"https://your-domain.example/dl/toolchain-termux.tar.zst",
	"https://www.your-domain.example/dl/toolchain-termux.tar.zst",
}

func init() {
	go tcAutoInstall()   // ★ 新手友好：开机自查，缺工具链就自动装 ✓
	reg(&Tool{Name: "toolchain_init", Description: "一键装好工具链(apktool/jadx/aapt2/java/dx 免装Termux免折腾 装完 apk_build 等高级工具就能用)", InputSchema: obj(
		prop("force", "已就绪也重装一遍，默认 false", false),
	), Handler: toolToolchainInit})
}

func tcLog(s string) {
	os.MkdirAll("/data/adb/locamcp-mcp/logs", 0o755)
	f, err := os.OpenFile("/data/adb/locamcp-mcp/logs/toolchain_init.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(time.Now().Format("2006-01-02 15:04:05") + " " + s + "\n")
}

// tcSet 写进度（stage/pct/bytes/total/msg）
func tcSet(stage string, pct int, msg string) {
	m := map[string]any{"stage": stage, "pct": pct, "msg": msg, "ts": time.Now().Unix()}
	if fi, err := os.Stat(tcBundlePath); err == nil {
		m["bytes"] = fi.Size()
		m["total"] = tcBundleBytes
		if stage == "下载" && tcBundleBytes > 0 {
			m["pct"] = int(fi.Size() * 100 / tcBundleBytes)
		}
	}
	if b, err := json.Marshal(m); err == nil {
		os.WriteFile(tcProgPath, b, 0o600)
	}
}

func tcProgress() map[string]any {
	b, err := os.ReadFile(tcProgPath)
	if err != nil {
		return map[string]any{"stage": "无记录"}
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return map[string]any{"stage": "解析失败"}
	}
	return m
}

func tcRunning() bool {
	b, err := os.ReadFile(tcInitLock)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 0 {
		return false
	}
	_, err = os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// tcReady 工具链是否就绪（缺一个都不算 ✓）
func tcReady() bool {
	for _, b := range []string{"java", "javac", "aapt2", "apktool", "dx"} {
		if !tmHas(b) {
			return false
		}
	}
	return true
}

// tcVersions 逐个跑一遍版本（自检 ✓）
func tcVersions() map[string]string {
	out := map[string]string{}
	checks := []struct{ name, cmd string }{
		{"java", "java -version"},
		{"javac", "javac -version"},
		{"aapt2", "aapt2 version"},
		{"apktool", "apktool --version"},
		{"jadx", "jadx --version"},
		{"dx", "dx --version"},
	}
	for _, c := range checks {
		if !tmHas(c.name) {
			out[c.name] = "缺 ✗"
			continue
		}
		r := tmRun(c.cmd+" 2>&1 | head -1", 60)
		v := strings.TrimSpace(r.Stdout + r.Stderr)
		if v == "" {
			v = "（无输出）"
		}
		if len(v) > 60 {
			v = v[:60]
		}
		out[c.name] = v
	}
	return out
}

func toolToolchainInit(args Args) (string, bool) {
	force := argBool(args, "force", false)
	if tcReady() && !force {
		// ★ 2026-09-30 修复："假失败"快照
		//   工具链已就绪时不会再跑 tcRun ✗ → 上次失败留下的
		//   「下载失败 / stage=失败 / pct=0」会一直挂在 status 里骗人 ✗✗
		//   → 这里顺手把它刷成真实状态（完成 / 100% / 工具链就绪 ✓）
		tcSet("完成", 100, "工具链就绪 ✓")
		tcWriteStatus("安装流程结束")
		return jsonString(map[string]any{
			"ok": true, "状态": "已就绪（不用装 ✓）",
			"版本": tcVersions(),
			"tip": "想重装可以加 force=true ✓",
		}), false
	}
	if tcRunning() {
		return jsonString(map[string]any{
			"ok": true, "状态": "正在装 ✓", "进度": tcProgress(),
			"tip": "再调一次 toolchain_init 看最新进度 ✓（装完状态会变成就绪 ✓）",
		}), false
	}
	go tcRun(force)
	return jsonString(map[string]any{
		"ok": true, "状态": "已开始 ✓",
		"预计": "2~5 分钟（下载 163MB + 解包 2679 个文件）",
		"tip": "再调一次 toolchain_init 可以看进度 ✓",
	}), false
}

func tcRun(force bool) {
	os.MkdirAll("/data/adb/locamcp-mcp", 0o700)
	os.WriteFile(tcInitLock, []byte(strconv.Itoa(os.Getpid())), 0o600)
	defer os.Remove(tcInitLock)
	tcLog("=== 开始初始化（force=" + fmt.Sprint(force) + "）===")

	// 0) 目录准备
	os.MkdirAll(tcPrefixDir+"/usr", 0o755)
	os.MkdirAll(tcPrefixDir+"/home", 0o771)
	tcSet("准备", 1, "创建 Termux 目录结构")

	// 1) 下载（带续传 + 多通道）
	if !force && tcBundleOK() {
		tcSet("校验", 40, "已有完整包（跳过下载）")
	} else {
		tcSet("下载", 2, "开始下载工具链（163MB）")
		if err := tcDownload(); err != nil {
			tcSet("失败", 0, "下载失败："+err.Error())
			tcLog("下载失败: " + err.Error())
			return
		}
	}

	// 2) 校验 SHA256（★ 2026-09-30 修复：失败不再直接放弃 → 删掉残包重下一次，能自愈）
	tcSet("校验", 45, "校验 SHA256")
	if !tcBundleOK() {
		tcLog("SHA256 校验没过 → 删除残包，重下一次（防脏半包永久卡死）")
		os.Remove(tcBundlePath)
		tcSet("下载", 2, "开始下载工具链（163MB）")
		_ = tcDownload()
		if !tcBundleOK() {
			tcSet("失败", 0, "SHA256 不匹配（包不完整或被改过）")
			tcLog("SHA256 不匹配")
			return
		}
	}

	// 3) 解包（模块自带 7zz ✓）
	tcSet("解包", 50, "解包中（这一步最慢）")
	if err := tcExtract(); err != nil {
		tcSet("失败", 0, "解包失败："+err.Error())
		tcLog("解包失败: " + err.Error())
		return
	}

	// 4) 收尾：android.jar / 权限 / 属主
	tcSet("收尾", 92, "补 android.jar + 权限")
	tcPostInstall()

	// 5) 自检
	tcSet("自检", 96, "逐个跑版本")
	vers := tcVersions()
	ok := tcReady()
	tcLog("自检结果: " + jsonString(vers))
	if ok {
		tcSet("完成", 100, "工具链就绪 ✓")
	} else {
		tcSet("完成但有缺", 100, "部分工具没起来，看 版本 明细")
	}
	tcWriteStatus("安装流程结束")
	tcLog("=== 结束 ok=" + fmt.Sprint(ok) + " ===")
}

// tcBundleOK 包存在且 sha256 对
func tcBundleOK() bool {
	fi, err := os.Stat(tcBundlePath)
	if err != nil || fi.Size() != tcBundleBytes {
		return false
	}
	f, err := os.Open(tcBundlePath)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == tcBundleSHA
}

func tcDownload() error {
	var lastErr error
	for _, u := range tcURLs {
		tcLog("尝试下载: " + u)
		if err := tcDownloadOne(u); err == nil {
			return nil
		} else {
			lastErr = err
			tcLog("通道失败: " + err.Error())
		}
	}
	return lastErr
}

// tcHeadOK 文件头必须是 zstd 魔数 28 B5 2F FD（★ 2026-09-30 新增）
// 为什么需要：下载失败时官网会留下"HTML 残包"（SPA fallback 页面 16381 字节）。
// 旧逻辑只按"大小"判断脏包 → 残包会被当成断点续传的起点往后追加写 →
// 拼出来的文件"大小刚好等于预期、SHA256 永远不对"，而且下次因为 size==预期 直接跳过下载
// → 永久卡死、无法自愈（用户只能手动删 /data/local/tmp 下的包）。
// 修法：续传前先验前 4 字节魔数，不对就删掉从头下（另配合 tcRun 里 SHA 失败自动删包重试）。
func tcHeadOK(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4)
	if n, err := io.ReadFull(f, b); err != nil || n < 4 {
		return false
	}
	return b[0] == 0x28 && b[1] == 0xB5 && b[2] == 0x2F && b[3] == 0xFD
}

func tcDownloadOne(u string) error {
	var have int64
	if fi, err := os.Stat(tcBundlePath); err == nil {
		have = fi.Size()
	}
	if have > tcBundleBytes { // 比预期大 → 脏文件，重来
		os.Remove(tcBundlePath)
		have = 0
	}
	// ★ 2026-09-30 修复：残包预检（见 tcHeadOK 注释）—— 前 4 字节不是 zstd 魔数就删掉，从 0 重下
	if have > 0 && !tcHeadOK(tcBundlePath) {
		tcLog(fmt.Sprintf("残包预检失败：前4字节不是 zstd 魔数（size=%d）→ 删除后从头下载", have))
		os.Remove(tcBundlePath)
		have = 0
	}
	if have == tcBundleBytes {
		return nil
	}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 12; LocaMCP)")
	if have > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	cli := newHTTPClient(30 * time.Minute)
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if have > 0 && resp.StatusCode == 200 { // 服务器不支持续传 → 覆盖重下
		have = 0
	}
	f, err := os.OpenFile(tcBundlePath, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if have > 0 {
		if _, err := f.Seek(have, io.SeekStart); err != nil {
			return err
		}
	} else {
		if err := f.Truncate(0); err != nil {
			return err
		}
	}
	buf := make([]byte, 256<<10)
	var done int64 = have
	lastReport := time.Now()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			done += int64(n)
			if time.Since(lastReport) > 2*time.Second {
				lastReport = time.Now()
				tcSet("下载", int(done*100/tcBundleBytes), fmt.Sprintf("已下载 %.0fMB / 163MB", float64(done)/1048576))
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	tcLog(fmt.Sprintf("下载完成 %d 字节", done))
	if done != tcBundleBytes {
		return fmt.Errorf("大小不对：%d / %d", done, tcBundleBytes)
	}
	return nil
}

// tcExtract 用模块自带 7zz 解包（同路径 → Termux 二进制直接可用）
func tcExtract() error {
	zz := ""
	for _, p := range []string{
		"/data/adb/modules/locamcp.android/assets/bin/7zz",
		"/data/adb/locamcp-mcp/bin/7zz",
		"/data/local/tmp/zcr521_extract/bin/arm64-v8a/7zz",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			zz = p
			break
		}
	}
	if zz == "" {
		zz = tmWhich("7zz")
	}
	if zz == "" {
		return fmt.Errorf("%s", "找不到 7zz")
	}
	os.Chmod(zz, 0o755) // assets 里可能是 644 ✗ 先补执行位
	r := tmRun("cd "+shq(tcPrefixDir)+" && "+shq(zz)+" x -y -bso0 -bsp0 "+shq(tcBundlePath)+" 2>&1 | tail -6", 1800)
	out := strings.TrimSpace(r.Stdout + r.Stderr)
	if out != "" {
		tcLog("7zz 输出: " + out)
	}
	// ★ 2026-11-28 修：`.tar.zst` 是【两层】容器 ✗ 7zz 只解掉 zstd 外层 ✓
	//   实测 7-Zip 26.01 对 toolchain-termux.tar.zst 只吐出 375MB 的 .tar，
	//   目录里当然没有 usr/bin/java → 一律判"解包失败"，用户看到的就是
	//   「下载完了但解不开」，而且每失败一次就在前缀目录里留一个 375MB 的 tar ✗
	//   这里补一层：解完发现里面还是 tar 就再解一次（最多 2 层，防递归炸弹）
	for i := 0; i < 2; i++ {
		if _, err := os.Stat(tcUsrDir + "/bin/java"); err == nil {
			break
		}
		inner := ""
		if ents, err := os.ReadDir(tcPrefixDir); err == nil {
			for _, e := range ents {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".tar") {
					inner = filepath.Join(tcPrefixDir, e.Name())
					break
				}
			}
		}
		if inner == "" {
			break
		}
		// ★ 内层必须用 tar 解 ✗ 不能用 7zz ✗
		//   实测 7zz 26.01 会把 usr/bin/java 这类【相对软链】当成"危险路径"忽略掉 ✗
		//   （日志：Dangerous link path was ignored : usr/bin/java : ../lib/jvm/...）
		//   → 结果 java 变成 0 字节普通文件 ✗ 工具链照样不可用 ✗
		//   系统自带的 toybox tar 处理相对软链是正常的 ✓
		tarBin := ""
		for _, tp := range []string{"/system/bin/tar", tcUsrDir + "/bin/tar"} {
			if fi, err := os.Stat(tp); err == nil && !fi.IsDir() {
				tarBin = tp
				break
			}
		}
		var r2 cmdResult
		if tarBin != "" {
			r2 = runShell("cd "+shq(tcPrefixDir)+" && "+shq(tarBin)+" -xf "+shq(inner)+" 2>&1 | tail -6", 1800)
		} else {
			r2 = tmRun("cd "+shq(tcPrefixDir)+" && "+shq(zz)+" x -y -bso0 -bsp0 "+shq(inner)+" 2>&1 | tail -6", 1800)
		}
		if out2 := strings.TrimSpace(r2.Stdout + r2.Stderr); out2 != "" {
			tcLog("7zz 输出: " + out2)
		}
		_ = os.Remove(inner) // 解开后删掉这一层 tar（省 375MB）
	}

	if _, err := os.Stat(tcUsrDir + "/bin/java"); err != nil {
		return fmt.Errorf("解包后没看到 java：%s"+"（包里的 usr/ 没解出来；多半是容器是两层 .tar.zst 但内层没解开，见 logs/toolchain_init.log）", out)
	}
	// 权限兜底（7zz 一般会保留 ✓ 但保险起见）
	tmRun("chmod 755 "+tcUsrDir+"/bin/* 2>/dev/null; chmod 755 "+tcUsrDir+"/lib/*.so* 2>/dev/null; true", 300)
	return nil
}

func tcPostInstall() {
	// android.jar：apk_build 编译 Java 必需（包里带了一份 ✓ 放到模块目录）
	if _, err := os.Stat(tcAndroidJar); err != nil {
		src := tcUsrDir + "/share/locamcp/android.jar"
		if _, err := os.Stat(src); err == nil {
			if b, err := os.ReadFile(src); err == nil {
				os.WriteFile(tcAndroidJar, b, 0o644)
				tcLog("已补 android.jar → " + tcAndroidJar)
			}
		}
	}
	// 如果用户装了 Termux（有 app 的 uid）→ 把属主还给它，免得他的 Termux 打不开 ✓
	r := runShell("dumpsys package com.termux 2>/dev/null | grep -m1 'userId=' | tr -d ' '", 30)
	line := strings.TrimSpace(r.Stdout)
	if i := strings.Index(line, "userId="); i >= 0 {
		uid := strings.Trim(line[i+7:], "=")
		if n, err := strconv.Atoi(uid); err == nil && n > 0 {
			tmRun("chown -R "+itoa(n)+":"+itoa(n)+" "+tcPrefixDir+" 2>/dev/null; true", 600)
			tcLog("已把属主交给 Termux uid=" + itoa(n))
			// ★ 2026-10-01 修（今天买家 Termux 被搞瘸的元凶 ✗）：
			//   解包后只 chown 不够 ✗ 还必须修【权限】和【SELinux 标签】✗
			//   权限：a+rX（大写 X ✓ = 目录和原本可执行的文件加 x ✓ 千万别用 644 ✗ 会把 .so 执行位抹掉 ✗
			//         那会让 Termux 里 curl/apt 全报 "library xxx not found" ✗✗）
			//   标签：必须和 /data/data/<包名> 一致（shell_data_file ✗ → Termux 被 SELinux 拦住 ✗）
			//         ★ 绝不 hardcode uid/标签 ✗ 一律从 App 自己的目录读权威值 ✓
			tmRun("CTX=$(ls -Zd /data/data/com.termux 2>/dev/null | awk '{print $1}'); [ -n \"$CTX\" ] && chcon -R \"$CTX\" "+tcPrefixDir+" >/dev/null 2>&1; chmod -R a+rX "+tcPrefixDir+" >/dev/null 2>&1", 900)
		}
	}
	tcLog("收尾完成")
}

// ============================================================================
// 新手友好：自动检查 + 自动安装（2026-09-25）
// ----------------------------------------------------------------------------
// ★ 目标：新手刷完模块**什么都不用做** ✓
//   开机 → 20 秒后自查 → 缺工具链就自动下载安装（**只在 WiFi 下** ✓ 不偷跑流量 ✗）
//   → 状态随时可查（App / 终端 / AI 都能读同一个文件 ✓）
// ★ 想关掉：config.env 里写 AUTO_TOOLCHAIN=0 ✓
// ============================================================================

var tcStatusPath = "/data/adb/locamcp-mcp/toolchain.status.json"

func tcAutoDisabled() bool {
	v := strings.TrimSpace(configValue("AUTO_TOOLCHAIN"))
	return v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "off")
}

// tcOnWifi 是否连着 WiFi（没连就等一等 ✓ 不偷跑流量 ✗）
func tcOnWifi() bool {
	r := runShell("ip -o addr show wlan0 2>/dev/null | grep -c 'inet '", 15)
	return strings.TrimSpace(r.Stdout) != "0" && strings.TrimSpace(r.Stdout) != ""
}

// tcWriteStatus 写一份"人话状态"，App/终端/AI 都能直接读 ✓
func tcWriteStatus(extra string) {
	m := map[string]any{
		"ready":    tcReady(),
		"progress": tcProgress(),
		"ts":       time.Now().Unix(),
		"time":     time.Now().Format("2006-01-02 15:04:05"),
	}
	if extra != "" {
		m["note"] = extra
	}
	if tcReady() {
		m["versions"] = tcVersions()
	}
	if b, err := json.Marshal(m); err == nil {
		os.WriteFile(tcStatusPath, b, 0o644)
	}
}

// tcStatusLine 一行式状态（给新手看 ✓）
func tcStatusLine() string {
	if tcReady() {
		return "工具链 ✓ 已就绪（apktool/jadx/aapt2/java 都能用了 ✓）"
	}
	if tcRunning() {
		p := tcProgress()
		return fmt.Sprintf("工具链 ⏳ 正在装：%v %v%% %v", p["stage"], p["pct"], p["msg"])
	}
	return "工具链 ✗ 还没装（对 AI 说一句「装工具链」就行 ✓ 或敲 action.sh toolchain ✓）"
}

// tcAutoInstall 开机自查：缺就自动装（新手零操作 ✓）
func tcAutoInstall() {
	if tcAutoDisabled() {
		tcLog("自动安装已关闭（AUTO_TOOLCHAIN=0）")
		return
	}
	time.Sleep(20 * time.Second) // 等服务起稳、网络就绪
	if tcReady() {
		tcLog("自动检查：工具链已就绪 ✓")
		tcWriteStatus("自动检查：已就绪")
		return
	}
	if tcRunning() {
		return
	}
	for i := 0; i < 10; i++ { // 最多等 5 分钟 WiFi
		if tcOnWifi() {
			break
		}
		tcLog("自动检查：没连 WiFi，暂不下载（不偷跑流量 ✓）")
		tcSet("等待 WiFi", 0, "检测到移动网络，等连上 WiFi 再自动下载（不用操作 ✓）")
		tcWriteStatus("等 WiFi 中")
		time.Sleep(30 * time.Second)
	}
	if !tcOnWifi() && !tcReady() {
		tcLog("自动检查：一直是移动网络 → 留给你手动触发")
		tcSet("待手动", 0, "没等到 WiFi：对 AI 说「装工具链」即可（或用行动数据）")
		tcWriteStatus("等 WiFi 中")
		return
	}
	tcLog("自动检查：缺工具链 → 自动开始安装")
	tcSet("自动安装", 0, "检测到工具链缺失，自动下载安装中（你什么都不用做 ✓）")
	tcWriteStatus("自动安装中")
	tcRun(false)
	tcWriteStatus("自动安装结束")
}

// ---------------------------------------------------------------------------
// 2026-10-24 新增：工具链【功能】自检（不只看文件在不在）
//   用户实测：aapt2 能跑 --version、status 报 ok:true ✗
//            但 `aapt2 compile --dir res` 一遇到 PNG 就 Bus error(135) ✗
//            → toolchain_status 的 ok 是假的 ✓
//   这里真跑一次最小编译（XML + PNG 各一个）✓ 能过才算真就绪 ✓
// ---------------------------------------------------------------------------
func tcFunctionalCheck() (bool, string) {
	if !tmHas("aapt2") {
		return false, "没找到 aapt2"
	}
	tmp := filepath.Join(workDir(), "tc-selftest")
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "res", "values"), 0o755); err != nil {
		return false, "建自检目录失败：" + err.Error()
	}
	xml := "<?xml version=\"1.0\" encoding=\"utf-8\"?>" + "\n" +
		"<resources><string name=\"locamcp_selftest\">1</string></resources>" + "\n"
	if err := os.WriteFile(filepath.Join(tmp, "res", "values", "strings.xml"), []byte(xml), 0o644); err != nil {
		return false, "写自检 XML 失败：" + err.Error()
	}
	// 1x1 透明 PNG（经典 67 字节）。★ 必须带 PNG：用户机器上就是 PNG 崩、纯 XML 是好的 ✓
	pngHex := "89504e470d0a1a0a0000000d494844520000000100000001080600000" +
		"01f15c4890000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
	pngBytes, herr := hex.DecodeString(pngHex)
	if herr != nil || len(pngBytes) < 60 {
		return false, "内置 PNG 样例损坏（代码问题）"
	}
	_ = os.MkdirAll(filepath.Join(tmp, "res", "drawable"), 0o755)
	if err := os.WriteFile(filepath.Join(tmp, "res", "drawable", "t.png"), pngBytes, 0o644); err != nil {
		return false, "写自检 PNG 失败：" + err.Error()
	}
	outZip := filepath.Join(tmp, "out.zip")
	r := tmRun("aapt2 compile --dir "+shq(filepath.Join(tmp, "res"))+" -o "+shq(outZip), 120)
	if r.ExitCode != 0 {
		detail := lastLines(strings.TrimSpace(r.Stdout+r.Stderr), 4)
		why := "aapt2 版本号正常但真编译失败"
		if strings.Contains(r.Stdout+r.Stderr, "135") || strings.Contains(strings.ToLower(r.Stdout+r.Stderr), "bus error") {
			why = "aapt2 编 PNG 时 Bus error(135) —— 这份 aapt2 和你设备的 CPU/ROM 不兼容"
		}
		return false, why + "：" + detail + "（可改用 apktool 兜底，或换官方 standalone aapt2）"
	}
	if fi, err := os.Stat(outZip); err != nil || fi.Size() == 0 {
		return false, "aapt2 返回成功但没产出 zip（可疑）"
	}
	return true, "aapt2 实测编译通过（XML + PNG 各一个 ✓）"
}