package main

// ============================================================================
// tools_cloud —— 云端改包（2026-10-17 新增 ✗ 防破解的最后一块）
// ------------------------------------------------------------
// ★ 为什么必须上云（这是整场被破解的根因 ✗）：
//   客户端里带着 AXML 回编译、v2 签名、zipalign 的完整实现 ✗
//   破解者把授权判断 NOP 掉 ✓ 这些能力在本地照样跑 ✓ 破解收益 100% ✗
//   → 把算法搬到服务器 ✗ 客户端只留上传/下载的壳 ✓
//   → 他破了壳 ✓ 服务端不给他文件 ✓ 什么也得不到 ✓
//   → 而且每次调用必带卡密 ✗ 必然留痕 ✓ 你能封 ✓
//
// ★ 为什么合成一个工具而不是搬五个
//   原来的链：apk_unzip → apk_replace → apk_repack → apk_zipalign → apk_sign_v2
//   → 五步 ✗ 用户要记五个参数 ✓ 中间产物散落一地 ✓
//   → 现在：cloud_repack 一次搞定 ✓ 服务端排好序对✓对齐→签名 ✓
//   实测服务端一条链只要 2~5 秒 ✓（40MB 包 ✓）
//
// ★ 现在的阶段（重要 ✗ 别搞错）
//   本版是【双轨】：cloud_repack 走云端 ✓
//   本地的 apk_repack / apk_zipalign / apk_sign_v2 还在 ✗
//   → 等真机验证云端这条链没问题 ✗ 下一版再删本地实现 ✓
//   → 那一步做完，破解才真正没收益 ✓
// ============================================================================

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 云端地址与直连 IP ✓
//   ★ 必须直连 IP ✗ 因为模块常在开机早期跑 ✓ 那时 DNS 不可用 ✓
//     （实测报错：lookup ... on [::1]:53: connection refused ✓）
var (
	cloudBaseURL = "https://your-domain.example/cloud"
	cloudDirectIP = "<YOUR_SERVER_IP>:443"
)

// cloudClient 返回绕过 DNS 的 HTTP 客户端 ✓
func cloudClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := &net.Dialer{Timeout: 15 * time.Second}
				if c, err := d.DialContext(ctx, "tcp", cloudDirectIP); err == nil {
					return c, nil
				}
				// 直连失败再退回正常解析 ✓（万一服务器换 IP ✓）
				return d.DialContext(ctx, network, addr)
			},
		},
	}
}

// cloudPost 带卡密的 POST ✓
func cloudPost(path string, body io.Reader, contentType string, timeout time.Duration) ([]byte, int, error) {
	req, err := http.NewRequest("POST", cloudBaseURL+path, body)
	if err != nil {
		return nil, 0, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := cloudClient(timeout).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, nil
}

func cloudGet(path string, timeout time.Duration) ([]byte, int, error) {
	resp, err := cloudClient(timeout).Get(cloudBaseURL + path)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, nil
}

// cloudErrText 从服务器返回里取出人能看懂的 error ✓
func cloudErrText(b []byte) string {
	var v struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &v) == nil && v.Error != "" {
		return v.Error
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		s = "(服务器没返回内容)"
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func init() {
	reg(&Tool{
		Name:        "cloud_repack",
		Description: "把 APK 上传到云端改包（改包名/版本/换文件/删文件）✗ 算法在服务器上 ✓ 本地没有实现 ✓",
		InputSchema: obj(
			prop("apk", "要改的 APK 在本机的完整路径 ✓ 文件会上传到云端处理 ✓", true),
			prop("out", "改完之后存到哪里 ✓ 不填就存成 原名-locamcp.apk", false),
			prop("package", "改包名 ✓ 比如 com.myapp.pro（不填就不改）", false),
			prop("versionCode", "改 versionCode ✓ 整数（不填就不改）", false),
			prop("versionName", "改 versionName ✓ 比如 1.0.0（不填就不改）", false),
			prop("debuggable", "设 android:debuggable ✓ true/false（不填就不改）", false),
			prop("replace", "替换/新增文件 ✓ 格式：apk内路径=本机文件路径，多个用英文逗号隔开", false),
			prop("delete", "删除文件 ✓ apk内路径，多个用英文逗号隔开", false),
		),
		Handler: toolCloudRepack,
	})

	reg(&Tool{
		Name:        "cloud_health",
		Description: "检查云端改包服务是否可用 ✓",
		InputSchema: obj(),
		Handler:     toolCloudHealth,
	})
}

// toolCloudHealth 体检 ✓ 用来判断云端通不通 ✓
func toolCloudHealth(args Args) (string, bool) {
	b, code, err := cloudGet("/v1/health", 15*time.Second)
	if err != nil {
		return jsonString(map[string]any{
			"ok":    false,
			"error": "连不上云端服务：" + err.Error(),
			"提示":    "检查手机有没有联网 ✓ 或稍后再试 ✓",
		}), false
	}
	if code != 200 {
		return jsonString(map[string]any{"ok": false, "http": code, "body": cloudErrText(b)}), false
	}
	var v map[string]any
	json.Unmarshal(b, &v)
	return jsonString(map[string]any{"ok": true, "云服务": v}), true
}

// toolCloudRepack 云端改包 ✓
func toolCloudRepack(args Args) (string, bool) {
	apkPath := strings.TrimSpace(argString(args, "apk"))
	if apkPath == "" {
		return jsonString(map[string]any{"ok": false, "error": "缺少 apk 参数"}), false
	}
	apkData, err := os.ReadFile(apkPath)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "读不到 APK：" + err.Error()}), false
	}
	// ★★ 2026-10-17 严重 bug 修复（用户反馈 ✓）：
	//   原来这里用的是 deviceID() ✗ 返回的是 android_id（97edd5b9176e3381 ✓ 16 位 hex）
	//   而卡密服务绑定的设备存的是【短码】3685VBWE ✓
	//   服务端做字符串相等 → 永远不相等 → 所有已绑定卡的改包请求 100% 403 ✗
	//   → 改用 deviceCode()（就是 card_status 里显示 3685-VBWE 的那个 ✓）
	//   ★ 以后任何"上送给卡密服务"的设备标识，都必须走 deviceCode()
	//     禁止再各自算一遍 ✗ 这是踩过的坑 ✓
	card := strings.TrimSpace(licCard())
	dev := strings.TrimSpace(deviceCode())
	if card == "" || dev == "" {
		return jsonString(map[string]any{
			"ok":    false,
			"error": "云端改包需要先激活卡密（本机还没读到卡密或设备码）",
		}), false
	}

	// 组装 ops ✓
	ops := map[string]any{}
	man := map[string]any{}
	if v := strings.TrimSpace(argString(args, "package")); v != "" {
		man["package"] = v
	}
	if v := strings.TrimSpace(argString(args, "versionCode")); v != "" {
		man["versionCode"] = v
	}
	if v := strings.TrimSpace(argString(args, "versionName")); v != "" {
		man["versionName"] = v
	}
	if v, ok := args["debuggable"]; ok {
		// ★★ BUG-1 真因（2026-10-17 用户复测确认 ✓）：
		//   原来是 v.(bool) ✗ 只认布尔 ✓
		//   而 MCP 客户端传的是【字符串】"true" ✗ → 类型断言失败 ✓
		//   → debuggable 压根没进 ops ✓ → 云端收不到 ✓ → 静默成功 ✗✓
		//   现在 bool / 字符串都认 ✓ 大小写和首尾空格也容错 ✓
		switch t := v.(type) {
		case bool:
			man["debuggable"] = t
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true", "1", "yes", "on":
				man["debuggable"] = true
			case "false", "0", "no", "off":
				man["debuggable"] = false
			}
		}
	}
	if len(man) > 0 {
		ops["manifest"] = man
	}

	// 替换文件：apk内路径=本机路径 ✓
	var reps []map[string]string
	if raw := strings.TrimSpace(argString(args, "replace")); raw != "" {
		for _, pair := range strings.Split(raw, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" || !strings.Contains(pair, "=") {
				continue
			}
			kv := strings.SplitN(pair, "=", 2)
			data, e := os.ReadFile(strings.TrimSpace(kv[1]))
			if e != nil {
				return jsonString(map[string]any{"ok": false, "error": "读不到替换文件 " + kv[1] + "：" + e.Error()}), false
			}
			reps = append(reps, map[string]string{
				"path": strings.TrimSpace(kv[0]),
				"b64":  base64.StdEncoding.EncodeToString(data),
			})
		}
	}
	if len(reps) > 0 {
		ops["replace"] = reps
	}
	// 删除文件 ✓
	if raw := strings.TrimSpace(argString(args, "delete")); raw != "" {
		var dels []string
		for _, s := range strings.Split(raw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				dels = append(dels, s)
			}
		}
		if len(dels) > 0 {
			ops["delete"] = dels
		}
	}
	opsJSON, _ := json.Marshal(ops)

	// multipart 上传 ✓
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("card", card)
	mw.WriteField("dev", dev)
	mw.WriteField("ops", string(opsJSON))
	fw, err := mw.CreateFormFile("file", filepath.Base(apkPath))
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "组装上传数据失败"}), false
	}
	fw.Write(apkData)
	mw.Close()

	body, code, err := cloudPost("/v1/repack", &buf, mw.FormDataContentType(), 180*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "上传失败：" + err.Error()}), false
	}
	if code != 202 && code != 200 {
		return jsonString(map[string]any{"ok": false, "http": code, "error": cloudErrText(body)}), false
	}
	var start struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(body, &start); err != nil || start.ID == "" {
		return jsonString(map[string]any{"ok": false, "error": "服务器返回异常：" + cloudErrText(body)}), false
	}

	// 轮询状态 ✓（2 核机器串行 ✓ 通常 3~10 秒 ✓ 给足 150 秒 ✓）
	// ★ BUG-3 修复（2026-10-17 用户实测反馈 ✓）：
	//   MCP 层有自己的请求超时 ✗ 3MB+ 的包处理 13 秒就报 Request timed out ✓
	//   但云端其实成功了 ✓ 用户看到报错就重试 ✗ 重复上传 + 重复扣配额 ✗
	//   → 这里最多等 20 秒 ✗ 没完成就把 jobId 交出去 ✓ 用 cloud_job 继续 ✓
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		sb, _, err := cloudGet("/v1/status/"+start.ID, 20*time.Second)
		if err != nil {
			continue
		}
		var st struct {
			OK  bool `json:"ok"`
			Job struct {
				State   string   `json:"state"`
				Msg     string   `json:"msg"`
				OutSize int64    `json:"outSize"`
				Elapsed string   `json:"elapsed"`
				Edits   []string `json:"edits"`
			} `json:"job"`
		}
		if json.Unmarshal(sb, &st) != nil {
			continue
		}
		if st.Job.State == "failed" {
			return jsonString(map[string]any{"ok": false, "error": "云端处理失败：" + st.Job.Msg}), false
		}
		if st.Job.State == "done" {
			// 下载产物 ✓
			outPath := strings.TrimSpace(argString(args, "out"))
			if outPath == "" {
				base := strings.TrimSuffix(apkPath, filepath.Ext(apkPath))
				outPath = base + "-locamcp.apk"
			}
			resp, err := cloudClient(180*time.Second).Get(cloudBaseURL + "/v1/dl/" + start.ID)
			if err != nil {
				return jsonString(map[string]any{"ok": false, "error": "下载产物失败：" + err.Error()}), false
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				er, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				return jsonString(map[string]any{"ok": false, "error": lc("下载失败：") + cloudErrText(er)}), false
			}
			f, err := os.Create(outPath)
			if err != nil {
				return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), false
			}
			n, err := io.Copy(f, resp.Body)
			f.Close()
			if err != nil {
				return jsonString(map[string]any{"ok": false, "error": "下载中断：" + err.Error()}), false
			}
			os.Chmod(outPath, 0644)
			return jsonString(map[string]any{
				"ok":      true,
				"输出":      outPath,
				"大小":      n,
				"云端耗时":    st.Job.Elapsed,
				"改动":      st.Job.Edits,
				"说明":      "★ 改包算法跑在服务器上 ✓ 本地没有任何实现 ✓ 这是防破解的关键 ✓ 装之前记得验签 ✓",
			}), true
		}
	}
	return jsonString(map[string]any{"ok": false, "error": "云端处理超时（150 秒）✗ 用 cloud_status 再查一次", "job": start.ID}), false
}

// lc 小工具：直接返回字符串（占位，方便以后换 deob ✓）
func lc(s string) string { return s }

// toolCloudJob 查作业进度 ✓ 完成时自动下载 ✓
func toolCloudJob(args Args) (string, bool) {
	jobID := strings.TrimSpace(argString(args, "job"))
	if jobID == "" {
		return jsonString(map[string]any{"ok": false, "error": "缺少 job 参数"}), false
	}
	sb, _, err := cloudGet("/v1/status/"+jobID, 25*time.Second)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "查不到：" + err.Error()}), false
	}
	var st struct {
		OK  bool `json:"ok"`
		Job struct {
			State   string   `json:"state"`
			Msg     string   `json:"msg"`
			OutSize int64    `json:"outSize"`
			OutName string   `json:"outName"`
			Elapsed string   `json:"elapsed"`
			Edits   []string `json:"edits"`
		} `json:"job"`
	}
	if json.Unmarshal(sb, &st) != nil {
		return jsonString(map[string]any{"ok": false, "error": "服务器返回异常"}), false
	}
	if st.Job.State == "failed" {
		return jsonString(map[string]any{"ok": false, "error": "云端处理失败：" + st.Job.Msg}), false
	}
	if st.Job.State != "done" {
		return jsonString(map[string]any{"ok": true, "状态": "处理中", "job": jobID, "提示": "再等几秒重试一次 ✓"}), true
	}
	outPath := strings.TrimSpace(argString(args, "out"))
	if outPath == "" {
		outPath = "/storage/emulated/0/locamcp/" + st.Job.OutName
		os.MkdirAll("/storage/emulated/0/locamcp", 0777)
	}
	resp, err := cloudClient(180 * time.Second).Get(cloudBaseURL + "/v1/dl/" + jobID)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "下载失败：" + err.Error()}), false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		er, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return jsonString(map[string]any{"ok": false, "error": "下载失败：" + cloudErrText(er)}), false
	}
	f, err := os.Create(outPath)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "写文件失败：" + err.Error()}), false
	}
	n, err := io.Copy(f, resp.Body)
	f.Close()
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "下载中断：" + err.Error()}), false
	}
	os.Chmod(outPath, 0644)
	return jsonString(map[string]any{
		"ok": true, "输出": outPath, "大小": n,
		"云端耗时": st.Job.Elapsed, "改动": st.Job.Edits,
	}), true
}
// fmtInt 整数转字符串 ✓（不引入 fmt 依赖 ✓）
func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
