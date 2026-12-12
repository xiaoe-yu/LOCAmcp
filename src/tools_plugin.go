package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ============================================================================
// 声明式插件系统（2026-11-28 新增 ✓ 方案A）
// ----------------------------------------------------------------------------
// 目标：不改模块本体就能加新的 MCP 工具 ✓（放个文件就有新工具，像 dsh 那样）
//
// 位置：/data/adb/locamcp-mcp/plugins/
//   · 每个插件一个子目录：<名>/plugin.json
//   · 也支持直接放一个 .json 文件（单文件插件 ✓）
//
// plugin.json 格式：
//   {
//     "name": "pkg_search",                        // 工具名（小写字母/数字/下划线）
//     "description": "按关键词搜索已安装应用",
//     "params": [
//       {"name": "keyword", "desc": "关键词", "required": true, "default": ""}
//     ],
//     "command": "pm list packages | grep -i \"$LOCMCP_P_keyword\"",
//     "timeout": 30,
//     "enabled": true
//   }
//
// 参数传递：一律走环境变量 ✓
//   · 每个参数 → LOCMCP_P_<参数名大写>
//   · 另有 LOCMCP_PLUGIN_NAME / LOCMCP_PLUGIN_DIR
//   · 不把参数拼进命令 ✗ 从根上杜绝 shell 注入 ✓
//
// 安全设计（为什么敢这么做）：
//   ① 插件目录在模块目录外 ✓ seal.list 清单不覆盖 ✓
//      verifyFileList 本来就不查清单外文件 ✓（为 Magisk 控制文件留的口子）
//      → 装插件 / 删插件都不会触发防篡改上报 ✓
//   ② 插件工具走 reg() 注册 ✓
//      卡密闸门 / attest 构建证明 / 运行时抽查三道防线自动套上 ✓
//   ③ attest 的 listHash 绑定的是 seal.list 内容 ✓ 不是 tools/list 输出 ✓
//      → 插件增删不影响构建证明 ✓
//   ④ 工具名冲突一律跳过 ✓ 内置工具优先 ✓
// ============================================================================

var pluginRoot = "/data/adb/locamcp-mcp/plugins"

var (
	pluginMu       sync.Mutex
	pluginLoaded   []map[string]any    // 已加载插件摘要（plugin_list 用）
	pluginNamesSet = map[string]bool{} // 当前已注册的插件工具名（reload 摘除用）
	pluginOnce     sync.Once
)

// 插件不允许占用的内置工具名（即使 init 顺序导致还没注册也要挡住 ✓）
var pluginReserved = map[string]bool{
	"plugin_list": true, "plugin_reload": true,
}

// pluginParam 插件参数声明
type pluginParam struct {
	Name     string `json:"name"`
	Desc     string `json:"desc"`
	Required bool   `json:"required"`
	Default  string `json:"default"`
}

// pluginManifest plugin.json 的结构
type pluginManifest struct {
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	Description string        `json:"description"`
	Params      []pluginParam `json:"params"`
	Command     string        `json:"command"`
	Timeout     int           `json:"timeout"`
	Enabled     *bool         `json:"enabled"`
	Sig         string        `json:"sig"`
}

var (
	pluginReName  = regexp.MustCompile("^[a-z][a-z0-9_]{1,39}$")
	pluginReParam = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,39}$")
)

// pluginEnsure 只在第一次用到时扫描一次 ✓（tools/list 或任意工具调用前）
func pluginEnsure() {
	pluginOnce.Do(func() {
		pluginLoadAll()
	})
}

// pluginLoadAll 扫描插件目录并注册 ✓ 返回 (成功, 跳过原因)
func pluginLoadAll() (loaded []string, skipped []string) {
	pluginMu.Lock()
	defer pluginMu.Unlock()
	pluginUnloadLocked()
	entries, err := os.ReadDir(pluginRoot)
	if err != nil {
		// 目录不存在 = 没装插件 ✓ 正常状态 ✗ 不算错
		return nil, nil
	}
	for _, e := range entries {
		path := filepath.Join(pluginRoot, e.Name())
		var mfPath string
		if e.IsDir() {
			mfPath = filepath.Join(path, "plugin.json")
		} else if strings.HasSuffix(e.Name(), ".json") {
			mfPath = path
		} else {
			continue // 其他文件无视 ✓
		}
		name, why := pluginLoadOne(mfPath)
		if why != "" {
			skipped = append(skipped, e.Name()+"（"+why+"）")
			continue
		}
		loaded = append(loaded, name)
	}
	return loaded, skipped
}

// pluginUnloadLocked 摘掉当前已注册的插件工具 ✓（reload 前调用）
func pluginUnloadLocked() {
	if len(pluginNamesSet) == 0 {
		return
	}
	kept := registry[:0]
	for _, t := range registry {
		if !pluginNamesSet[t.Name] {
			kept = append(kept, t)
		}
	}
	registry = kept
	pluginNamesSet = map[string]bool{}
	pluginLoaded = nil
}

// pluginLoadOne 读一个 manifest 并注册 ✓ 返回 (工具名, 失败原因)
func pluginLoadOne(mfPath string) (string, string) {
	b, err := os.ReadFile(mfPath)
	if err != nil {
		return "", "读不了 plugin.json"
	}
	var mf pluginManifest
	if err := json.Unmarshal(b, &mf); err != nil {
		return "", "JSON 解析失败"
	}
	if mf.Enabled != nil && !*mf.Enabled {
		return "", "已停用"
	}
	if !pluginReName.MatchString(mf.Name) {
		return "", "工具名不合法（要求小写字母开头，2~40位字母数字下划线）"
	}
	if pluginReserved[mf.Name] {
		return "", "工具名是保留名"
	}
	if strings.TrimSpace(mf.Command) == "" {
		return "", "command 为空"
	}
	if len(mf.Command) > 16384 {
		return "", "command 超长（上限 16384 字符）"
	}
	desc := strings.TrimSpace(mf.Description)
	if desc == "" {
		desc = "插件工具（" + mf.Name + "）"
	}
	if len(desc) > 500 {
		desc = desc[:500]
	}
	timeout := mf.Timeout
	if timeout <= 0 {
		timeout = 30
	}
	if timeout > 300 {
		timeout = 300
	}
	// 参数校验 ✓ 名字必须是合法环境变量片段 ✓
	seen := map[string]bool{}
	props := make([]map[string]any, 0, len(mf.Params))
	for _, p := range mf.Params {
		if !pluginReParam.MatchString(p.Name) {
			return "", "参数名不合法：" + p.Name
		}
		if seen[p.Name] {
			return "", "参数重复：" + p.Name
		}
		seen[p.Name] = true
		pd := strings.TrimSpace(p.Desc)
		if pd == "" {
			pd = p.Name
		}
		// 描述里告诉 AI 参数怎么传进命令 ✓
		props = append(props, prop(p.Name, pd+"（环境变量 LOCMCP_P_"+strings.ToUpper(p.Name)+"）", p.Required))
	}
	// 名字冲突（和内置或其他插件）✓ 一律跳过 ✓
	for _, t := range registry {
		if t.Name == mf.Name {
			return "", "工具名冲突"
		}
	}
	if pluginNamesSet[mf.Name] {
		return "", "工具名冲突"
	}

	dir := filepath.Dir(mfPath)
	pluginNamesSet[mf.Name] = true
	pluginLoaded = append(pluginLoaded, map[string]any{
		"name": mf.Name, "description": desc,
		"params": mf.Params, "timeout": timeout,
		"manifest": mfPath,
	})

	cmd := mf.Command
	tout := timeout
	mfName := mf.Name
	mfDir := dir
	reg(&Tool{
		Name:        mf.Name,
		Description: desc + "（locamcp 插件 ✓ 参数经环境变量 LOCMCP_P_传入 ✓）",
		InputSchema: obj(props...),
		Handler: func(a Args) (string, bool) {
			return pluginRun(mfName, mfDir, cmd, tout, mf.Params, a)
		},
	})
	return mf.Name, ""
}

// pluginRun 执行插件命令 ✓ 参数全部走环境变量 ✓
func pluginRun(name, dir, cmd string, timeout int, params []pluginParam, a Args) (string, bool) {
	env := []string{
		"LOCMCP_PLUGIN_NAME=" + name,
		"LOCMCP_PLUGIN_DIR=" + dir,
	}
	for _, p := range params {
		val := argStr(a, p.Name)
		if val == "" {
			val = p.Default
		}
		if val == "" && p.Required {
			return jsonString(map[string]any{
				"error": "缺少必填参数 " + p.Name,
			}), true
		}
		if len(val) > 4096 {
			val = val[:4096]
		}
		// ★ 同时注入两种大小写 ✓（大写 LOCMCP_P_NAME / 原样 LOCMCP_P_name）
		//   环境变量区分大小写 ✗ 插件作者写成哪种都能用 ✓
		env = append(env,
			"LOCMCP_P_"+strings.ToUpper(p.Name)+"="+val,
			"LOCMCP_P_"+p.Name+"="+val)
	}
	r := runShellEnv(cmd, timeout, env)
	// 成功且无 stderr → 直接回 stdout ✓ 干净好读
	if r.ExitCode == 0 && !r.TimedOut && strings.TrimSpace(r.Stderr) == "" {
		return r.Stdout, false
	}
	return jsonString(map[string]any{
		"stdout":   r.Stdout,
		"stderr":   r.Stderr,
		"exitCode": r.ExitCode,
		"timedOut": r.TimedOut,
	}), r.ExitCode != 0
}

// runShellEnv 和 runShell 同款 ✓ 但允许追加环境变量 ✓（插件参数注入用）
func runShellEnv(cmd string, timeoutSec int, extra []string) cmdResult {
	if timeoutSec <= 0 {
		timeoutSec = 30
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	c := exec.Command("/system/bin/sh", "-c", cmd)
	c.Env = append(sanitizedEnv(), extra...)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var so, se strings.Builder
	c.Stdout = &so
	c.Stderr = &se
	if err := c.Start(); err != nil {
		return cmdResult{Stdout: so.String(), Stderr: err.Error(), ExitCode: -1}
	}
	done := make(chan struct{})
	go func() {
		_ = c.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if c.Process != nil {
			_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		}
		<-done
	}
	res := cmdResult{Stdout: so.String(), Stderr: se.String()}
	if c.ProcessState != nil {
		res.ExitCode = c.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.Stderr = strings.TrimSpace(res.Stderr) + "（超时被整组终止）"
	}
	return res
}

// argStr 取字符串参数 ✓（数字/布尔也能转）✓
func argStr(a Args, key string) string {
	if a == nil {
		return ""
	}
	v, ok := a[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if t {
			return "1"
		}
		return "0"
	default:
		return fmt.Sprintf("%v", t)
	}
}

// pluginListTool 查看已加载插件 ✓
func pluginListTool(a Args) (string, bool) {
	pluginEnsure()
	pluginMu.Lock()
	defer pluginMu.Unlock()
	if len(pluginLoaded) == 0 {
		return "当前没有已加载的插件。\n插件目录：" + pluginRoot + "\n用法：每个插件一个子目录 <名>/plugin.json（或直接放一个 .json 文件），模块重启后生效，或调用 plugin_reload 立即重载。", false
	}
	b, _ := json.MarshalIndent(pluginLoaded, "", "  ")
	return string(b), false
}

// pluginReloadTool 重扫插件目录 ✓ 立即生效 ✓
func pluginReloadTool(a Args) (string, bool) {
	loaded, skipped := pluginLoadAll()
	out := map[string]any{
		"loaded": loaded,
		"目录":    pluginRoot,
	}
	if len(skipped) > 0 {
		out["skipped"] = skipped
	}
	return jsonString(out), false
}

func init() {
	reg(&Tool{
		Name:        "plugin_list",
		Description: "查看 locamcp 已加载的插件工具（声明式插件，放 plugin.json 即可加工具）",
		InputSchema: obj(),
		Handler:     pluginListTool,
	})
	reg(&Tool{
		Name:        "plugin_reload",
		Description: "重扫插件目录并重载全部插件（放/改/删插件后不用重启模块）",
		InputSchema: obj(),
		Handler:     pluginReloadTool,
	})
	reg(&Tool{
		Name:        "plugin_market",
		Description: "查看插件市场里有哪些可安装的插件（locamcp 插件仓库）",
		InputSchema: obj(),
		Handler:     pluginMarketTool,
	})
	reg(&Tool{
		Name:        "plugin_install",
		Description: "从插件市场安装插件。参数填插件名，如 locamcp-dev_info 或 dev_info；装完立刻可用（自动重载）。名字不对会提示找不到",
		InputSchema: obj(prop("name", "插件名，支持带 locamcp- 前缀", true)),
		Handler:     pluginInstallTool,
	})
	reg(&Tool{
		Name:        "plugin_remove",
		Description: "卸载已安装的插件（删除其清单文件并重载）",
		InputSchema: obj(prop("name", "插件名", true)),
		Handler:     pluginRemoveTool,
	})
}

// ============================================================================
// 插件市场（2026-11-28 新增 ✓）——从虚拟主机仓库一键装插件 ✓
// ----------------------------------------------------------------------------
// 用法：plugin_install name=locamcp-dev_info ✓ 自动：
//   ① 剥掉 locamcp- 前缀 → dev_info
//   ② 拉取 <仓库>/dev_info.json 清单 ✓
//   ③ 校验：名字一致 / 参数合法 / HMAC 签名（防伪造清单 ✓ 防 DNS 劫持投毒 ✓）
//   ④ 落盘到插件目录 → 自动重载 → 立刻可用 ✓
// 名字不对 → 服务器 404 → 明确提示"找不到插件" ✓
//
// 签名：manifest 的 sig 字段 = HMAC-SHA256(密钥, name+"|"+command) 前 32 个 hex ✓
//       密钥只在模块和作者手里 ✓ 别人就算仿了仓库也过不了验签 ✓
// ============================================================================

var (
	pluginMktBase = "https://your-domain.example/mkt"
	pluginMktBackup = ""
	pluginMktKey  = "<YOUR_PLUGIN_MARKET_KEY>"
)

// pluginMarketBase 仓库地址 ✓ 允许环境变量覆盖（测试用 ✓）
func pluginMarketBase() string {
	if v := strings.TrimSpace(os.Getenv("MYMCP_PLUGIN_MKT")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return strings.TrimRight(pluginMktBase, "/")
}

// pluginStripName 剥 locamcp- 前缀 ✓
func pluginStripName(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimPrefix(s, "locamcp-")
}

// pluginMktGet 拉仓库文件 ✓ 限 64KB ✓ 带超时 ✓
func pluginMktGet(url string) (int, []byte, error) {
	c := newHTTPClient(15 * time.Second)
	resp, err := c.Get(url)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	return resp.StatusCode, b, err
}

// pluginMarketGet 依次试 主仓库 → 备用仓库 ✓
//   只在【网络错误】时才降级 ✓ 404 等服务器应答不降级（说明仓库活着 ✓）
func pluginMarketGet(path string) (string, int, []byte, error) {
	candidates := []string{pluginMarketBase()}
	if strings.TrimSpace(os.Getenv("MYMCP_PLUGI")) == "" && pluginMktBackup != "" && pluginMktBackup != pluginMktBase {
		candidates = append(candidates, pluginMktBackup)
	}
	var lastCode int
	var lastBody []byte
	var lastErr error
	for _, base := range candidates {
		code, b, err := pluginMktGet(base+path)
		if err == nil && code == 200 {
			return base, code, b, nil
		}
		if err == nil {
			return base, code, b, err
		}
		lastCode, lastBody, lastErr = code, b, err
	}
	return "", lastCode, lastBody, lastErr
}

// pluginSigOk 验签 ✓
func pluginSigOk(name, command, sig string) bool {
	if sig == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(pluginMktKey))
	mac.Write([]byte(name + "|" + command))
	want := hex.EncodeToString(mac.Sum(nil))[:32]
	return hmac.Equal([]byte(want), []byte(strings.ToLower(sig)))
}

// pluginMarketTool 列出市场可装插件 ✓
func pluginMarketTool(a Args) (string, bool) {
	_, code, b, err := pluginMarketGet("/index.json")
	if err != nil || code != 200 {
		return jsonString(map[string]any{
			"error":  "插件市场暂时连不上（" + fmt.Sprint(code) + "）",
			"hint":   "检查网络；若持续失败说明仓库地址变更，请到官网查看",
			"detail": string(b),
		}), true
	}
	var idx map[string]any
	if json.Unmarshal(b, &idx) != nil {
		return jsonString(map[string]any{"error": "市场清单格式异常"}), true
	}
	return jsonString(idx), false
}

// pluginInstallTool 一键装插件 ✓
func pluginInstallTool(a Args) (string, bool) {
	raw := argStr(a, "name")
	if raw == "" {
		return jsonString(map[string]any{"error": "缺少参数 name（如 locamcp-dev_info）"}), true
	}
	name := pluginStripName(raw)
	if !pluginReName.MatchString(name) {
		return jsonString(map[string]any{"error": "插件名不合法（小写字母开头，2~40位字母数字下划线）"}), true
	}
	// 内置工具名不许占用 ✓（已装的插件不算 ✓ 重装=替换 ✓）
	pluginMu.Lock()
	installedSet := make(map[string]bool, len(pluginNamesSet))
	for k := range pluginNamesSet {
		installedSet[k] = true
	}
	pluginMu.Unlock()
	for _, t := range registry {
		if t.Name == name && !installedSet[name] {
			return jsonString(map[string]any{"error": "该名字与内置工具冲突，无法安装"}), true
		}
	}
	_, code, b, err := pluginMarketGet("/" + name + ".json")
	if err != nil {
		return jsonString(map[string]any{
			"error": "插件市场连不上，稍后再试",
			"detail": err.Error(),
		}), true
	}
	if code == 404 {
		return jsonString(map[string]any{
			"error": "找不到插件「" + name + "」✗ 名字输错或还没上架",
			"hint":  "调 plugin_market 看可安装的插件列表",
		}), true
	}
	if code != 200 {
		return jsonString(map[string]any{"error": fmt.Sprintf("市场返回 HTTP %d", code)}), true
	}
	var mf pluginManifest
	if json.Unmarshal(b, &mf) != nil {
		return jsonString(map[string]any{"error": "插件清单不是合法 JSON（仓库被污染？）"}), true
	}
	if mf.Name != name {
		return jsonString(map[string]any{"error": "清单内名字与请求不一致，已拒绝"}), true
	}
	if !pluginSigOk(mf.Name, mf.Command, mf.Sig) {
		return jsonString(map[string]any{"error": "插件签名校验失败 ✗ 已拒绝安装（清单可能被篡改或伪造）"}), true
	}
	// 写入插件目录 ✓ 与市场清单一字不差 ✓（已验签 ✓）
	dst := filepath.Join(pluginRoot, name+".json")
	if err := os.WriteFile(dst, b, 0600); err != nil {
		return jsonString(map[string]any{"error": "写入插件文件失败：" + err.Error()}), true
	}
	os.Chmod(dst, 0600)
	loaded, skipped := pluginLoadAll()
	ver := mf.Version
	if ver == "" {
		ver = "1.0.0"
	}
	out := map[string]any{
		"ok":      true,
		"插件":     name,
		"版本":     ver,
		"状态":     "已安装并重载 ✓ 现在可以直接调用了",
		"当前插件":  loaded,
	}
	if len(skipped) > 0 {
		out["skipped"] = skipped
	}
	return jsonString(out), false
}

// pluginRemoveTool 卸载插件 ✓
func pluginRemoveTool(a Args) (string, bool) {
	name := pluginStripName(argStr(a, "name"))
	if !pluginReName.MatchString(name) {
		return jsonString(map[string]any{"error": "插件名不合法"}), true
	}
	dst := filepath.Join(pluginRoot, name+".json")
	if _, err := os.Stat(dst); err != nil {
		// 目录式插件也支持删 ✓
		dir := filepath.Join(pluginRoot, name)
		if _, err2 := os.Stat(filepath.Join(dir, "plugin.json")); err2 != nil {
			return jsonString(map[string]any{"error": "没有找到插件「" + name + "」"}), true
		}
		os.RemoveAll(dir)
	} else {
		os.Remove(dst)
	}
	loaded, skipped := pluginLoadAll()
	out := map[string]any{"ok": true, "已卸载": name, "剩余插件": loaded}
	if len(skipped) > 0 {
		out["skipped"] = skipped
	}
	return jsonString(out), false
}

// ============================================================================
// 插件发布（2026-11-29 新增 ✓）——手机上一句话把插件发布/下架（无需 SSH ✓）
// ----------------------------------------------------------------------------
// mkt_publish action=publish name=xxx command=... description=... [version] [timeout] [params]
//   → 本地算 HMAC 签名 → POST <仓库域名>/mkt-publish（X-Mkt-Key 鉴权 ✓）
//   → 服务端二次验签才落盘 ✓（防投毒 ✓）并自动更新 index.json ✓
//   → 发完任何人 plugin_install name=xxx 即可安装 ✓
// mkt_publish action=delete name=xxx → 下架 ✓
// ============================================================================

// pluginMktSign HMAC 签名 ✓
func pluginMktSign(msg string) string {
	mac := hmac.New(sha256.New, []byte(pluginMktKey))
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// pluginMktPost 发布接口 POST ✓ 复用 newHTTPClient（Android DNS bug 规避 ✓）
func pluginMktPost(body map[string]any) (int, []byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	pub := strings.Replace(pluginMarketBase(), "/mkt", "/mkt-publish", 1)
	req, err := http.NewRequest("POST", pub, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Mkt-Key", pluginMktKey)
	c := newHTTPClient(15 * time.Second)
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err2 := io.ReadAll(io.LimitReader(resp.Body, 65536))
	return resp.StatusCode, b, err2
}

// pluginPublishTool 发布/下架 ✓
func pluginPublishTool(a Args) (string, bool) {
	action := strings.ToLower(strings.TrimSpace(argStr(a, "action")))
	if action == "" {
		action = "publish"
	}
	name := pluginStripName(argStr(a, "name"))
	if !pluginReName.MatchString(name) {
		return jsonString(map[string]any{"error": "name 只能是小写字母/数字/下划线(可带 locamcp- 前缀)"}), true
	}
	if action == "delete" {
		code, b, err := pluginMktPost(map[string]any{
			"action": "delete", "name": name, "sig": pluginMktSign("delete|" + name),
		})
		if err != nil {
			return jsonString(map[string]any{"error": "发布服务连不上: " + err.Error()}), true
		}
		return jsonString(map[string]any{"status": code, "reply": string(b)}), code != 200
	}
	if action != "publish" {
		return jsonString(map[string]any{"error": "action 只能是 publish(默认) 或 delete"}), true
	}
	command := argStr(a, "command")
	description := argStr(a, "description")
	if command == "" || description == "" {
		return jsonString(map[string]any{"error": "发布需要 name + command + description 三个参数"}), true
	}
	version := argStr(a, "version")
	if version == "" {
		version = "1.0.0"
	}
	timeout := 15
	if t := argStr(a, "timeout"); t != "" {
		if n, e := strconv.Atoi(strings.TrimSpace(t)); e == nil && n >= 1 && n <= 600 {
			timeout = n
		}
	}
	params := []any{}
	if pv, ok := a["params"].([]any); ok {
		params = pv
	}
	manifest := map[string]any{
		"name": name, "version": version, "description": description,
		"params": params, "command": command, "timeout": timeout,
		"sig": pluginMktSign(name + "|" + command),
	}
	code, b, err := pluginMktPost(manifest)
	if err != nil {
		return jsonString(map[string]any{"error": "发布服务连不上: " + err.Error()}), true
	}
	return jsonString(map[string]any{"status": code, "reply": string(b)}), code != 200
}

func init() {
	reg(&Tool{
		Name:        "mkt_publish",
		Description: "把插件发布到插件市场或下架(作者用,无需 SSH)。发布: name+command+description 必填,version/timeout/params 可选,发完用 plugin_install 安装; 下架: 只需 name+action=delete。",
		InputSchema: obj(
			prop("name", "插件名(小写字母/数字/下划线,可带 locamcp- 前缀)", true),
			prop("command", "插件要执行的 shell 命令(publish 必填,参数用 $LOCMCP_P_大写名 引用)", false),
			prop("description", "一句话描述(publish 必填)", false),
			prop("action", "publish(默认) 或 delete", false),
			prop("version", "版本号,默认 1.0.0", false),
			prop("timeout", "超时秒数 1~600,默认 15", false),
			prop("params", "参数定义数组,每项 {name,desc,required,default}", false),
		),
		Handler: pluginPublishTool,
	})
}
