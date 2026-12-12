package main

// ============================================================================
// tools_conv —— 对话存档（超长对话用）
// ------------------------------------------------------------
// ★ 要解决的问题：
//   对话一长，模型收到的上下文就撑爆窗口 ✗
//   表现不是报错，而是**回复退化**：反复吐 `*`、`(` 这种分隔符 ✗ 聊不下去 ✓
//
// ★ 方案（和 APP 侧配合 ✓）：
//   ① APP 在超预算时把【老消息移出实时上下文】→ 对话能一直继续 ✓
//   ② 完整记录【滚动追加】写进本文件 ✓ 一个文件，不堆一堆交接稿 ✓
//   ③ 新对话里，AI 只要读一下这个文件就能接上前文 ✓
//
// ★ 只有一个文件（用户明确要求 ✗ 不允许每次交接生成一个新文件 ✓）：
//     /storage/emulated/0/locamcp/对话/对话.md
//
// ★★★ root 写共享存储的坑（很重要 ✗ 不处理的话 APP 根本写不进去 ✓）：
//   模块是 root 身份跑的 ✓
//   往 /storage/emulated/0/ 写出来的文件，属主会是 root ✗
//   而 RikkaHub 是普通 APP 身份 ✓ → 它再想追加就 permission denied ✗
//   所以【每次写完都必须把属主和权限对齐到父目录】✓（见 fixSharedOwnership ✓）
//   实测：不对齐时 APP 侧写入直接失败 ✗ 表现为「对话存档不更新」✗ 很难查 ✓
//
// ★ 内容策略（省 token ✓）：
//   完整保留正文 ✓ 但「写工具的大量代码」和「开新对话这类事件」只留一行摘要 ✓
//   （这两个恰恰最占 token ✗ 撑爆上下文的主要就是它们 ✓）
// ============================================================================

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// ★★★ 2026-10-16 追加：把 APP 写的对话记录镜像到用户可见目录
// ------------------------------------------------------------
// 用户要的格式（原话）：
//   「只单纯记录对话和调用的工具，就比如我说你好他回复你好呀那就只记录
//     用户：你好   AI：你好呀，调用工具就直接写调用了 conv_append」
//   → 也就是【机械记录】✗ 不是让 AI 自己写摘要 ✓
//
// 但有个硬障碍：
//   APP 没有「所有文件访问」权限 ✗
//   Android 10+ 的 WRITE_EXTERNAL_STORAGE 对共享存储基本失效 ✗
//   → APP 写不到 /storage/emulated/0/locamcp/对话/ ✓
//
// 解法：
//   APP 写它【自己的外部目录】（不需要任何权限 ✓）
//     /storage/emulated/0/Android/data/<包名>/files/locamcp-对话.md
//   模块是 root ✓ 能读能写 ✓ → 定时看一眼，变了就同步到
//     /storage/emulated/0/locamcp/对话/对话.md
//
// ★ 为什么用「定时轮询」而不是让 AI 调工具：
//   记录必须是【全自动】的 ✗ 不能依赖 AI 记得调工具 ✓
//   轮询成本极低：每秒一次 stat，没变化就直接返回 ✓
// ============================================================================

// appConvSrcCandidates APP 侧可能写到的位置（包名写死一份 + 通配一份 ✓）
//   ★ 包名是 rikkahub.LOCAmcp.xyz ✓ 换包名时这里要跟着改 ✓
var appConvSrcCandidates = []string{
	"/storage/emulated/0/Android/data/rikkahub.LOCAmcp.xyz/files/locamcp-对话.md",
	"/storage/emulated/0/Android/data/rikkahub.LOCAmcp.xyz/files/对话.md",
}

// convFindAppFile 返回 APP 侧那个文件的实际路径（找不到返回空 ✓）
func convFindAppFile() string {
	for _, p := range appConvSrcCandidates {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	// 通配兜底：兼容包名变化 / 用户装了别的分支 ✓
	if m, err := filepath.Glob("/storage/emulated/0/Android/data/rikkahub*/files/locamcp-对话.md"); err == nil && len(m) > 0 {
		return m[0]
	}
	return ""
}

// convMirrorOnce 做一次镜像；返回是否发生了同步
func convMirrorOnce() bool {
	src := convFindAppFile()
	if src == "" {
		return false // APP 还没开始记录 ✓ 正常，静默返回 ✓
	}
	sfi, err := os.Stat(src)
	if err != nil || sfi.Size() == 0 {
		return false
	}
	dst := convPath()
	// 目标一样新就不用拷 ✓（比较大小 + 修改时间 ✓ 便宜 ✓）
	if dfi, err := os.Stat(dst); err == nil {
		if dfi.Size() == sfi.Size() && !sfi.ModTime().After(dfi.ModTime()) {
			return false
		}
	}
	if err := os.MkdirAll(convDirPath, 0777); err != nil {
		return false
	}
	_ = os.Chmod(convDirPath, 0777)
	fixSharedOwnership(convDirPath)

	raw, err := os.ReadFile(src)
	if err != nil {
		return false
	}
	if err := os.WriteFile(dst, raw, 0666); err != nil {
		return false
	}
	fixSharedOwnership(dst)
	return true
}

// convMirrorLoop 常驻镜像循环（模块启动时拉起一次 ✓）
func convMirrorLoop() {
	go func() {
		// 先等一会儿，让 /storage 挂载好 ✓
		time.Sleep(5 * time.Second)
		for {
			convMirrorOnce()
			time.Sleep(5 * time.Second)
		}
	}()
}


// 对话存档的固定位置（一个目录、一个文件 ✓）
//   ★ 用 var 而不是 const：这样本机测试时能临时指到别处 ✓
//     （Android 真实路径在设备上生效 ✓ 测试时覆盖成临时目录 ✓）
var (
	convDirPath  = "/storage/emulated/0/locamcp/对话"
	convFileName = "对话.md"
)

// convPath 返回存档文件的完整路径
func convPath() string {
	return filepath.Join(convDirPath, convFileName)
}

// convEnsureDir 确保目录存在，并返回「用户能看懂的路径」
func convEnsureDir() (string, error) {
	if err := os.MkdirAll(convDirPath, 0777); err != nil {
		return "", err
	}
	_ = os.Chmod(convDirPath, 0777)
	fixSharedOwnership(convDirPath)
	return convDirPath, nil
}

// convHeadText 存档文件的开头说明
func convHeadText() string {
	return "# LOCAmcp 对话存档\n\n" +
		"> 这个文件由「超长对话」模式自动维护 ✓ 只滚动追加 ✗ 不新建文件 ✓\n" +
		"> 新对话里让 AI 读一下它，就能接上前文 ✓\n\n---\n\n"
}

// convWriteHead 建出带头部的存档文件
func convWriteHead(p string) error {
	if err := os.WriteFile(p, []byte(convHeadText()), 0666); err != nil {
		return err
	}
	fixSharedOwnership(p)
	return nil
}

// ★★★ 2026-10-16 新增：模块启动时就把存档目录和文件建出来
// ------------------------------------------------------------
// 为什么必须这么做（踩过的体验坑 ✗）：
//   原来只在【第一次 conv_append】时才建目录和文件 ✗
//   而 conv_append 要等上下文超过 32000 token 才会被触发 ✗
//   结果：用户开了超长对话、重启了应用 ✗ 去手机上看却【什么都没有】✗
//         看起来就像「功能没生效」✗ 其实只是还没到触发条件 ✓
//
//   用户的原话是「在 locamcp 文件夹创建一个文件夹」✓
//   所以【开机就该有这个目录】✓ 看得见才叫生效 ✓
//
// ★ 只在【服务器启动路径】调用 ✗ 不能放 init() 里 ✗
//   因为同一个二进制还被当命令行工具用（--version 之类 ✓）
//   放 init() 会导致每跑一次命令就建一遍文件 ✓
func convInitAtStartup() {
	go func() {
		// /storage 刚开机时可能还没挂载好 ✗ 退避重试几次 ✓
		for i := 0; i < 6; i++ {
			if _, err := convEnsureDir(); err == nil {
				p := convPath()
				if _, err := os.Stat(p); os.IsNotExist(err) {
					_ = convWriteHead(p)
				} else {
					fixSharedOwnership(p)
				}
				return
			}
			time.Sleep(time.Duration(i+1) * 2 * time.Second)
		}
	}()
}

// convAppendText 滚动追加（内部共用）
func convAppendText(block string) error {
	if _, err := convEnsureDir(); err != nil {
		return fmt.Errorf("建目录失败：%v（手机可能没挂载 /storage ✗ 或模块没权限 ✓）", err)
	}
	p := convPath()
	// 文件不存在时先建一个带头部的 ✓
	if _, err := os.Stat(p); os.IsNotExist(err) {
		if werr := convWriteHead(p); werr != nil {
			return fmt.Errorf("建存档文件失败：%v", werr)
		}
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0666)
	if err != nil {
		return fmt.Errorf("打开存档失败：%v（多半是属主不对 ✗ 删掉 %s 让工具重建 ✓）", err, p)
	}
	defer f.Close()
	if _, err := f.WriteString(block); err != nil {
		return fmt.Errorf("写入存档失败：%v", err)
	}
	fixSharedOwnership(p)
	return nil
}

// ============================================================================
// ① conv_append —— 往对话存档里追加一段
// ============================================================================

func toolConvAppend(args Args) (string, bool) {
	content := argString(args, "content")
	if strings.TrimSpace(content) == "" {
		return jsonString(map[string]any{
			"ok":    false,
			"error": "content 是空的 ✗ 把要记下来的内容放进 content ✓",
		}), true
	}
	title := argString(args, "title")
	kind := argString(args, "kind")
	if kind == "" {
		kind = "记录"
	}

	var sb strings.Builder
	sb.WriteString("## ")
	if strings.TrimSpace(title) != "" {
		sb.WriteString(strings.TrimSpace(title))
		sb.WriteString("  ")
	}
	sb.WriteString("`")
	sb.WriteString(kind)
	sb.WriteString("`  ")
	sb.WriteString(time.Now().Format("2006-01-02 15:04:05"))
	sb.WriteString("\n\n")
	sb.WriteString(strings.TrimSpace(content))
	sb.WriteString("\n\n")

	if err := convAppendText(sb.String()); err != nil {
		return jsonString(map[string]any{
			"ok":    false,
			"error": err.Error(),
			"下一步": "确认模块有 root 权限 ✓ 或先手动建好 /storage/emulated/0/locamcp/对话/ ✓",
		}), true
	}
	fi, _ := os.Stat(convPath())
	size := int64(0)
	if fi != nil {
		size = fi.Size()
	}
	return jsonString(map[string]any{
		"ok":      true,
		"文件":     convPath(),
		"当前大小":   size,
		"提示":     "已追加 ✓ 只滚动追加同一个文件，不会生成新文件 ✓",
	}), true
}

// ============================================================================
// ② conv_read —— 读出存档内容（默认只读尾部，省 token ✓）
// ============================================================================

func toolConvRead(args Args) (string, bool) {
	p := convPath()
	raw, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{
			"ok":    false,
			"文件":    p,
			"error": "还没有对话存档 ✗（超长对话模式还没触发过，或者文件被删了 ✓）",
			"下一步":  "正常聊天即可 ✓ APP 侧触发超长对话时会自动创建它 ✓",
		}), true
	}
	all := string(raw)
	// tail：只取最后 N 个字符（默认 12000，≈ 3000~4000 token ✓ 别一上来就全读 ✗）
	tail := argInt(args, "tail", 12000)
	if tail <= 0 {
		tail = 12000
	}
	out := all
	truncated := false
	if len(all) > tail {
		out = all[len(all)-tail:]
		// 对齐到行首，别截半行 ✗
		if i := strings.IndexByte(out, '\n'); i >= 0 && i < len(out)/2 {
			out = out[i+1:]
		}
		out = "…（前面还有内容，已省略 ✗ 要看更多就把 tail 调大 ✓）\n\n" + out
		truncated = true
	}
	return jsonString(map[string]any{
		"ok":     true,
		"文件":     p,
		"总字节":    len(all),
		"是否截断":   truncated,
		"内容":     out,
		"提示":     "把这份内容读完就能接上前文 ✓ 继续干活不用再问用户之前做过什么 ✓",
	}), true
}

// ============================================================================
// ③ conv_info —— 看一眼存档状态（不读正文，最省 token ✓）
// ============================================================================

func toolConvInfo(args Args) (string, bool) {
	p := convPath()
	fi, err := os.Stat(p)
	if err != nil {
		return jsonString(map[string]any{
			"ok":   true,
			"存在":   false,
			"应放位置": p,
			"说明":   "还没有对话存档 ✓ 这是正常的：只有开启超长对话并触发之后才会有 ✓",
		}), true
	}
	// 数一下小节数（## 开头）✓ 便宜又有用 ✓
	sections := 0
	if raw, err := os.ReadFile(p); err == nil {
		for _, ln := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(ln, "## ") {
				sections++
			}
		}
	}
	return jsonString(map[string]any{
		"ok":      true,
		"存在":      true,
		"文件":      p,
		"字节":      fi.Size(),
		"约token":  int(fi.Size()/3), // 粗略：中文约 1 字 1 token ✓ 这里按字节估算够用 ✓
		"小节数":     sections,
		"最后更新":    fi.ModTime().Format("2006-01-02 15:04:05"),
		"提示":      "想接前文用 conv_read ✓ 别用 fs_read 直接读 ✗ 那个不给 token 预算提示 ✓",
	}), true
}

// ============================================================================
// ④ conv_trim —— 存档太大时，把开头的老内容压成一行摘要
//    ★ 用户要求「只生成一个文件」✓ 所以不能靠切分文件解决体积 ✗
//      只能在同一个文件里把最老的部分折叠掉 ✓
// ============================================================================

func toolConvTrim(args Args) (string, bool) {
	keep := argInt(args, "keep", 200000) // 保留尾部多少字节
	if keep <= 0 {
		keep = 200000
	}
	p := convPath()
	raw, err := os.ReadFile(p)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "没有存档可整理 ✗"}), true
	}
	all := string(raw)
	if len(all) <= keep {
		return jsonString(map[string]any{
			"ok": true, "未改动": true,
			"说明": fmt.Sprintf("存档才 %d 字节 ✗ 没超过 %d ✓ 不用整理 ✓", len(all), keep),
		}), true
	}
	cut := len(all) - keep
	if i := strings.IndexByte(all[cut:], '\n'); i >= 0 {
		cut += i + 1
	}
	old := all[:cut]
	// 统计一下被折叠的内容，写成一行摘要 ✓（信息不丢光 ✓）
	lines := strings.Count(old, "\n")
	folded := fmt.Sprintf(
		"> ⚠ 更早的 %d 字节（约 %d 行）已折叠 ✗ 仅保留下面这部分 ✓\n"+
			"> 折叠时间：%s ✓ 如果确实需要旧内容，只能靠用户自己的备份 ✓\n\n",
		len(old), lines, time.Now().Format("2006-01-02 15:04:05"))
	head := "# LOCAmcp 对话存档\n\n> 这个文件由「超长对话」模式自动维护 ✓ 只滚动追加 ✗ 不新建文件 ✓\n\n---\n\n"
	out := head + folded + all[cut:]
	if err := os.WriteFile(p, []byte(out), 0666); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "写回失败：" + err.Error()}), true
	}
	fixSharedOwnership(p)
	return jsonString(map[string]any{
		"ok":   true,
		"整理前": len(all),
		"整理后": len(out),
		"折叠":  len(old),
		"文件":  p,
	}), true
}

// 让 strconv 有用（argInt 内部用它 ✓ 这里显式引用避免未来误删 import ✓）
var _ = strconv.Itoa

func init() {
	reg(&Tool{
		Name:        "conv_append",
		Description: "★ 往「对话存档」追加一段（超长对话用 ✓ 固定一个文件、滚动追加，永远不新建文件 ✓）。什么时候用：当你刚做完一件值得留档的事（改了哪个文件、定了什么方案、踩了什么坑）✓ 或者用户要求记下来 ✓。内容要写清楚「做了什么 + 结论/路径」，别贴大段代码 ✗ 代码只留路径和关键行号 ✓",
		InputSchema: obj(
			prop("content", "要记下来的正文（必填 ✓ 写清楚做了什么、结论是什么）", true),
			prop("title", "小标题（可选 ✓ 一句话说清这段是什么）", false),
			prop("kind", "类型标签（可选 ✓ 例如：方案 / 修复 / 结论 / 待办）", false),
		),
		Handler: toolConvAppend,
	})
	reg(&Tool{
		Name:        "conv_read",
		Description: "★ 读「对话存档」接上前文（超长对话用 ✓）。什么时候用：用户说「接着上次」/「之前那个」而你不确定上下文时 ✓ 或者这是在超长对话模式下新开的一轮 ✓。默认只读尾部 12000 字符（省 token ✓）要看更多就调大 tail ✓",
		InputSchema: obj(
			prop("tail", "只读最后多少个字符（可选 ✓ 默认 12000；填 0 或负数也是默认值）", false),
		),
		Handler: toolConvRead,
	})
	reg(&Tool{
		Name:        "conv_info",
		Description: "★ 看一眼「对话存档」的状态（存在与否 / 多大 / 多少小节 / 最后更新 ✓ 不读正文，最省 token ✓）。什么时候用：想确认有没有存档、或者判断值不值得读一遍时 ✓",
		InputSchema: obj(),
		Handler:     toolConvInfo,
	})
	reg(&Tool{
		Name:        "conv_trim",
		Description: "★ 对话存档太大时，把最老的部分折叠掉（只保留尾部 ✓ 仍然是同一个文件 ✗ 不会分裂成多个 ✓）。什么时候用：conv_info 显示存档已经几 MB ✗ 明显偏大时 ✓ 平时别乱用 ✗ 会丢老内容 ✓",
		InputSchema: obj(
			prop("keep", "保留尾部多少字节（可选 ✓ 默认 200000，约 200KB）", false),
		),
		Handler: toolConvTrim,
	})
}
