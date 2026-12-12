package main

// ============================================================================
// tools_site2.go —— 上面那些能力的【工具】（买家只需要 IP + 密码 ✓）
// ------------------------------------------------------------
// 建议调用顺序（AI 照这个来 ✓）：
//   ① site_add   登记服务器（只给 IP + 密码）
//   ② site_test  体检（系统/权限/nginx/磁盘/域名解析）
//   ③ site_init  裸机一键装好 nginx + 站点 + 放行端口（只做一次；HTTPS 要买家同意 ✓）
//   ④ web_deploy 发布（打包 → 上传 → 原子切换 → 健康检查 → 失败自动回滚 ✓）
//   ⑤ site_status 上线后体检（域名/HTTP/证书/服务/磁盘）
// 本地预览用 web_serve（多文件站点 ✓）
// ============================================================================

import (
	"crypto/tls"
	"path/filepath"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func init() {
	reg(&Tool{Name: "site_add", Description: "登记一台买家自己的服务器（只需要 IP + 密码 ✓ 密码加密存本机、不回显）", InputSchema: obj(
		prop("host", "服务器 IP 或域名 ✓", true),
		prop("password", "服务器密码（root 的；会加密存在本机 ✓ 不会回显 ✗）", false),
		prop("name", "给这台服务器起个名字（默认用 IP）", false),
		prop("user", "登录用户（默认 root ✓ 连不上会自动试 ubuntu/centos）", false),
		prop("port", "SSH 端口（默认 22）", false),
		prop("remoteDir", "网站放哪个目录（默认 /var/www/<name>）", false),
		prop("domain", "域名（没有就不填，用 IP 访问 ✓）", false),
		prop("webPort", "网站端口（默认 80）", false),
		prop("keyPath", "改用密钥登录时填私钥路径（可选，二选一）", false),
	), Handler: toolSiteAdd})

	reg(&Tool{Name: "site_list", Description: "列出已登记的服务器/站点（不含密码 ✗）", InputSchema: obj(), Handler: toolSiteList})

	reg(&Tool{Name: "site_del", Description: "删掉一台服务器的登记（不动服务器上的文件 ✓）", InputSchema: obj(
		prop("name", "站点名或 IP", true),
	), Handler: toolSiteDel})

	reg(&Tool{Name: "site_test", Description: "连一次做体检：系统/是否 root/能否 sudo/nginx 版本/磁盘/端口/域名解析对不对 ✓", InputSchema: obj(
		prop("name", "站点名或 IP", true),
	), Handler: toolSiteTest})

	reg(&Tool{Name: "site_init", Description: "★ 把一台【裸服务器】一键变成能放网站的机器（自动装 nginx + 建目录 + 写配置 + 放行端口 ✓ 已装则跳过）；HTTPS 需显式传 httpsUse=true 且要有域名 ✓", InputSchema: obj(
		prop("name", "站点名或 IP", true),
		prop("port", "网站端口（默认取登记里的 webPort / 80 ✓）", false),
		prop("httpsUse", "要不要顺便申请 HTTPS（需要域名已解析到这台机器 ✓ 默认不要）", false),
		prop("email", "申请 HTTPS 用的邮箱（httpsUse=true 时建议填 ✓）", false),
	), Handler: toolSiteInit})

	reg(&Tool{Name: "web_deploy", Description: "★ 一句话发布：把本地网站目录打包上传 → 远端 releases/<时间戳> → 原子切换 → 健康检查 → 失败自动回滚 ✓", InputSchema: obj(
		prop("name", "站点名或 IP", true),
		prop("dir", "本地网站目录（含 index.html ✓）", true),
		prop("keep", "远端保留几个历史版本（默认 5 ✓）", false),
	), Handler: toolWebDeploy})

	reg(&Tool{Name: "web_serve", Description: "在手机上起一个本地静态服务器预览网站（多文件站点也能跑 ✓ 返回网址）", InputSchema: obj(
		prop("dir", "要预览的目录 ✓", true),
		prop("port", "端口（默认 8791）", false),
		prop("lan", "true=让同一 WiFi 下其它设备也能看（默认只本机 ✓）", false),
	), Handler: toolWebServe})

	reg(&Tool{Name: "web_serve_stop", Description: "停掉 web_serve 起的本地预览服务器", InputSchema: obj(
		prop("port", "要停的端口（默认全停）", false),
	), Handler: toolWebServeStop})

	reg(&Tool{Name: "site_status", Description: "线上体检：域名解析/HTTP 状态码/证书剩余天数/nginx 服务/磁盘/版本数 ✓", InputSchema: obj(
		prop("name", "站点名或 IP", true),
	), Handler: toolSiteStatus})
}

// ---------------------------------------------------------------- site_add

func toolSiteAdd(args Args) (string, bool) {
	host := strings.TrimSpace(argString(args, "host"))
	pw := argString(args, "password")
	keyPath := strings.TrimSpace(argString(args, "keyPath"))
	if host == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给我服务器 IP ✓"}), true
	}
	if pw == "" && keyPath == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给我服务器密码（或私钥路径）✓"}), true
	}
	f := siteLoad()
	name := strings.TrimSpace(argString(args, "name"))
	if name == "" {
		name = host
	}
	user := strings.TrimSpace(argString(args, "user"))
	if user == "" {
		user = "root"
	}
	port := siteInt(args, "port", 22)
	rdir := strings.TrimSpace(argString(args, "remoteDir"))
	rec := siteRec{
		Name: name, Host: host, Port: port, User: user,
		RemoteDir: rdir, Domain: strings.TrimSpace(argString(args, "domain")),
		WebPort: siteInt(args, "webPort", 80), Created: time.Now().Unix(),
	}
	if keyPath != "" {
		rec.Auth = "key"
		rec.KeyPath = keyPath
	} else {
		rec.Auth = "password"
		rec.Secret = siteSeal(pw)
		if rec.Secret == "" {
			return jsonString(map[string]any{"ok": false, "error": "密码加密失败 ✗ 没登记"}), true
		}
	}
	if rec.RemoteDir == "" {
		rec.RemoteDir = "/var/www/" + strings.ReplaceAll(name, " ", "_")
	}

	// 连接尝试：先给定用户（默认 root），不行再试 ubuntu / centos ✓
	tries := []string{rec.User}
	for _, u := range []string{"ubuntu", "centos", "admin"} {
		if u != rec.User {
			tries = append(tries, u)
		}
	}
	var lastErr string
	var okUser string
	var probe string
	for _, u := range tries {
		r2 := rec
		r2.User = u
		c, err := siteDial(&r2)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		out, rc, _ := siteRun(c, "whoami; id -u; (command -v nginx >/dev/null && nginx -v 2>&1 || echo NO_NGINX); uname -srm", 30*time.Second)
		c.Close()
		okUser = u
		probe = out
		_ = rc
		rec.HostKey = r2.HostKey // 首次 TOFU 指纹 ✓
		break
	}
	if okUser == "" {
		return jsonString(map[string]any{"ok": false,
			"error": "连不上 ✗ 试过 " + strings.Join(tries, "/") + "： " + lastErr,
			"提示":    "检查 IP/密码/端口；有些云主机默认禁密码登录（要在控制台打开或改用密钥 ✓）"}), true
	}
	rec.User = okUser
	if _, i := siteFind(f, name); i >= 0 {
		f.Sites[i] = rec
	} else {
		f.Sites = append(f.Sites, rec)
	}
	if err := siteSave(f); err != nil {
		return jsonString(map[string]any{"ok": false, "error": "存台账失败：" + err.Error()}), true
	}
	return jsonString(map[string]any{
		"ok": true, "site": siteBrief(&rec), "登录用户": okUser, "远端探测": strings.TrimSpace(probe),
		"提示": "登记成功 ✓ 下一步建议 site_test（体检）→ site_init（裸机一键装好 ✓）",
	}), false
}

// ---------------------------------------------------------------- list / del

func toolSiteList(args Args) (string, bool) {
	f := siteLoad()
	out := []map[string]any{}
	for i := range f.Sites {
		out = append(out, siteBrief(&f.Sites[i]))
	}
	return jsonString(map[string]any{"ok": true, "count": len(out), "sites": out}), false
}

func toolSiteDel(args Args) (string, bool) {
	name := argString(args, "name")
	f := siteLoad()
	_, i := siteFind(f, name)
	if i < 0 {
		return jsonString(map[string]any{"ok": false, "error": "没找到这个站点：" + name}), true
	}
	f.Sites = append(f.Sites[:i], f.Sites[i+1:]...)
	_ = siteSave(f)
	return jsonString(map[string]any{"ok": true, "removed": name, "note": "只删了本地登记 ✓ 服务器上的文件没动 ✓"}), false
}

// ---------------------------------------------------------------- site_test

func toolSiteTest(args Args) (string, bool) {
	f := siteLoad()
	s, _ := siteFind(f, argString(args, "name"))
	if s == nil {
		return jsonString(map[string]any{"ok": false, "error": "还没登记这台服务器 ✗ 先 site_add"}), true
	}
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()
	script := strings.Join([]string{
		"echo \"系统: $(cat /etc/os-release 2>/dev/null | grep -E '^PRETTY_NAME' | cut -d= -f2- | tr -d '\\\"')\"",
		"echo \"内核: $(uname -srm)\"",
		"echo \"用户: $(whoami) uid=$(id -u)\"",
		"command -v sudo >/dev/null && echo \"sudo: 有 ✓\" || echo \"sudo: 没有\"",
		"command -v nginx >/dev/null && echo \"nginx: $(nginx -v 2>&1)\" || echo \"nginx: 没装（site_init 会帮你装 ✓）\"",
		"echo \"磁盘: $(df -h / | tail -1 | awk '{print $4\" 可用 / \"$2}')\"",
		"echo \"内存: $(free -m 2>/dev/null | awk '/Mem:/{print $2\" MB\"}')\"",
		"echo \"80端口: $(ss -ltn 2>/dev/null | grep -c ':80 ' ) 个监听\"",
		"echo \"防火墙: $( (command -v ufw >/dev/null && ufw status | head -1) || (command -v firewall-cmd >/dev/null && firewall-cmd --state) || echo 未知 )\"",
		"echo \"站点目录: $([ -d " + shq(s.RemoteDir) + " ] && echo 已存在 ✓ || echo 还没有（site_init 会建 ✓）)\"",
	}, "\n")
	out, rc, _ := siteRun(c, script, 40*time.Second)

	res := map[string]any{"ok": true, "site": siteBrief(s), "体检": out, "返回码": rc}
	// 域名解析对不对（从手机侧查 ✓）
	if s.Domain != "" {
		ips, err := net.LookupHost(s.Domain)
		if err != nil {
			res["域名解析"] = "查不到 ✗ " + err.Error()
		} else {
			hit := false
			for _, ip := range ips {
				if ip == s.Host {
					hit = true
				}
			}
			res["域名解析"] = ips
			if !hit {
				res["域名解析提示"] = "解析指向的不是这台机器 ✗（要把 A 记录改到 " + s.Host + "）"
			}
		}
	}
	return jsonString(res), false
}

// ---------------------------------------------------------------- site_init

func toolSiteInit(args Args) (string, bool) {
	f := siteLoad()
	s, _ := siteFind(f, argString(args, "name"))
	if s == nil {
		return jsonString(map[string]any{"ok": false, "error": "还没登记这台服务器 ✗ 先 site_add"}), true
	}
	port := siteInt(args, "port", siteWebPort(s))
	useHTTPS := argBool(args, "httpsUse", false)
	email := strings.TrimSpace(argString(args, "email"))
	if useHTTPS && s.Domain == "" {
		return jsonString(map[string]any{"ok": false, "error": "要上 HTTPS 得先有域名 ✗（登记时填 domain）"}), true
	}
	if useHTTPS && email == "" {
		email = "admin@" + s.Domain
	}
	useIP := s.Domain == "" || port != 80
	sname := s.Domain
	if sname == "" {
		sname = "_"
	} else if useIP {
		sname = s.Domain + " _" // 域名和 IP 都接 ✓
	}
	root := siteRemotePath(s.RemoteDir, "current")
	conf := "server {\n    listen " + strconv.Itoa(port) + ";\n    server_name " + sname + ";\n    root " + root + ";\n    index index.html index.htm;\n    # ★ 不存在就 404（不要 fallback 到 index.html ✗ 否则下载/接口会拿到 200 的 HTML 骗人 ✗）\n    location / { try_files $uri $uri/ =404; }\n    gzip on; gzip_types text/plain text/css application/javascript application/json image/svg+xml;\n    access_log off;\n}\n"
	script := "\nset -e\nPM=\"\"\nif command -v apt-get >/dev/null 2>&1; then PM=apt-get\nelif command -v dnf >/dev/null 2>&1; then PM=dnf\nelif command -v yum >/dev/null 2>&1; then PM=yum\nfi\necho \"包管理器: ${PM:-没识别出来}\"\nif ! command -v nginx >/dev/null 2>&1; then\n  echo \"--- 装 nginx（约 1 分钟）\"\n  if [ \"$PM\" = \"apt-get\" ]; then\n    apt-get update -y >/dev/null 2>&1 || true\n    apt-get install -y nginx >/dev/null 2>&1\n  elif [ \"$PM\" = \"dnf\" ]; then\n    dnf install -y nginx >/dev/null 2>&1\n  elif [ \"$PM\" = \"yum\" ]; then\n    yum install -y nginx >/dev/null 2>&1\n  fi\nfi\ncommand -v nginx >/dev/null 2>&1 && echo \"nginx: $(nginx -v 2>&1)\" || { echo \"✗ nginx 装不上（可能没网/没权限）\"; exit 3; }\nmkdir -p " + shq(s.RemoteDir) + "/releases\n# ★ current 只能做软链 ✗ 不能先建成目录（否则后面 ln -sfn 会把软链塞进目录里 → 403 ✓）\nmkdir -p " + shq(siteRemotePath(s.RemoteDir, "releases")) + "\nif [ ! -e " + shq(root) + " ]; then ln -sfnT " + shq(siteRemotePath(s.RemoteDir, "releases")) + " " + shq(root) + "; fi\nCONF=/etc/nginx/conf.d/" + strings.ReplaceAll(s.Name, " ", "_") + ".conf\ncat > $CONF <<'NGINXEOF'\n" + conf + "NGINXEOF\necho \"配置已写: $CONF\"\n# Debian 默认站点会抢 IP 访问 → 只在装 80 端口时让路（可逆 ✓）\nif [ " + strconv.Itoa(port) + " = \"80\" ] && [ -L /etc/nginx/sites-enabled/default ]; then\n  mv -f /etc/nginx/sites-enabled/default /etc/nginx/sites-enabled/default.disabled-$(date +%s) 2>/dev/null && echo \"已让路: sites-enabled/default → .disabled（要还原就改回来 ✓）\"\nfi\nnginx -t 2>&1\nsystemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || service nginx reload 2>/dev/null || true\nsleep 1\nsystemctl is-active nginx 2>/dev/null || true\n# 放行端口\nif command -v ufw >/dev/null 2>&1; then ufw allow " + strconv.Itoa(port) + "/tcp >/dev/null 2>&1 || true; fi\nif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --permanent --add-port=" + strconv.Itoa(port) + "/tcp >/dev/null 2>&1 && firewall-cmd --reload >/dev/null 2>&1 || true; fi\necho \"本机自测: $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:" + strconv.Itoa(port) + "/ || echo 连不上)\"\necho \"__INIT_DONE__\"\n"
	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	out, rc, _ := siteRun(c, script, 10*time.Minute)

	// 可选：HTTPS（要买家同意 ✓ 必须有域名）
	httpsOut := ""
	if useHTTPS {
		hs := "\nif command -v certbot >/dev/null 2>&1 || command -v snap >/dev/null 2>&1; then\n  if ! command -v certbot >/dev/null 2>&1; then\n    (command -v apt-get >/dev/null && apt-get install -y certbot python3-certbot-nginx >/dev/null 2>&1) || true\n  fi\n  if command -v certbot >/dev/null 2>&1; then\n    certbot --nginx -d " + shq(s.Domain) + " --non-interactive --agree-tos -m " + shq(email) + " --redirect 2>&1 | tail -5\n  else\n    echo \"certbot 装不上 ✗ 稍后手动上 HTTPS\"\n  fi\nelse\n  echo \"这台机器没有 certbot/snap ✗ 稍后手动上 HTTPS\"\nfi\n"
		httpsOut, _, _ = siteRun(c, hs, 5*time.Minute)
	}
	c.Close()

	okMark := strings.Contains(out, "__INIT_DONE__")
	res := map[string]any{"ok": okMark, "site": siteBrief(s), "远端输出": strings.TrimRight(out, "\n"), "返回码": rc,
		"访问地址": siteURL(s, port)}
	if httpsOut != "" {
		res["HTTPS"] = httpsOut
	}
	if !okMark {
		res["error"] = "初始化没走完 ✗ 看上面远端输出（常见：没网 / 不是 root 且没 sudo / 端口被占）"
	}
	return jsonString(res), !okMark
}

func siteURL(s *siteRec, port int) string {
	if s.Domain != "" && port == 80 {
		return "http://" + s.Domain + "/"
	}
	host := s.Host
	if port == 80 {
		return "http://" + host + "/"
	}
	return fmt.Sprintf("http://%s:%d/", host, port)
}

// ---------------------------------------------------------------- web_deploy

func toolWebDeploy(args Args) (string, bool) {
	f := siteLoad()
	s, _ := siteFind(f, argString(args, "name"))
	if s == nil {
		return jsonString(map[string]any{"ok": false, "error": "还没登记这台服务器 ✗ 先 site_add"}), true
	}
	dir := strings.TrimSpace(argString(args, "dir"))
	if dir == "" {
		return jsonString(map[string]any{"ok": false, "error": "要给我本地网站目录 ✓"}), true
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "本地目录不存在：" + dir}), true
	}
	if _, err := os.Stat(filepath.Join(dir, "index.html")); err != nil {
		// 不硬拦，但提醒 ✓
	}
	keep := siteInt(args, "keep", 5)
	ts := time.Now().Format("20060102-150405")
	relDir := siteRemotePath(s.RemoteDir, "releases/"+ts)

	c, err := siteDial(s)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error()}), true
	}
	defer c.Close()

	upl, _, err := siteUpload(c, dir, relDir)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": err.Error(), "远端": upl}), true
	}

	// 原子切换 + 清理旧版本（保留 keep 个 ✓）
	script := "\nset -e\nrm -rf " + shq(siteRemotePath(s.RemoteDir, "current")) + " 2>/dev/null\nln -sfnT " + shq(relDir) + " " + shq(siteRemotePath(s.RemoteDir, "current")) + "\ncd " + shq(siteRemotePath(s.RemoteDir, "releases")) + "\nls -1dt */ 2>/dev/null | tail -n +" + strconv.Itoa(keep+1) + " | xargs -r rm -rf\necho \"现有版本: $(ls -1d */ 2>/dev/null | wc -l) 个（最新: $(ls -1dt */ 2>/dev/null | head -1)）\"\n# ★ 权限归一：手机/AI 生成的文件常常是 600 ✗ nginx(www-data) 读不了 → 403 ✓\nfind " + shq(relDir) + " -type d -exec chmod 755 {} + 2>/dev/null\nfind " + shq(relDir) + " -type f -exec chmod 644 {} + 2>/dev/null\necho \"__SWITCH_OK__\"\n"
	out, rc, _ := siteRun(c, script, 2*time.Minute)
	switched := strings.Contains(out, "__SWITCH_OK__")

	// 健康检查（从手机侧真访问一下 ✓）
	url := siteURL(s, siteWebPort(s))
	code, size, herr := siteHTTPGet(url, 20*time.Second)

	res := map[string]any{"ok": switched && herr == nil && code == 200 && size > 0,
		"site": siteBrief(s), "版本": ts, "地址": url, "HTTP": code, "字节": size,
		"远端": strings.TrimRight(out, "\n"), "返回码": rc}

	if code != 200 || size == 0 || herr != nil {
		// ★ 失败自动回滚：把 current 指回上一个版本 ✓
		rb := "\ncd " + shq(siteRemotePath(s.RemoteDir, "releases")) + "\nprev=$(ls -1dt */ 2>/dev/null | grep -vx \"" + ts + "/\")\nprev=$(echo \"$prev\" | head -1)\nif [ -n \"$prev\" ]; then\n  ln -sfn " + shq(siteRemotePath(s.RemoteDir, "releases")) + "/${prev%/} " + shq(siteRemotePath(s.RemoteDir, "current")) + "\n  echo \"已回滚到: $prev\"\nelse\n  echo \"没有更早的版本可回滚 ✗ 现在的 current 还是新版\"\nfi\n"
		rbo, _, _ := siteRun(c, rb, time.Minute)
		res["error"] = fmt.Sprintf("发布后访问不通 ✗ HTTP=%d err=%v → %s", code, herr, rbo)
		res["提示"] = "常见原因：① 站点还没 site_init（nginx 没配 ② 端口没放行 ③ 域名没解析 → 建议先 site_test / site_init"
	}
	return jsonString(res), false
}

// ---------------------------------------------------------------- web_serve

var (
	serveMu   sync.Mutex
	serveList = map[int]string{}
	serveSrv = map[int]*http.Server{}
)

func toolWebServe(args Args) (string, bool) {
	dir := strings.TrimSpace(argString(args, "dir"))
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return jsonString(map[string]any{"ok": false, "error": "目录不存在：" + dir}), true
	}
	port := siteInt(args, "port", 8791)
	lan := argBool(args, "lan", false)
	bind := "127.0.0.1"
	if lan {
		bind = "0.0.0.0"
	}
	serveMu.Lock()
	if old, ok := serveList[port]; ok && old == dir {
		serveMu.Unlock()
		return jsonString(map[string]any{"ok": true, "url": fmt.Sprintf("http://%s:%d/", bind, port), "note": "这个端口已经在跑同一个目录 ✓"}), false
	}
	serveMu.Unlock()
	srv := &http.Server{Addr: bind + ":" + strconv.Itoa(port), Handler: http.FileServer(http.Dir(dir))}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return jsonString(map[string]any{"ok": false, "error": "端口起不来：" + err.Error()}), true
	}
	go func() { _ = srv.Serve(ln) }()
	serveMu.Lock()
	serveList[port] = dir
	serveSrv[port] = srv
	serveMu.Unlock()
	url := fmt.Sprintf("http://127.0.0.1:%d/", port)
	if lan {
		if ip := lanIP(); ip != "" {
			url = fmt.Sprintf("http://%s:%d/", ip, port)
		}
	}
	return jsonString(map[string]any{"ok": true, "url": url, "dir": dir, "lan": lan,
		"温馨提示": "用 web_preview 打开这个网址就能看到整站（css/js/图片都能加载 ✓）"}), false
}

func toolWebServeStop(args Args) (string, bool) {
	port := siteInt(args, "port", 0)
	stopped := []int{}
	serveMu.Lock()
	for p, srv := range serveSrv {
		if port == 0 || p == port {
			_ = srv.Close()
			stopped = append(stopped, p)
			delete(serveList, p)
			delete(serveSrv, p)
		}
	}
	serveMu.Unlock()
	return jsonString(map[string]any{"ok": true, "stopped": stopped}), false
}
func lanIP() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range ifs {
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return ipn.IP.String()
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- site_status

func toolSiteStatus(args Args) (string, bool) {
	f := siteLoad()
	s, _ := siteFind(f, argString(args, "name"))
	if s == nil {
		return jsonString(map[string]any{"ok": false, "error": "没找到这个站点 ✗"}), true
	}
	res := map[string]any{"ok": true, "site": siteBrief(s)}

	// 从手机侧访问（真实用户视角 ✓）
	url := siteURL(s, siteWebPort(s))
	code, size, err := siteHTTPGet(url, 20*time.Second)
	res["地址"], res["HTTP"], res["字节"] = url, code, size
	if err != nil {
		res["访问错误"] = err.Error()
	}
	// 域名解析
	if s.Domain != "" {
		ips, derr := net.LookupHost(s.Domain)
		if derr != nil {
			res["域名解析"] = "查不到 ✗ " + derr.Error()
		} else {
			res["域名解析"] = ips
		}
	}
	// 证书剩余天数（有 https 才测 ✓）
	if s.Domain != "" {
		d := &net.Dialer{Timeout: 8 * time.Second}
		conn, terr := tls.DialWithDialer(d, "tcp", net.JoinHostPort(s.Domain, "443"), &tls.Config{InsecureSkipVerify: true})
		if terr == nil {
			st := conn.ConnectionState()
			conn.Close()
			if len(st.PeerCertificates) > 0 {
				days := int(time.Until(st.PeerCertificates[0].NotAfter).Hours() / 24)
				res["证书剩余天数"] = days
				res["证书到期"] = st.PeerCertificates[0].NotAfter.Format("2006-01-02")
				if days < 15 {
					res["证书警告"] = "快到期了 ✗ 检查 certbot renew 是否正常"
				}
			}
		}
	}
	// 远端：服务状态 + 版本数 + 磁盘
	c, cerr := siteDial(s)
	if cerr != nil {
		res["远端"] = "连不上 ✗ " + cerr.Error()
		return jsonString(res), false
	}
	defer c.Close()
	out, _, _ := siteRun(c, strings.Join([]string{
		"echo \"nginx服务: $(systemctl is-active nginx 2>/dev/null || echo 未知)\"",
		"echo \"版本数: $(ls -1d " + shq(siteRemotePath(s.RemoteDir, "releases")) + "/*/ 2>/dev/null | wc -l)\"",
		"echo \"current指向: $(readlink -f " + shq(siteRemotePath(s.RemoteDir, "current")) + " 2>/dev/null)\"",
		"echo \"目录大小: $(du -sh " + shq(s.RemoteDir) + " 2>/dev/null | cut -f1)\"",
		"echo \"磁盘: $(df -h / | tail -1 | awk '{print $5\" 已用 / \"$2}')\"",
	}, "\n"), 40*time.Second)
	res["远端"] = strings.TrimRight(out, "\n")
	return jsonString(res), false
}

// lockedBuf 并发安全的输出缓冲（ssh 的 stdout/stderr 是两个 goroutine 在写 ✗ 用 strings.Builder 会竞争 ✓）
type lockedBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
