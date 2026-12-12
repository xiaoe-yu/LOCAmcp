// LOCAmcp Server - a fully independent, stdlib-only Android MCP server.
package main

import (
	"fmt"
	"os"
	"strconv"
)

var (
	ServerName    = "LOCAmcp"
	ServerVersionDefault = "2.0.4"
	ModuleID      = "locamcp.android"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Printf("{\"name\":%q,\"version\":%q,\"moduleId\":%q,\"author\":\"<YOUR_NAME>\",\"qq\":\"<YOUR_QQ>\"}\n", ServerName, ServerVersion, ModuleID)
			return
		case "help", "-h", "--help":
			printUsage()
			return
		}
	}

	// ★★ 启动自检（封印 + 身份 + 版本）✗ 不过就直接退出 ✓ 工具一个都不注册 ✓
	if !sealGuard() {
		return
	}
	convInitAtStartup()       // ★ 超长对话：开机就把 /storage/emulated/0/locamcp/对话/ 建出来 ✓
	convMirrorLoop()          // ★ 把 APP 写的对话记录镜像到那个目录（APP 没权限直接写 ✗）
	cfg := loadConfig()
	startServer(cfg)
}

func printUsage() {
	fmt.Println(ServerName, ServerVersion)
	fmt.Println("用法:")
	fmt.Println("  locamcp [serve] [--port 5399] [--host 0.0.0.0] [--token TOKEN] [--workdir DIR]")
	fmt.Println("  locamcp version")
}

func loadConfig() *Config {
	cfg := &Config{
		Host:    "0.0.0.0",
		Port:    5399,
		WorkDir: "/storage/emulated/0/locamcp",
	}
	if v := os.Getenv("MYMCP_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n < 65536 {
			cfg.Port = n
		}
	}
	if v := os.Getenv("MYMCP_TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := os.Getenv("MYMCP_WORK_DIR"); v != "" {
		cfg.WorkDir = v
	}

	args := os.Args[1:]
	if len(args) > 0 && (args[0] == "serve" || args[0] == "run") {
		args = args[1:]
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 && n < 65536 {
					cfg.Port = n
				}
				i++
			}
		case "--host":
			if i+1 < len(args) {
				cfg.Host = args[i+1]
				i++
			}
		case "--token":
			if i+1 < len(args) {
				cfg.Token = args[i+1]
				i++
			}
		case "--workdir":
			if i+1 < len(args) {
				cfg.WorkDir = args[i+1]
				i++
			}
		}
	}
	_ = os.MkdirAll(cfg.WorkDir, 0o755)
	return cfg
}
