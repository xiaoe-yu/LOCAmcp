# LOCAmcp · 社区开源版

> 一个运行在 Android（Magisk 环境）上的**免 Root MCP 服务端**，把手机能力暴露成 MCP 工具，供 AI 客户端调用。纯 Go 实现、标准库为主、单文件部署。

这是原项目的**社区开源分支**：已移除全部商业卡密 / 授权闸门 / 联网构建证明，改为纯本地运行、无任何服务器依赖。源码中的字符串加密已全量还原为可读明文。

---

## 它能做什么

- **逆向分析**：APK / DEX / ELF / ARSC / AXML 解析、反编译、签名、对齐、校验
- **文件与系统**：读写删文件、进程 / 内存 / 网络查看、shell 执行
- **建站与部署**：本地静态服务器、网站一键发布、远端服务器管理、后端进程托管（systemd）
- **插件系统**：放一个 `plugin.json` 就多一个 MCP 工具，支持从插件市场安装
- **脚本执行**：内置 JS 运行时（含 crypto / polyfill）
- 共约 **228 个工具**

MCP 服务默认监听 `127.0.0.1:5399`，端点 `/mcp`（JSON-RPC 2.0）。

---

## 目录结构

```
LOCAmcp-开源版/
├── src/                  Go 源码（明文，105 个 .go 文件）
│   ├── main.go           入口
│   ├── registry.go       工具注册表（授权闸门已移除）
│   ├── mcp.go            MCP 协议服务
│   ├── tools_*.go        各类工具实现
│   ├── tools_plugin.go   插件系统
│   ├── tools_seal.go     本地封印自检（保留）
│   └── obkey.go          原加密密钥表（已不再使用，可删）
├── build.sh              一键编译三架构
├── module-scripts/       Magisk 模块安装 / 服务脚本
└── tools/
    ├── sealtool/         二进制封印工具（源码）
    ├── literalenc/       字符串加密工具（源码，社区版默认不用）
    ├── rotkey/           密钥轮换工具（源码，社区版默认不用）
    └── dectool/          字符串解密工具（源码，把 deob 密文还原明文）
```

---

## 编译

需要 **Go 1.21+**（原项目用 1.27.1 + garble 0.18.0）。

```bash
chmod +x build.sh
./build.sh 2.0.61
```

产物在 `build/locamcp-{arm64,armv7,x86_64}`。

- `arm64` → Android arm64-v8a（主流机型）
- `armv7` / `x86_64` → Linux ABI（对应 Magisk 模块的其他架构目录）

打包成 Magisk 模块时，把三个二进制分别放进 `bin/arm64-v8a/`、`bin/armeabi-v7a/`、`bin/x86_64/`，改名为 `locamcp`，并配上 `module.prop` 与 `module-scripts/` 中的脚本。

### 可选：恢复字符串加密

社区版源码是明文的。如果你想还原原项目的"锁"体系：

```bash
# 1) 生成密钥表（可选）
cd tools/rotkey && go run . ../src
# 2) 全量加密字符串
cd tools/literalenc && go run . ../src apply
# 3) 编译前用 sealtool 封印二进制
cd tools/sealtool && go run . seal <二进制> v2.0.61 261
```

注意：字符串加密后必须保留 `obkey.go` 与 `deob()` 函数（在 `license.go`），否则解密不出。社区版默认已把它们留在源码中但闸门已关闭。

---

## 与商业版的区别

| 项目 | 商业版 | 社区开源版 |
|---|---|---|
| 卡密 / 授权 | 需要激活 | 完全移除，直接可用 |
| 联网构建证明 | 每次校验 | 完全移除 |
| 功能等级限制 | 分级 | 无限制 |
| 代码形态 | 全量加密混淆 | 可读明文 |
| 服务器依赖 | 有 | 无 |
| 本地封印自检 | 有 | 保留（纯本地防篡改） |

---

## 自定义占位符

源码中以下占位符需要你按需替换（搜索即可）：

- `<YOUR_QQ>` / `<YOUR_NAME>` — 作者联系方式
- `https://your-domain.example` — 插件市场 / 更新服务器地址
- `<YOUR_SERVER_IP>` — 自建服务器 IP
- `<YOUR_PLUGIN_MARKET_KEY>` — 插件市场 HMAC 签名密钥（若要自建市场）
- `<替换成你的授权链接>` 等 — 赞助 / 购买链接（若要商业化）

---

## 许可证

见 [LICENSE](LICENSE)。原项目作者保留所有原始权利；本社区分支在同样条款下提供，使用者需自行承担使用风险。

## 免责声明

本工具用于个人设备管理与技术研究。请在合法合规范围内使用；使用本工具造成的任何后果由使用者自行承担。
