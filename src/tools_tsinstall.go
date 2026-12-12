package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var toolchainScript = "#!/system/bin/sh\nPREFIX=/data/data/com.termux/files/usr\nBASE=https://packages-cf.termux.dev/apt/termux-main\nTMP=/data/adb/locamcp-mcp/toolchain\nmkdir -p \"$TMP/debs\"\n\necho \"[1/6] 检查是否已安装...\"\nif [ -x \"$PREFIX/bin/java\" ] && [ -x \"$PREFIX/bin/apktool\" ] && [ -x \"$PREFIX/bin/jadx\" ] && [ -x \"$PREFIX/bin/dx\" ]; then\n  echo \"工具链已存在，跳过安装\"\n  java -version 2>&1 | head -1\n  apktool --version 2>&1 | head -1\n  jadx --version 2>&1 | head -1\n  echo \"__DONE__\"\n  exit 0\nfi\n\nSZ=\"\"\nfor c in \"$MYMCP_7ZZ\" /data/adb/locamcp-mcp/bin/7zz; do\n  [ -x \"$c\" ] && SZ=\"$c\" && break\ndone\n[ -z \"$SZ\" ] && { echo \"缺少 7zz（模块内置）\"; echo \"__FAIL__\"; exit 1; }\n# ★ 2026-11-28：不再需要 ar/busybox ✓ .deb 是 ar 格式，内置 7zz 直接认得 ✓\n#   原来要求 ar，很多机器（没装 Termux、没有 APatch busybox）直接卡在\"缺少 ar\"✗\nCURL=\"\"\nfor c in \"$PREFIX/bin/curl\" /system/bin/curl; do\n  [ -x \"$c\" ] && CURL=\"$c\" && break\ndone\n[ -z \"$CURL\" ] && { echo \"缺少 curl\"; echo \"__FAIL__\"; exit 1; }\n\necho \"[2/6] 拉取包索引...\"\n\"$CURL\" -sS -m 180 --retry 3 -o \"$TMP/Packages\" \"$BASE/dists/stable/main/binary-aarch64/Packages\" || { echo \"索引下载失败\"; echo \"__FAIL__\"; exit 1; }\n[ -s \"$TMP/Packages\" ] || { echo \"索引为空\"; echo \"__FAIL__\"; exit 1; }\n\nget() {\n  awk -v p=\"Package: $1\" -v f=\"$2\" '\n    $0==p {found=1; next}\n    found && /^$/ {exit}\n    found && index($0, f \": \")==1 {print substr($0, length(f)+3); exit}\n  ' \"$TMP/Packages\"\n}\n\necho \"[3/6] 解析依赖...\"\nQUEUE=\"openjdk-21 apktool aapt2 jadx dx\"\nSEEN=\"\"; LIST=\"\"\nwhile [ -n \"$QUEUE\" ]; do\n  for p in $QUEUE; do\n    case \" $SEEN \" in *\" $p \"*) continue;; esac\n    SEEN=\"$SEEN $p\"; LIST=\"$LIST $p\"\n  done\n  NEXT=\"\"\n  for p in $QUEUE; do\n    d=$(get \"$p\" Depends)\n    [ -z \"$d\" ] && continue\n    for q in $(echo \"$d\" | tr ',' '\\n'); do\n      q=$(echo \"$q\" | sed 's/(.*)//g; s/|.*//g; s/^ *//; s/ *$//')\n      [ -z \"$q\" ] && continue\n      case \" $SEEN \" in *\" $q \"*) ;; *) NEXT=\"$NEXT $q\";; esac\n    done\n  done\n  QUEUE=\"$NEXT\"\ndone\necho \"共需: $(echo $LIST | wc -w) 个包\"\n\necho \"[4/6] 下载包...\"\nfor p in $LIST; do\n  fn=$(get \"$p\" Filename)\n  [ -z \"$fn\" ] && continue\n  base=$(basename \"$fn\")\n  [ -s \"$TMP/debs/$base\" ] && continue\n  echo \"  下载 $p\"\n  \"$CURL\" -sS -m 900 --retry 3 -o \"$TMP/debs/$base\" \"$BASE/$fn\" || echo \"  失败: $p\"\ndone\n\necho \"[5/6] 解包安装...\"\nWORK=\"$TMP/work\"\nfor d in \"$TMP/debs\"/*.deb; do\n  [ -s \"$d\" ] || continue\n  rm -rf \"$WORK\"; mkdir -p \"$WORK\"\n  cp \"$d\" \"$WORK/pkg.deb\"\n  \"$SZ\" x -y -o\"$WORK\" pkg.deb >/dev/null 2>&1\n  for f in \"$WORK\"/data.tar*; do\n    [ -e \"$f\" ] || continue\n    case \"$f\" in\n      *.tar) DATA=\"$f\" ;;\n      *) \"$SZ\" x -y -o\"$WORK\" \"$f\" >/dev/null 2>&1; DATA=\"$WORK/data.tar\" ;;\n    esac\n    if [ -f \"$DATA\" ]; then\n      if [ -x /system/bin/tar ]; then\n        (cd / && /system/bin/tar -xf \"$DATA\" 2>/dev/null)\n      else\n        \"$SZ\" x -y -o/ \"$DATA\" >/dev/null 2>&1\n      fi\n    fi\n  done\n  echo \"  已装 $(basename $d)\"\ndone\n\necho \"[6/6] 修复链接与权限...\"\nln -sf ../lib/jvm/java-21-openjdk/bin/java      \"$PREFIX/bin/java\" 2>/dev/null\nln -sf ../lib/jvm/java-21-openjdk/bin/javac     \"$PREFIX/bin/javac\" 2>/dev/null\nln -sf ../lib/jvm/java-21-openjdk/bin/jar       \"$PREFIX/bin/jar\" 2>/dev/null\nln -sf ../lib/jvm/java-21-openjdk/bin/keytool   \"$PREFIX/bin/keytool\" 2>/dev/null\nln -sf ../lib/jvm/java-21-openjdk/bin/jarsigner \"$PREFIX/bin/jarsigner\" 2>/dev/null\nchmod 0755 \"$PREFIX\"/bin/* 2>/dev/null\nchown -R 10510:10510 \"$PREFIX\" 2>/dev/null\n\necho \"=== 验证 ===\"\n\"$PREFIX/bin/java\" -version 2>&1 | head -1\n\"$PREFIX/bin/apktool\" --version 2>&1 | head -1\n\"$PREFIX/bin/jadx\" --version 2>&1 | head -1\n\"$PREFIX/bin/dx\" --version 2>&1 | head -1\necho \"工具链安装完成\"\necho \"__DONE__\"\n"

func init() {
	reg(&Tool{Name: "toolchain_install", Description: "一键在 Termux 安装 APK/Java 工具链（apktool/jadx/jdk/dx/aapt2，约200MB，后台执行）", InputSchema: obj(
		prop("force", "已就绪也重装一遍，默认 false", false),
	), Handler: toolToolchainInit})   // ★ 2026-09-30：与 toolchain_init 统一（同一个 handler / 同样支持 force ✓）
}

func toolToolchainInstall(Args) (string, bool) {
	dir := "/data/adb/locamcp-mcp"
	os.MkdirAll(dir, 0o700)
	script := filepath.Join(dir, "toolchain_install.sh")
	if err := os.WriteFile(script, []byte(toolchainScript), 0o755); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	ts := time.Now().Unix()
	log := filepath.Join(dir, "logs", fmt.Sprintf("toolchain_%d.log", ts))
	os.MkdirAll(filepath.Dir(log), 0o700)
	// 已装则直接返回
	if tmHas("java") && tmHas("apktool") && tmHas("jadx") && tmHas("dx") {
		return jsonString(map[string]any{
			"ok": true, "already": true,
			"tip": "工具链已安装，无需重复安装",
		}), false
	}
	runShell("nohup sh "+shq(script)+" > "+shq(log)+" 2>&1 & echo $!", 10)
	return jsonString(map[string]any{
		"ok": true, "log": log, "script": script,
		"tip": "安装约需 5-20 分钟；用 job_status 查看进度（出现 __DONE__ 表示完成）",
	}), false
}

var _ = strings.TrimSpace
