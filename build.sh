#!/usr/bin/env bash
# LOCAmcp 社区版 · 一键编译脚本（跨平台，Linux / macOS / Git Bash）
# 用法: ./build.sh 2.0.61
# 产物: build/locamcp-{arm64,armv7,x86_64}  三架构可执行文件
set -euo pipefail

VER="${1:-0.0.0}"
VC=$(echo "$VER" | awk -F. '{printf "%d%d%d", $1, $2, $3}')
ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/src"
OUT="$ROOT/build"
mkdir -p "$OUT"

echo "=== LOCAmcp 社区版 v$VER (versionCode=$VC) ==="
echo "源码: $SRC"

# 目标平台：arm64=Android arm64-v8a；armv7/x86_64=Linux（Magisk 环境）
TARGETS=(
  "arm64|android|arm64|v8.0"
  "armv7|linux|arm|7"
  "x86_64|linux|amd64|"
)

cd "$SRC"
for t in "${TARGETS[@]}"; do
  IFS='|' read -r name goos goarch goversion <<< "$t"
  echo "--- 编译 $name ($goos/$goarch) ---"
  if [ "$goarch" = "arm" ]; then
    env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM="$goversion" \
        GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o "$OUT/locamcp-$name" .
  elif [ "$goarch" = "arm64" ] && [ "$goos" = "android" ]; then
    env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" GOARM64="$goversion" \
        GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o "$OUT/locamcp-$name" .
  else
    env CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
        GOFLAGS=-mod=mod go build -trimpath -ldflags="-s -w" -o "$OUT/locamcp-$name" .
  fi
done

echo "=== 编译完成 ==="
ls -lh "$OUT"/locamcp-*
echo
echo "下一步：用 Magisk 模块模板打包。"
echo "本仓库 module-scripts/ 提供了 install 脚本；sealtool/ 提供封印工具。"
echo "需要自定义：module.prop（填你的模块名）、config.env、打包脚本。"
