#!/system/bin/sh
# LOCAmcp - 安装脚本（安全加固版 2026-10-17）
# ============================================================================
# ★ 本次修的 bug（用户实测反馈"js_run 报 Permission denied"✓）
#   旧版第 54 行：set_perm_recursive "$MY_MODDIR" 0 0 0755 0644
#     → 把【整个模块的所有文件】拍成 0644 ✗
#   旧版第 57-58 行只补了两个：
#     chmod 0755 bin/locamcp        ← 主程序
#     chmod 0755 *.sh               ← 脚本
#   → bin/qjs、bin/capture、bin/lssh、bin/pullbackup、bin/<abi>/qjs
#     全部还是 0644 ✗ 于是：
#       js_run  → 直接 exec bin/qjs          → Permission denied ✗
#       capture / lssh / pullbackup          → 脚本调不起来 ✗
#   ★ 这是个老 bug ✗ 但"强制更新"让所有人重装 ✓ 一下把它放大成了事故 ✓
#   修法：凡是可执行的，一个都不放过 ✓ 装完当场验证 ✓
# ============================================================================

SKIPUNZIP=0
MY_UI() { command -v ui_print >/dev/null 2>&1 && ui_print "$1" || printf '%s\n' "$1"; }
MY_ABORT() {
  if command -v abort >/dev/null 2>&1; then abort "$1"; fi
  MY_UI "安装失败：$1"; exit 1
}

[ "${BOOTMODE:-false}" = "true" ] || MY_ABORT "请在 Magisk/KernelSU/APatch 中安装"
[ -n "$MODPATH" ] || MY_ABORT "缺少 MODPATH"
case "$MODPATH" in /data/adb/*) ;; *) MY_ABORT "异常模块目录：$MODPATH";; esac

MY_MODDIR="$MODPATH"
. "$MY_MODDIR/common.sh"

MY_API="${API:-$(getprop ro.build.version.sdk)}"
case "$MY_API" in ''|*[!0-9]*) MY_ABORT "无法识别 API Level";; esac

MY_ARCH="${ARCH:-$(uname -m)}"
case "$MY_ARCH" in
  arm64|arm64-v8a|aarch64) ABI="arm64-v8a" ;;
  arm|armeabi-v7a|armv7l)  ABI="armeabi-v7a" ;;
  x64|x86_64|amd64)        ABI="x86_64" ;;
  *) MY_ABORT "不支持的架构：$MY_ARCH" ;;
esac

SRC="$MY_MODDIR/bin/$ABI"
[ -s "$SRC/locamcp" ] || MY_ABORT "安装包缺少 $ABI/locamcp"

mkdir -p "$MY_MODDIR/bin" "$INTERNAL_DIR" "$RUN_DIR" "$LOG_DIR" "$WORK_DIR" 2>/dev/null
cp -f "$SRC/locamcp" "$MY_MODDIR/bin/locamcp.new" && \
chmod 0755 "$MY_MODDIR/bin/locamcp.new" && \
chown 0:0 "$MY_MODDIR/bin/locamcp.new" 2>/dev/null || MY_ABORT "复制主程序失败"
mv -f "$MY_MODDIR/bin/locamcp.new" "$MY_MODDIR/bin/locamcp"
if [ -f "$MY_MODDIR/assets/bin/7zz" ]; then
  mkdir -p "$INTERNAL_DIR/bin"
  cp -f "$MY_MODDIR/assets/bin/7zz" "$INTERNAL_DIR/bin/7zz" && chmod 0755 "$INTERNAL_DIR/bin/7zz"
fi

# 生成默认配置（仅当不存在）
if [ ! -f "$ENV_FILE" ]; then
  printf 'PORT=%s\n' "$DEFAULT_PORT" > "$ENV_FILE"
  chmod 0600 "$ENV_FILE"
fi

# 清理其它架构目录（本架构的 qjs 留着 ✓ js_run 要用）
for d in arm64-v8a armeabi-v7a x86_64; do
  [ "$d" = "$ABI" ] || rm -rf "$MY_MODDIR/bin/$d"
done

if command -v set_perm_recursive >/dev/null 2>&1; then
  set_perm_recursive "$MY_MODDIR" 0 0 0755 0644
fi

# ---------------------------------------------------------------------------
# ★★ 关键修复：把【所有】该可执行的文件补回执行位 ★★
#   set_perm_recursive 把一切拍成 0644 ✗ 这里一个不漏地补回来 ✓
# ---------------------------------------------------------------------------
FIXED=0
for f in \
  "$MY_MODDIR/bin/locamcp" \
  "$MY_MODDIR/bin/qjs" \
  "$MY_MODDIR/bin/capture" \
  "$MY_MODDIR/bin/lssh" \
  "$MY_MODDIR/bin/pullbackup" \
  "$MY_MODDIR/bin"/*/locamcp \
  "$MY_MODDIR/bin"/*/qjs \
  "$MY_MODDIR"/*.sh \
  "$MY_MODDIR/assets/bin/7zz" \
  "$INTERNAL_DIR/bin/"* ; do
  [ -f "$f" ] || continue
  cur=$(ls -l "$f" 2>/dev/null | cut -c1-10)
  case "$cur" in
    -rwx*) : ;;
    *) chmod 0755 "$f" 2>/dev/null && FIXED=$((FIXED+1)) ;;
  esac
done
# 配置/清单：不可执行，也别给组/其他人写
chmod 0644 "$MY_MODDIR/module.prop" 2>/dev/null || true
chmod 0644 "$MY_MODDIR/seal.list" "$MY_MODDIR/seal.txt" 2>/dev/null || true
chmod 0600 "$ENV_FILE" 2>/dev/null || true
chmod 0700 "$INTERNAL_DIR" "$RUN_DIR" "$LOG_DIR" 2>/dev/null || true

# ---------------------------------------------------------------------------
# ★ 装完当场验证（别让用户自己摸索 ✗ 装完就知道能不能用 ✓）
# ---------------------------------------------------------------------------
BAD=""
chk() {
  [ -e "$1" ] || return 0
  if [ -x "$1" ]; then
    MY_UI "- $2：可执行 ✓"
  else
    MY_UI "- $2：缺执行位 ✗"
    BAD="$BAD $2"
  fi
}
chk "$MY_MODDIR/bin/locamcp"    "主程序 locamcp"
chk "$MY_MODDIR/bin/qjs"        "内置 qjs（js_run 用）"
chk "$MY_MODDIR/bin/capture"    "抓包工具 capture"
chk "$MY_MODDIR/bin/lssh"       "远程 shell lssh"
chk "$MY_MODDIR/bin/pullbackup" "备份工具 pullbackup"

# qjs 真跑一下才算数（有执行位 ≠ 架构对 ✓）
if [ -x "$MY_MODDIR/bin/qjs" ]; then
  if "$MY_MODDIR/bin/qjs" -e 'console.log(1+1)' 2>/dev/null | grep -q 2; then
    MY_UI "- qjs 试跑：通过 ✓"
  else
    MY_UI "- qjs 试跑：失败 ✗（架构不匹配或文件损坏，请反馈）"
    BAD="$BAD qjs-run"
  fi
fi

MY_UI "************************************"
MY_UI "  LOCAmcp 我的手机管家  v@VERSION@"
MY_UI "  作者 QQ：<YOUR_QQ>"
MY_UI "************************************"
MY_UI "- 架构：$ABI"
[ "$FIXED" -gt 0 ] && MY_UI "- 权限修复：补了 $FIXED 个执行位 ✓"
[ -n "$BAD" ] && MY_UI "★ 有问题：$BAD（重启后跑 selfcheck.sh 看详情）"
MY_UI "- 服务监听：127.0.0.1（已加固，不再对局域网开放 ✓）"

# 刷入时立刻安装客户端（模块默认不带 APK ✓ 有就装 ✓ 没有就跳过 ✓）
APK="$MY_MODDIR/app/LOCAmcp.apk"
if [ -f "$APK" ] && command -v pm >/dev/null 2>&1; then
  cp -f "$APK" /data/local/tmp/LOCAmcp_client.apk 2>/dev/null
  chmod 644 /data/local/tmp/LOCAmcp_client.apk 2>/dev/null
  R=$(pm install -r -t /data/local/tmp/LOCAmcp_client.apk 2>&1)
  echo "$(date) 刷入时安装: $R" >> "$INTERNAL_DIR/client.log" 2>/dev/null
  case "$R" in
    *Success*) MY_UI "- 客户端 App：已安装，可直接打开使用" ;;
    *UPDATE_INCOMPATIBLE*) MY_UI "- 客户端 App：签名不同，请先卸载旧版再重刷" ;;
    *) MY_UI "- 客户端 App：已内置，开机会自动安装（若没装请重启一次）" ;;
  esac
else
  MY_UI "- 客户端 App：包内未带（按作者要求 ✓ 买家自行安装）"
fi

MY_UI "- 安装完成，重启后功能最完整"
MY_UI "- 想自检：操作菜单选 check，或跑 /data/adb/modules/locamcp.android/selfcheck.sh"
exit 0
