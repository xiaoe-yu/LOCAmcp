#!/system/bin/sh
# LOCAmcp - 开机自启（安全加固版 2026-10-17）
# ============================================================================
# 相对旧版改了 3 处 ✗✓
# ① ★ 开机第一件事修权限 ✓
#    旧 customize.sh 把整个模块拍成 0644 ✗ 只补了 locamcp 和 *.sh ✗
#    → bin/qjs、capture、lssh、pullbackup 全废 ✓（js_run 报 Permission denied ✓）
#    → 这里开机兜一遍 ✓ 已经装坏的人升级后一重启就好 ✓
# ② watchdog 用 pid 文件判断，不再用 pgrep -f ✗
#    旧版 pgrep -f "watchdog.sh" 会误匹配别的模块的同名脚本 ✓ 也会匹配自己 ✓
#    → 结果可能起两个 watchdog、或者误以为已经在跑而不起 ✓
# ③ ★ 修掉 "exit 0 位置写错" 的 bug ✓
#    旧版第 56 行就 exit 0 了 ✗ 后面的「挂 mitm CA」「清全局代理」永远不执行 ✗✓
#    → 现在挪到最末尾 ✓ 这两个动作终于真的会跑 ✓
# ============================================================================

MODDIR=${0%/*}
MY_MODDIR="$MODDIR"
. "$MY_MODDIR/common.sh"

[ -e "$MODDIR/disable" ] && exit 0
[ -e "$MODDIR/remove" ] && exit 0

mkdir -p "$LOG_DIR" 2>/dev/null

# ---------- ① 权限自愈（这次事故的直接修复）----------
FIXED="$(mp_fix_perms 2>/dev/null)"
case "$FIXED" in
  ''|0) : ;;
  *) printf '%s 开机权限自愈：修了 %s 个文件（旧版装的 0644）\n' "$(date '+%F %T')" "$FIXED" >> "$LOG_DIR/boot.log" 2>/dev/null ;;
esac

# ---------- 自动安装 / 更新客户端 APK（模块已不带 APK ✓ 保留仅为老包兼容）----------
mp_install_client() {
    APK="$MY_MODDIR/app/LOCAmcp.apk"
    VERFILE="$MY_MODDIR/app/ver"
    LOGF="$INTERNAL_DIR/client.log"
    [ -f "$APK" ] || return 0
    mkdir -p "$INTERNAL_DIR" 2>/dev/null

    i=0
    while [ $i -lt 45 ]; do
        if pm path android >/dev/null 2>&1; then break; fi
        sleep 2
        i=$((i+1))
    done
    if ! pm path android >/dev/null 2>&1; then
        echo "$(date) 包管理服务未就绪，跳过客户端安装" >> "$LOGF"
        return 0
    fi

    MYVER=$(cat "$VERFILE" 2>/dev/null)
    [ -n "$MYVER" ] || MYVER=0
    CUR=$(dumpsys package shop.LOCAmcp.xyz 2>/dev/null | grep -m1 'versionCode=' | sed 's/.*versionCode=\([0-9]*\).*/\1/')
    [ -n "$CUR" ] || CUR=0
    if [ "$CUR" -lt "$MYVER" ]; then
        cp -f "$APK" /data/local/tmp/LOCAmcp_client.apk 2>/dev/null
        chmod 644 /data/local/tmp/LOCAmcp_client.apk 2>/dev/null
        k=0
        while [ $k -lt 3 ]; do
            R=$(pm install -r -t /data/local/tmp/LOCAmcp_client.apk 2>&1)
            echo "$(date) 安装客户端(原=$CUR 新=$MYVER): $R" >> "$LOGF"
            echo "$R" | grep -q Success && break
            sleep 5
            k=$((k+1))
        done
    fi
}
mp_install_client

# ---------- ② watchdog：用 pid 文件判断，起一个就够 ----------
WD_PID_FILE="$RUN_DIR/watchdog.pid"
wd_alive=0
if [ -r "$WD_PID_FILE" ]; then
    w=$(sed -n '1p' "$WD_PID_FILE" 2>/dev/null)
    if [ -n "$w" ] && [ -d "/proc/$w" ]; then
        if tr '\0' ' ' < "/proc/$w/cmdline" 2>/dev/null | grep -q "watchdog.sh"; then
            wd_alive=1
        fi
    fi
fi
if [ "$wd_alive" != "1" ]; then
    rm -f "$WD_PID_FILE" 2>/dev/null
    setsid /system/bin/sh "$MY_MODDIR/watchdog.sh" >> "$LOG_DIR/watchdog.log" 2>&1 &
    echo $! > "$WD_PID_FILE" 2>/dev/null
    sleep 1
fi

# ---------- 起服务（锁在 mp_start 里 ✓ 和 watchdog 撞车也不会起两个）----------
mp_start >> "$LOG_DIR/boot.log" 2>&1 &

# ---------- ③ 下面这两步以前永远不执行 ✗ 现在挪到 exit 之前了 ✓ ----------
# 挂载抓包 CA 到系统信任区（幂等 ✓ 失败不影响开机 ✓）
[ -f "$INTERNAL_DIR/mitm/mount-ca.sh" ] && sh "$INTERNAL_DIR/mitm/mount-ca.sh" >/dev/null 2>&1

# 保险：开机自动清掉全局代理设置（防任何残留把手机搞断网 ✓）
settings put global http_proxy :0 2>/dev/null

exit 0
