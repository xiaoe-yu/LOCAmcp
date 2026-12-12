#!/system/bin/sh
# ============================================================================
# locamcp watchdog —— 服务守护（安全加固版 2026-10-17）
# ------------------------------------------------------------
# 旧版的问题 ✗（三个都修了 ✓）
# ① MODDIR 写死成 /data/adb/modules/locamcp.android ✗
#    换个安装路径 / 模块 id 变了 → 直接失效 ✓ 现在从 $0 推导 ✓
# ② 没有单实例保护 ✗ service.sh 和它可能同时拉起服务 → 两个进程抢一个端口 ✓
#    现在：watchdog 自己有锁 ✓ 拉起服务走 common.sh 的 mp_start（里面也有锁 ✓）
# ③ 从来不管权限 ✗
#    一旦 bin/ 工具被拍成 0644（重装就会 ✓）→ 服务起来了但 js_run/capture 全废 ✓
#    现在：每 30 秒兜一次权限 ✓ 用户不用重装就能自愈 ✓
# 另外：尊重 disable / remove 文件 ✓ 模块停用了就别再拉起来 ✓
# ============================================================================

MODDIR="${0%/*}"
[ -d "$MODDIR" ] || MODDIR="/data/adb/modules/locamcp.android"
MY_MODDIR="$MODDIR"
. "$MY_MODDIR/common.sh"

LOGDIR="$LOG_DIR"
LOG="$LOGDIR/watchdog.log"
mkdir -p "$LOGDIR" 2>/dev/null

# ---- 单实例锁 ----
WD_LOCK="$RUN_DIR/.watchdog.lock"
mkdir -p "$RUN_DIR" 2>/dev/null
if ! mkdir "$WD_LOCK" 2>/dev/null; then
    old="$(sed -n '1p' "$WD_LOCK/pid" 2>/dev/null)"
    if [ -n "$old" ] && [ -d "/proc/$old" ]; then
        echo "$(date '+%m-%d %H:%M:%S') 已有 watchdog 在跑(pid=$old) → 本实例退出" >> "$LOG"
        exit 0
    fi
    rm -rf "$WD_LOCK" 2>/dev/null
    mkdir "$WD_LOCK" 2>/dev/null || exit 0
fi
printf '%s' "$$" > "$WD_LOCK/pid" 2>/dev/null
trap 'rm -rf "$WD_LOCK" 2>/dev/null' EXIT INT TERM HUP

echo "$(date '+%m-%d %H:%M:%S') watchdog 启动 (pid=$$, moddir=$MODDIR)" >> "$LOG"

CRASH_WIN=60
CRASH_MAX=5
BACKOFF=30
crashes=0
win_start=$(date +%s)
tick=0

while :; do
    sleep 5
    tick=$((tick+1))

    # 模块被停用/卸载 → 干净退出 ✓（别一直拉一个不该跑的服务 ✗）
    if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
        echo "$(date '+%m-%d %H:%M:%S') 检测到 disable/remove → watchdog 退出" >> "$LOG"
        break
    fi

    # 每 30 秒兜一次权限（事故根因：重装后 bin/ 变 0644 ✓）
    if [ $((tick % 6)) -eq 0 ]; then
        f="$(mp_fix_perms 2>/dev/null)"
        case "$f" in
            ''|0) : ;;
            *) echo "$(date '+%m-%d %H:%M:%S') 权限自愈：修了 $f 个文件" >> "$LOG" ;;
        esac
    fi

    if ! ( . "$MODDIR/common.sh" 2>/dev/null; mp_running ); then
        echo "$(date '+%m-%d %H:%M:%S') 服务不在 → 拉起" >> "$LOG"
        (
            . "$MODDIR/common.sh" 2>/dev/null
            mp_start
        ) >> "$LOG" 2>&1
        sleep 2
        if ( . "$MODDIR/common.sh" 2>/dev/null; mp_running ); then
            echo "$(date '+%m-%d %H:%M:%S') 拉起成功 (pid=$(sed -n '1p' "$PID_FILE" 2>/dev/null))" >> "$LOG"
        else
            echo "$(date '+%m-%d %H:%M:%S') 拉起失败 ✗（跑 selfcheck.sh 看诊断）" >> "$LOG"
        fi

        # 崩溃频率控制 ✓
        now=$(date +%s)
        if [ $((now - win_start)) -gt $CRASH_WIN ]; then
            win_start=$now
            crashes=0
        fi
        crashes=$((crashes + 1))
        if [ "$crashes" -ge "$CRASH_MAX" ]; then
            echo "$(date '+%m-%d %H:%M:%S') ${CRASH_WIN}秒内崩了 ${crashes} 次 → 退避 ${BACKOFF} 秒（防疯狂重启 ✓）" >> "$LOG"
            sleep "$BACKOFF"
            crashes=0
            win_start=$(date +%s)
        fi
    fi

    # 日志轮转：超 2MB 保留最后 500KB ✓
    if [ -f "$LOG" ]; then
        sz=$(wc -c < "$LOG" 2>/dev/null || echo 0)
        case "$sz" in ''|*[!0-9]*) sz=0;; esac
        if [ "$sz" -gt 2097152 ]; then
            tail -c 512000 "$LOG" > "$LOG.tmp" 2>/dev/null && mv -f "$LOG.tmp" "$LOG" 2>/dev/null
        fi
    fi
done

exit 0
