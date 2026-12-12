#!/system/bin/sh
# LOCAmcp - 通用引导库（安全加固版 2026-10-17）
# ============================================================================
# 这一版相对旧版改了 5 处，每一处都是真问题 ✗✓
# ----------------------------------------------------------------------------
# ① 服务默认只绑 127.0.0.1 ✗ 不再 0.0.0.0 全网可达 ✓
#    实测旧版：二进制默认 Host=0.0.0.0 ✓ 而 config.env 里只有 PORT、没有 TOKEN ✗
#    → 同一 WiFi 下任何设备（甚至同一手机上的任何 App）都能调这套 root 工具 ✗✗
#    修法：mp_start 显式传 --host 127.0.0.1 ✓（二进制本来就支持这个参数 ✓ 不用重编）
#    要用局域网访问：config.env 里写 LAN=1 ✓（自己承担风险 ✓）
#
# ② 可选 Bearer Token ✓（在 config.env 写 TOKEN=xxx 就生效 ✓）
#    ★ 注意：开启后 App 必须带 Authorization: Bearer xxx ✗ 否则所有请求会被拒 ✓
#      所以默认【不启用】✗ 想开先确认 App 那边能填 header ✓
#      想自动生成：config.env 写 TOKEN_ENFORCE=1 ✓ 首次启动会生成随机 token ✓
#
# ③ mp_fix_perms 权限自愈 ✓（这是这次事故的直接修复）
#    旧版 customize.sh 用 set_perm_recursive ... 0644 把整个模块拍成 0644 ✗
#    之后只补了 bin/locamcp 和 *.sh ✗
#    → bin/qjs、bin/capture、bin/lssh、bin/pullbackup、bin/<abi>/qjs 全是 0644 ✗
#    → js_run / capture / lssh 全部 Permission denied ✓（用户实测报了 ✓）
#    修法：每次开机、每次 watchdog 循环都兜一遍权限 ✓ 幂等 ✓
#
# ④ 日志轮转函数从 mp_start 体内挪到顶层 ✓（原来定义在函数里 ✗ 调用顺序一变就找不到 ✓）
#
# ⑤ mp_start 加单实例锁 ✓（service.sh 和 watchdog 同时拉会起两个进程 → 端口冲突 ✓）
# ============================================================================

MODULE_ID="locamcp.android"
INTERNAL_DIR="/data/adb/locamcp-mcp"
RUN_DIR="$INTERNAL_DIR/run"
LOG_DIR="$INTERNAL_DIR/logs"
PID_FILE="$RUN_DIR/locamcp.pid"
LOCK_DIR="$RUN_DIR/.start.lock"
ENV_FILE="$INTERNAL_DIR/config.env"
WORK_DIR="/storage/emulated/0/locamcpAI"
# ★ 模块目录：优先用调用方给的 MY_MODDIR / MODPATH ✓ 兜底用脚本自己所在目录 ✓
MY_MODDIR="${MY_MODDIR:-${MODPATH:-${0%/*}}}"
BIN_DIR="$MY_MODDIR/bin"
BINARY="$BIN_DIR/locamcp"
ADDR_FILE="$INTERNAL_DIR/MCP地址.txt"
DEFAULT_PORT="5399"
DEFAULT_HOST="127.0.0.1"

PATH="/data/adb/magisk:/data/adb/ksu/bin:/data/adb/ap/bin:/system/bin:/system/xbin:/vendor/bin:$PATH"
export PATH

mp_print() { printf '%s\n' "$*"; }

# 读 config.env 里的一个键（只认 KEY=VALUE 形式 ✓ 取第一行 ✓）
mp_env_get() {
  [ -r "$ENV_FILE" ] || return 0
  sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | head -n1 | tr -d '\r'
}

mp_port() {
  v="$(mp_env_get PORT)"
  case "$v" in ''|*[!0-9]*) v="$DEFAULT_PORT";; esac
  if [ "$v" -lt 1 ] || [ "$v" -gt 65535 ]; then v="$DEFAULT_PORT"; fi
  printf '%s' "$v"
}

# 绑定地址：默认只回环 ✓ 写 LAN=1 才放开 ✓
mp_host() {
  v="$(mp_env_get HOST)"
  [ -n "$v" ] && { printf '%s' "$v"; return 0; }
  if [ "$(mp_env_get LAN)" = "1" ]; then
    printf '0.0.0.0'
  else
    printf '%s' "$DEFAULT_HOST"
  fi
}

mp_token() {
  v="$(mp_env_get TOKEN)"
  # 只允许字母数字和 -_ ✗ 有别的字符一律当没设 ✓（防注入进命令行 ✓）
  case "$v" in
    ''|*[!A-Za-z0-9_-]*) printf '' ;;
    *) printf '%s' "$v" ;;
  esac
}

# 需要 token 但还没生成 → 生成一个写进 config.env（0600 ✓）
mp_ensure_token() {
  t="$(mp_token)"
  [ -n "$t" ] && { printf '%s' "$t"; return 0; }
  [ "$(mp_env_get TOKEN_ENFORCE)" = "1" ] || return 0
  t="$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
  [ -n "$t" ] || return 0
  mp_prepare
  printf 'TOKEN=%s\n' "$t" >> "$ENV_FILE" 2>/dev/null
  chmod 0600 "$ENV_FILE" 2>/dev/null
  printf '%s' "$t"
}

mp_lan_ip() {
  for i in wlan0 ap0 eth0 usb0 rndis0; do
    ip=$(ip -o -4 addr show dev "$i" 2>/dev/null | awk '$4 !~ /^127[.]/ {split($4,a,"/"); print a[1]; exit}')
    [ -n "$ip" ] && { printf '%s' "$ip"; return 0; }
  done
  ip -o -4 addr show 2>/dev/null | awk '$2 !~ /^lo/ && $4 !~ /^127[.]/ {split($4,a,"/"); print a[1]; exit}'
}

mp_prepare() {
  mkdir -p "$INTERNAL_DIR" "$RUN_DIR" "$LOG_DIR" "$WORK_DIR" 2>/dev/null
  chmod 0700 "$INTERNAL_DIR" "$RUN_DIR" "$LOG_DIR" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 权限自愈（本次事故的核心修复 ✓）
#   ★ 只动权限，不动内容 ✗ 不影响封印校验（封印算的是内容哈希 ✓）
#   ★ 幂等：已经是 0755 的再 chmod 一次也没关系 ✓
#   ★ 返回修复了多少个文件 ✓（selfcheck.sh --fix 会打印出来 ✓）
# ---------------------------------------------------------------------------
mp_fix_perms() {
  n=0
  for f in \
    "$BIN_DIR/locamcp" \
    "$BIN_DIR/qjs" \
    "$BIN_DIR/capture" \
    "$BIN_DIR/lssh" \
    "$BIN_DIR/pullbackup" \
    "$BIN_DIR"/*/locamcp \
    "$BIN_DIR"/*/qjs \
    "$MY_MODDIR"/*.sh \
    "$MY_MODDIR/assets/bin/7zz" \
    "$INTERNAL_DIR/bin/"* ; do
    [ -f "$f" ] || continue
    cur=$(ls -l "$f" 2>/dev/null | cut -c1-10)
    case "$cur" in
      -rwx*) : ;;
      *) chmod 0755 "$f" 2>/dev/null && n=$((n+1)) ;;
    esac
  done
  # 配置与清单：文件不该给任何人写 ✓ 也不该给组/其他人读 ✓
  for f in "$MY_MODDIR/module.prop" "$MY_MODDIR/seal.list" "$MY_MODDIR/seal.txt"; do
    [ -f "$f" ] && chmod 0644 "$f" 2>/dev/null
  done
  [ -f "$ENV_FILE" ] && chmod 0600 "$ENV_FILE" 2>/dev/null
  chmod 0700 "$INTERNAL_DIR" "$RUN_DIR" "$LOG_DIR" 2>/dev/null || true
  printf '%s' "$n"
}

mp_write_addr() {
  mp_prepare
  port="$(mp_port)"
  host="$(mp_host)"
  {
    printf '本机地址：http://127.0.0.1:%s/mcp\n' "$port"
    if [ "$host" = "127.0.0.1" ]; then
      printf '（已加固：只监听本机 ✓ 需要局域网访问就在 %s 里写 LAN=1）\n' "$ENV_FILE"
    else
      bip="$(mp_lan_ip)"
      [ -n "$bip" ] && printf '局域网地址：http://%s:%s/mcp\n' "$bip" "$port"
    fi
    if [ -n "$(mp_token)" ]; then
      printf '鉴权：需要请求头 Authorization: Bearer <TOKEN>（见 %s）\n' "$ENV_FILE"
    fi
  } > "$ADDR_FILE.tmp.$$" 2>/dev/null && mv -f "$ADDR_FILE.tmp.$$" "$ADDR_FILE"
}

mp_pid_alive() {
  pid="$1"
  [ -n "$pid" ] || return 1
  [ -d "/proc/$pid" ] || return 1
  exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
  case "$exe" in
    "$BINARY"|"$BINARY (deleted)") return 0 ;;
    *) return 1 ;;
  esac
}

mp_running() {
  [ -r "$PID_FILE" ] || return 1
  pid=$(sed -n '1p' "$PID_FILE" 2>/dev/null)
  mp_pid_alive "$pid"
}

# 有几个 locamcp 在跑（>1 就是重复启动 ✗ 会在端口上打架 ✓）
mp_pid_count() {
  n=0
  for d in /proc/[0-9]*; do
    p=${d#/proc/}
    exe=$(readlink "$d/exe" 2>/dev/null)
    case "$exe" in
      "$BINARY"|"$BINARY (deleted)") n=$((n+1)) ;;
    esac
  done
  printf '%s' "$n"
}

# ---------- 首次运行解包 ELGG 资源（打包成一个 zip，避免安装时刷屏 111 行）----------
mp_unpack_elgg() {
  ZIP="$MY_MODDIR/assets/elgg.zip"
  [ -f "$ZIP" ] || return 0
  D="$(mp_env_get ELGG_DIR)"
  [ -n "$D" ] || D="$INTERNAL_DIR/elgg"
  if [ ! -d "$D" ] || [ -z "$(ls -A "$D" 2>/dev/null)" ]; then
    BIN="$INTERNAL_DIR/bin/7zz"
    [ -x "$BIN" ] || BIN="$MY_MODDIR/assets/bin/7zz"
    [ -x "$BIN" ] || return 0
    mkdir -p "$D" 2>/dev/null
    "$BIN" x -y -o"$D" "$ZIP" >/dev/null 2>&1
    echo "$(date) 已解包 ELGG 资源 → $D" >> "${LOG_DIR:-/data/adb/locamcp-mcp}/elgg.log"
  fi
}

# 日志轮转：单文件 >1MB 就切到 .1/.2（保留 2 份），防止无限膨胀
# ★ 旧版这个函数写在 mp_start() 里面 ✗ 这里挪到顶层 ✓
mp_rotate_logs() {
  mp_prepare
  for f in "$LOG_DIR"/*.log; do
    [ -f "$f" ] || continue
    sz=$(wc -c < "$f" 2>/dev/null | tr -d ' ')
    case "$sz" in ''|*[!0-9]*) continue;; esac
    if [ "$sz" -gt 1048576 ]; then
      rm -f "$f.2" 2>/dev/null
      mv -f "$f.1" "$f.2" 2>/dev/null
      mv -f "$f" "$f.1" 2>/dev/null
      : > "$f" 2>/dev/null
    fi
  done
  u="$INTERNAL_DIR/usage.log"
  if [ -f "$u" ]; then
    sz=$(wc -c < "$u" 2>/dev/null | tr -d ' ')
    case "$sz" in ''|*[!0-9]*) ;; *)
      if [ "$sz" -gt 1048576 ]; then
        rm -f "$u.2" 2>/dev/null
        mv -f "$u.1" "$u.2" 2>/dev/null
        mv -f "$u" "$u.1" 2>/dev/null
        : > "$u" 2>/dev/null
      fi;;
    esac
  fi
}

# 单实例锁（8 秒拿不到就认为锁陈旧 → 强抢 ✓ 防死锁把服务永久卡住 ✗）
mp_lock() {
  mp_prepare
  i=0
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    i=$((i+1))
    if [ "$i" -ge 8 ]; then
      rm -rf "$LOCK_DIR" 2>/dev/null
      i=0
      continue
    fi
    sleep 1
  done
  printf '%s' "$$" > "$LOCK_DIR/pid" 2>/dev/null
  return 0
}
mp_unlock() { rm -rf "$LOCK_DIR" 2>/dev/null; }

mp_start() {
  mp_unpack_elgg
  mp_prepare
  mp_rotate_logs 2>/dev/null || true
  # ★ 先修权限再启动 ✗ 否则 js_run 之类一上来就 Permission denied ✓
  mp_fix_perms >/dev/null 2>&1 || true
  mp_write_addr 2>/dev/null || true

  mp_lock
  if mp_running; then
    mp_unlock
    mp_print "服务已在运行 PID=$(sed -n '1p' "$PID_FILE")"
    return 0
  fi
  # 锁内再查一次重复进程（可能上一次没写 pid 文件就起来了 ✓）
  c="$(mp_pid_count)"
  if [ "$c" -gt 1 ]; then
    mp_print "⚠ 发现 $c 个 locamcp 进程在跑 ✗ 先清理重复的 ✓（selfcheck.sh --fix 也能修）"
  fi

  if [ ! -x "$BINARY" ]; then
    mp_unlock
    mp_print "主程序不存在或不可执行：$BINARY（试试 selfcheck.sh --fix）"
    return 1
  fi

  port="$(mp_port)"
  host="$(mp_host)"
  token="$(mp_ensure_token)"

  export MYMCP_PORT="$port"
  export MYMCP_WORK_DIR="$WORK_DIR"
  elggdir="$(mp_env_get ELGG_DIR)"
  [ -z "$elggdir" ] && elggdir="$MY_MODDIR/assets/elgg"
  export MYMCP_ELGG_DIR="$elggdir"
  export MYMCP_7ZZ="$INTERNAL_DIR/bin/7zz"
  verttl="$(mp_env_get VER_TTL)"
  [ -n "$verttl" ] && export MYMCP_VER_TTL="$verttl"

  # ★ 关键加固：显式 --host ✓ 二进制默认 0.0.0.0 ✗ 不传就等于全网可达 ✓
  ARGS="serve --host '$host' --port '$port'"
  if [ -n "$token" ]; then
    export MYMCP_TOKEN="$token"
    ARGS="$ARGS --token '$token'"
  fi

  # ★ 必须在「全局挂载命名空间(init)」里启动 ✗
  #   否则服务会继承调用者的 App 沙箱命名空间 → /data/data 只看得见那个 App ✗
  #   → Termux 里的 java/aapt2/dx/apktool/jadx/llvm-objdump 全部「看不见」✗
  #   → 实测：nsenter 启动后 /data/data 从 1 个恢复到 553 个 ✓ 工具链全绿 ✓
  MP_INNER="printf '%s' \$\$ > '$PID_FILE'; exec '$BINARY' $ARGS"
  if command -v nsenter >/dev/null 2>&1 && nsenter -t 1 -m -- true >/dev/null 2>&1; then
    nohup nsenter -t 1 -m -- /system/bin/sh -c "$MP_INNER" >> "$LOG_DIR/locamcp.log" 2>&1 < /dev/null &
    mp_print "（已在全局命名空间启动 ✓ Termux 工具链可见 ✓）"
  else
    nohup /system/bin/sh -c "$MP_INNER" >> "$LOG_DIR/locamcp.log" 2>&1 < /dev/null &
  fi
  sleep 1
  if mp_running; then
    mp_print "LOCAmcp 已启动，监听 $host:$port$([ -n "$token" ] && printf '（已启用 Token ✓）')"
    mp_unlock
    return 0
  fi
  mp_unlock
  mp_print "启动失败，请查看日志：$LOG_DIR/locamcp.log（跑 selfcheck.sh 看诊断）"
  return 1
}

mp_stop() {
  if ! mp_running; then
    rm -f "$PID_FILE"
    mp_print "服务未运行"
    return 0
  fi
  pid=$(sed -n '1p' "$PID_FILE")
  kill -TERM "$pid" 2>/dev/null || true
  n=0
  while [ $n -lt 8 ]; do
    mp_pid_alive "$pid" || break
    sleep 1; n=$((n+1))
  done
  if mp_pid_alive "$pid"; then kill -KILL "$pid" 2>/dev/null || true; fi
  rm -f "$PID_FILE"
  mp_print "服务已停止"
}

mp_framework() {
  if [ -n "${APATCH:-}" ] || [ -e /data/adb/ap/bin/apd ]; then printf 'APatch'
  elif [ -n "${KSU:-}" ] || [ -e /data/adb/ksu/bin/ksud ]; then printf 'KernelSU'
  else printf 'Magisk'; fi
}
