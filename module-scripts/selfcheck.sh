#!/system/bin/sh
# ============================================================================
# selfcheck.sh —— LOCAmcp 模块自检 / 自愈（2026-10-17）
# ------------------------------------------------------------
# 用法（在手机上，root shell 里跑）：
#   /data/adb/modules/locamcp.android/selfcheck.sh          只检查
#   /data/adb/modules/locamcp.android/selfcheck.sh --fix    检查 + 自动修
#
# 它查的就是这次出事的那些点 ✗✓
#   ① 权限：bin/qjs、capture、lssh、pullbackup 有没有执行位
#      （旧 customize.sh 的 set_perm_recursive 0644 把它们全废了 ✓）
#   ② qjs 能不能真的跑起来（有执行位 ≠ 架构对 ✓）
#   ③ 服务是不是只在 127.0.0.1 监听（旧版默认 0.0.0.0 + 无 Token ✗✓）
#   ④ 有没有重复的 locamcp 进程（会抢同一个端口 ✓）
#   ⑤ seal.txt 和 module.prop 的版本是否一致（不一致 = 一律拒绝服务 ✓）
#   ⑥ seal.list 里的文件哈希是否还对得上（改过脚本就会红 ✓）
#   ⑦ config.env / 内部目录的权限（0600 / 0700 ✓）
# ============================================================================

MODDIR="${0%/*}"
[ -d "$MODDIR" ] || MODDIR="/data/adb/modules/locamcp.android"
MY_MODDIR="$MODDIR"
. "$MODDIR/common.sh" 2>/dev/null

FIX=0
[ "$1" = "--fix" ] && FIX=1

FAIL=0; WARN=0; OKN=0
ok()   { printf '  [OK]   %s\n' "$*"; OKN=$((OKN+1)); }
warn() { printf '  [WARN] %s\n' "$*"; WARN=$((WARN+1)); }
bad()  { printf '  [FAIL] %s\n' "$*"; FAIL=$((FAIL+1)); }
sec()  { printf '\n== %s ==\n' "$*"; }

# 有 sha256sum 吗（toybox / busybox 都有 ✓）
SHACMD=""
if command -v sha256sum >/dev/null 2>&1; then SHACMD="sha256sum"
elif command -v busybox >/dev/null 2>&1 && busybox sha256sum --help >/dev/null 2>&1; then SHACMD="busybox sha256sum"
fi

printf 'LOCAmcp 自检  %s  模块目录=%s\n' "$(date '+%F %T')" "$MY_MODDIR"
[ "$FIX" = "1" ] && printf '模式：检查 + 自动修复\n'

# ---------------------------------------------------------------- 1. 版本一致性
sec "1. 版本 / 身份"
VER=""; VC=""
[ -f "$MY_MODDIR/module.prop" ] && {
  VER="$(sed -n 's/^version=//p' "$MY_MODDIR/module.prop" | head -n1)"
  VC="$(sed -n 's/^versionCode=//p' "$MY_MODDIR/module.prop" | head -n1)"
}
[ -n "$VER" ] && ok "module.prop 版本 $VER ($VC)" || bad "读不到 module.prop 的 version"

SVER=""; SVC=""
if [ -f "$MY_MODDIR/seal.txt" ]; then
  SVER="$(sed -n 's/^version=//p' "$MY_MODDIR/seal.txt" | head -n1)"
  SVC="$(sed -n 's/^versionCode=//p' "$MY_MODDIR/seal.txt" | head -n1)"
  if [ -z "$SVER" ]; then
    bad "seal.txt 里没有 version ✗ 模块会拒绝启动"
  elif [ "$SVER" = "$VER" ] && [ "$SVC" = "$VC" ]; then
    ok "seal.txt 与 module.prop 一致（$SVER / $SVC）"
  else
    bad "seal.txt=$SVER/$SVC  但 module.prop=$VER/$VC ✗ 这就是「被改过」报错的来源 ✓ 会被拒绝服务"
  fi
else
  bad "缺 seal.txt ✗ 模块一定拒绝启动"
fi
IDN="$(sed -n 's/^id=//p' "$MY_MODDIR/module.prop" 2>/dev/null | head -n1)"
[ "$IDN" = "$MODULE_ID" ] && ok "模块 id 正确（$IDN）" || warn "模块 id 是「$IDN」，预期 $MODULE_ID（换皮检测会用）"

# ---------------------------------------------------------------- 2. 文件清单
sec "2. 封印清单（seal.list 逐文件哈希）"
if [ ! -f "$MY_MODDIR/seal.list" ]; then
  bad "缺 seal.list ✗ 模块一定拒绝启动"
elif [ -z "$SHACMD" ]; then
  warn "没有 sha256sum，跳过逐文件校验"
else
  nok=0; nbad=0; nmiss=0
  while read -r line; do
    case "$line" in ''|'#'*) continue;; esac
    want="${line%% *}"
    rel="${line#* }"
    # 去掉路径前后多余空格
    rel="$(printf '%s' "$rel" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    f="$MY_MODDIR/$rel"
    if [ ! -f "$f" ]; then nmiss=$((nmiss+1)); continue; fi
    got="$($SHACMD "$f" 2>/dev/null | cut -d' ' -f1)"
    if [ "$got" = "$want" ]; then nok=$((nok+1)); else nbad=$((nbad+1)); printf '        被改过：%s\n' "$rel"; fi
  done < "$MY_MODDIR/seal.list"
  [ "$nbad" -eq 0 ] && ok "清单内文件全部一致（$nok 个，缺失 $nmiss 个不算篡改 ✓）" \
                     || bad "$nbad 个文件被改过 ✗（缺失 $nmiss 个，缺文件不算篡改 ✓）"
fi

# 二进制尾巴上的封印魔数
sec "3. 二进制封印（末尾 56 字节）"
for f in "$MY_MODDIR/bin/locamcp" "$MY_MODDIR/bin/qjs"; do
  [ -f "$f" ] || continue
  tail16="$(tail -c 16 "$f" 2>/dev/null | head -c 15)"
  if [ "$(printf '%s' "$tail16")" = "LOCAMCP-SEAL-v1" ]; then
    ok "$(basename "$f") 带封印块"
  else
    case "$(basename "$f")" in
      qjs) warn "qjs 没有封印块（正常 ✓ 它本来就不在封印范围里）";;
      *)   bad "$(basename "$f") 没有封印块 ✗ 模块会拒绝启动";;
    esac
  fi
done

# ---------------------------------------------------------------- 4. 权限
sec "4. 可执行权限（这次事故的根因）"
BADFILES=""
for f in \
  "$MY_MODDIR/bin/locamcp" \
  "$MY_MODDIR/bin/qjs" \
  "$MY_MODDIR/bin/capture" \
  "$MY_MODDIR/bin/lssh" \
  "$MY_MODDIR/bin/pullbackup" \
  "$MY_MODDIR/bin"/*/locamcp \
  "$MY_MODDIR/bin"/*/qjs \
  "$MY_MODDIR"/*.sh \
  "$MY_MODDIR/assets/bin/7zz" ; do
  [ -f "$f" ] || continue
  if [ -x "$f" ]; then :; else BADFILES="$BADFILES $f"; fi
done
if [ -z "$BADFILES" ]; then
  ok "所有该可执行的文件都有执行位"
elif [ "$FIX" = "1" ]; then
  n="$(mp_fix_perms 2>/dev/null)"
  ok "--fix 已补执行位（修了 ${n:-?} 个）✓"
else
  bad "缺执行位：$BADFILES ✗（跑 selfcheck.sh --fix 或重装/重启即可）"
fi

# qjs 真跑一次
if [ -x "$MY_MODDIR/bin/qjs" ]; then
  if "$MY_MODDIR/bin/qjs" -e 'console.log(1+1)' 2>/dev/null | grep -q 2; then
    ok "qjs 试跑通过（js_run 应该正常 ✓）"
  else
    bad "qjs 跑不起来 ✗（架构不对 / 文件损坏）→ js_run 一定失败"
  fi
fi

# ---------------------------------------------------------------- 5. 进程/监听
sec "5. 服务进程与监听"
cnt="$(mp_pid_count)"
case "$cnt" in
  0) warn "没有 locamcp 在跑（服务没起来 ✗ 看 logs/locamcp.log）";;
  1) ok "1 个 locamcp 进程在跑 ✓";;
  *) if [ "$FIX" = "1" ]; then
       mp_stop >/dev/null 2>&1; sleep 1; mp_start >/dev/null 2>&1
       ok "--fix 已重启服务（原 $cnt 个进程）"
     else
       bad "$cnt 个 locamcp 进程在跑 ✗ 会抢同一个端口（跑 --fix 修）"
     fi;;
esac

PORT="$(mp_port)"
HEXP="$(printf '%04X' "$PORT" 2>/dev/null)"
if [ -n "$HEXP" ]; then
  LINES="$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v p=":$HEXP" '$2 ~ p"$" {print $2}')"
  if [ -z "$LINES" ]; then
    warn "端口 $PORT 上没看到监听（服务没起来？）"
  else
    HOSTV="$(mp_host)"
    if printf '%s\n' "$LINES" | grep -q '^00000000:'; then
      bad "监听在 0.0.0.0:$PORT ✗ 局域网内任何人都能调这套 root 工具（跑 --fix 或重启服务）"
    elif printf '%s\n' "$LINES" | grep -q '^0100007F:'; then
      if [ "$HOSTV" = "127.0.0.1" ]; then ok "只监听 127.0.0.1:$PORT ✓（已加固）"
      else warn "只监听 127.0.0.1，但 config.env 里写了 LAN=1（可能刚改过还没重启）"; fi
    else
      warn "监听地址不是 127.0.0.1 也不是 0.0.0.0：$LINES（检查 HOST= 配置）"
    fi
  fi
fi

# ---------------------------------------------------------------- 6. 鉴权 / 权限
sec "6. 鉴权与文件权限"
if [ -n "$(mp_token)" ]; then
  ok "已启用 Bearer Token（App 必须带 Authorization: Bearer <TOKEN>）"
else
  warn "没启用 Token ✗ 同一手机上的任意 App 都能连本机端口（想开会话看文末说明）"
fi
if [ -f "$ENV_FILE" ]; then
  pm="$(ls -l "$ENV_FILE" 2>/dev/null | cut -c1-10)"
  case "$pm" in
    -rw-------) ok "config.env 权限 0600 ✓";;
    *) if [ "$FIX" = "1" ]; then chmod 0600 "$ENV_FILE"; ok "--fix 已把 config.env 改成 0600 ✓"
       else warn "config.env 权限是 $pm ✗ 建议 0600（--fix 可修）"; fi;;
  esac
fi
dm="$(ls -ld "$INTERNAL_DIR" 2>/dev/null | cut -c1-10)"
case "$dm" in
  drwx------) ok "内部目录权限 0700 ✓";;
  *) if [ "$FIX" = "1" ]; then chmod 0700 "$INTERNAL_DIR"; ok "--fix 已把内部目录改成 0700 ✓"
     else warn "内部目录权限是 $dm ✗ 建议 0700"; fi;;
esac

# ---------------------------------------------------------------- 7. 日志体积
sec "7. 日志体积"
if [ -d "$LOG_DIR" ]; then
  sz=$(du -sk "$LOG_DIR" 2>/dev/null | awk '{print $1}')
  case "$sz" in ''|*[!0-9]*) sz=0;; esac
  if [ "$sz" -gt 20480 ]; then
    if [ "$FIX" = "1" ]; then mp_rotate_logs >/dev/null 2>&1; ok "--fix 已轮转日志（原 ${sz}KB）"
    else warn "日志目录 ${sz}KB 偏大 ✗ 建议 --fix 轮转"; fi
  else
    ok "日志目录 ${sz}KB ✓"
  fi
fi

# ---------------------------------------------------------------- 汇总
printf '\n──────── 汇总 ────────\n'
printf '  通过 %d  警告 %d  失败 %d\n' "$OKN" "$WARN" "$FAIL"
if [ "$FAIL" -eq 0 ] && [ "$WARN" -eq 0 ]; then
  printf '  ✅ 一切正常\n'
elif [ "$FAIL" -eq 0 ]; then
  printf '  ⚠ 能跑，但有 %d 项建议处理（加 --fix 自动修大部分）\n' "$WARN"
else
  printf '  ❌ 有 %d 项必须修（加 --fix 试自动修，修不好把这段输出发给作者）\n' "$FAIL"
fi

if [ -z "$(mp_token)" ]; then
  printf '\n想启用 Token（可选 ✓ 但 App 必须支持填 header ✗ 否则全部请求会被拒）：\n'
  printf '  1) echo "TOKEN_ENFORCE=1" >> %s\n' "$ENV_FILE"
  printf '  2) 重启服务：sh %s/action.sh restart\n' "$MY_MODDIR"
  printf '  3) 在 App 的 MCP 配置里把 Token 填成 %s 里新生成的 TOKEN 值\n' "$ENV_FILE"
fi

[ "$FAIL" -eq 0 ] && exit 0 || exit 1
