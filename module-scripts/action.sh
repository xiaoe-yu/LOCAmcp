#!/system/bin/sh
# LOCAmcp - 模块操作菜单
# 用法：start / stop / restart / status / port / host / check / fix / info
MODDIR=${0%/*}
MY_MODDIR="$MODDIR"
. "$MY_MODDIR/common.sh"

case "${1:-info}" in
  start)    mp_start ;;
  stop)     mp_stop ;;
  restart)  mp_stop; mp_start ;;
  toolchain)   # ★ 新手用：一行看懂工具链状态（缺就装）✓
    if [ "${2:-}" = "install" ]; then
      mp_print "开始装工具链（也可以直接对 AI 说「装工具链」✓）"
      echo "{\"stage\":\"手动触发\",\"pct\":0,\"msg\":\"请在 App 里对 AI 说：装工具链\"}" > /data/adb/locamcp-mcp/toolchain_init.progress
      mp_print "提示：MCP 里调 toolchain_init 更省事 ✓（会自动下载+校验+解包）"
    else
      if [ -f /data/adb/locamcp-mcp/toolchain.status.json ]; then
        cat /data/adb/locamcp-mcp/toolchain.status.json
      else
        mp_print "还没有状态记录：说明工具链还没装 → 对 AI 说「装工具链」✓"
      fi
      mp_print ""
      mp_print "自检（有没有装好）："
      for b in java javac aapt2 apktool jadx dx; do
        if [ -x /data/data/com.termux/files/usr/bin/$b ]; then mp_print "  ✓ $b"; else mp_print "  ✗ $b 没装"; fi
      done
    fi
    ;;
  status)
    if mp_running; then
      mp_print "服务状态：运行中 (PID=$(sed -n '1p' "$PID_FILE"))"
    else
      mp_print "服务状态：未运行"
    fi ;;
  port)     mp_print "PORT=$(mp_port)" ;;
  check)    sh "$MY_MODDIR/selfcheck.sh" ;;
  fix)      sh "$MY_MODDIR/selfcheck.sh" --fix ;;
  host)     mp_print "HOST=$(mp_host)（默认 127.0.0.1 ✓ 要放开就在 config.env 写 LAN=1）" ;;
  install)
    APK="$MY_MODDIR/app/LOCAmcp.apk"
    if [ -f "$APK" ]; then
      cp -f "$APK" /data/local/tmp/LOCAmcp_client.apk
      R=$(pm install -r -t /data/local/tmp/LOCAmcp_client.apk 2>&1)
      mp_print "客户端安装结果：$R"
    else
      mp_print "模块内没有内置客户端 APK"
    fi ;;
  info)
    mp_write_addr >/dev/null 2>&1 || true
    mp_print "LOCAmcp @VERSION@  作者QQ：<YOUR_QQ>"
    mp_print "Root 框架：$(mp_framework)"
    mp_print "Android：$(getprop ro.build.version.release) (API $(getprop ro.build.version.sdk))"
    if mp_running; then mp_print "服务状态：运行中 (PID=$(sed -n '1p' "$PID_FILE"))"
    else mp_print "服务状态：未运行"; fi
    mp_print "端口：$(mp_port)"
    mp_print "工作目录：$WORK_DIR"
    if [ -r "$ADDR_FILE" ]; then cat "$ADDR_FILE"; fi
    ;;
  *) mp_print "用法：$0 start|stop|restart|status|port|host|check|fix|info|install" ;;
esac
exit 0
