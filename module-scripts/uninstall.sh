#!/system/bin/sh
# ============================================================================
# LOCAmcp 卸载脚本
# ------------------------------------------------------------
# ★★ 2026-10-17 修（用户实测反馈 ✓）：
#   原来这里是 rm -rf /data/adb/locamcp-mcp ✗ 把整个数据目录删掉 ✓
#   而那个目录里装着：
#     license.dat        激活记录 ✓
#     cards.cache.json   卡密缓存 ✓
#     deviceID           设备码 ✓
#     config.env         配置 ✓
#   问题：APatch / Magisk 在【模块升级】时也会跑 uninstall.sh ✗
#   → 每次更新模块都会掉激活 ✗ 用户要重新输卡密 ✓
#   （用户实测：连续两次装新版后 card_status 都是 activated=false ✓）
#
# 现在：只删运行期垃圾 ✗ 保留授权与配置 ✓
#   重装/升级后不用重新激活 ✓
#   真卸载想彻底清干净，用户可以手动删 /data/adb/locamcp-mcp ✓
# ============================================================================

INTERNAL_DIR="/data/adb/locamcp-mcp"

# 安全护栏：路径必须正好是这个，防止变量被污染后误删别的目录
if [ "$INTERNAL_DIR" != "/data/adb/locamcp-mcp" ]; then
    exit 0
fi

# 只清运行期产物（这些重建代价为零）
rm -rf "$INTERNAL_DIR/mitm"        2>/dev/null
rm -f  "$INTERNAL_DIR/client.log"  2>/dev/null
rm -f  "$INTERNAL_DIR/elgg.log"    2>/dev/null
rm -f  "$INTERNAL_DIR/mcp.pid"     2>/dev/null
rm -f  "$INTERNAL_DIR"/*.tmp       2>/dev/null

# ★ 以下【故意保留】✗ 删了用户就得重新激活 ✓
#   license.dat
#   cards.cache.json
#   deviceID
#   config.env
#   MCP地址.txt

echo "$(date) 卸载完成：已保留激活记录与配置 ✓" >> "$INTERNAL_DIR/client.log" 2>/dev/null