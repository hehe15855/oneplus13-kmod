#!/system/bin/sh
# 卸载清理：本模块不往模块目录外写东西，只需清掉运行态文件。
MODDIR=${0%/*}
rm -f "$MODDIR/load_state" 2>/dev/null
rm -f "$MODDIR/load.log" 2>/dev/null
