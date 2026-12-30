#!/system/bin/sh
# 安装期脚本：只做检查、权限与标记，不碰内核
# 照着 susfs_guard_lkm 的 customize.sh 写：安装环境可能读不到目标内核的 release，
# 所以 KMI/加载决策一律留给 load.sh（开机时环境才是真实的）。

[ "$KSU" = true ] || abort "- KernelSU-compatible manager required."
[ "$ARCH" = arm64 ] || abort "- arm64 only."

MODID=mymod
INSTALLED=/data/adb/modules/$MODID

# 权限：目录 0755，ko 0644，脚本 0755
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/mymod.ko" 0 0 0644
for s in load.sh post-fs-data.sh uninstall.sh; do
  [ -f "$MODPATH/$s" ] && set_perm "$MODPATH/$s" 0 0 0755
done

# 跳过挂载：这个模块不向 system/vendor 塞文件，只是开机 insmod 一个 .ko
touch "$MODPATH/skip_mount"

# 升级时保留上一版的 load.log，便于对照
if [ -f "$INSTALLED/load.log" ]; then
  cp -f "$INSTALLED/load.log" "$MODPATH/load.prev.log" 2>/dev/null
fi

# 升级时保留用户改过的 config。
#
# 覆盖安装会把模块目录整体替换，config 也跟着变成包里的出厂默认值 ——
# 2026-12-15 实测：user 开过 on_shadow=1，刷 7.55 后变回 0，面板上显示关闭。
# 新版本要新增的键由 load.sh 的 ensure_key 补（缺则追加，不覆盖已有值），
# 所以这里直接整份保留旧文件最省事，也不会把老键丢掉。
if [ -f "$INSTALLED/config" ]; then
  cp -f "$INSTALLED/config" "$MODPATH/config" 2>/dev/null \
    && ui_print "- 已保留上一版的 config（用户设置不重置）"
fi

# 崩溃或异常写入可能把 config 写坏（例如 allow_uid=fs19）：
# 值不合法才回退默认，合法值（包括用户开关）原样保留。
fix_cfg() {
  key="$1"; def="$2"; pat="$3"
  v=$(grep "^$key=" "$MODPATH/config" 2>/dev/null | tail -1 | cut -d= -f2)
  if ! echo "$v" | grep -Eq "$pat"; then
    sed -i "/^$key=/d" "$MODPATH/config" 2>/dev/null
    echo "$key=$def" >> "$MODPATH/config"
  fi
}
if [ -f "$MODPATH/config" ]; then
  fix_cfg on_tcp 1 '^[01]$'
  fix_cfg on_adb 1 '^[01]$'
  fix_cfg on_status 1 '^[01]$'
  fix_cfg on_maps 1 '^[01]$'
  fix_cfg on_kill 1 '^[01]$'
  fix_cfg on_attr 1 '^[01]$'
  fix_cfg on_connect 1 '^[01]$'
  fix_cfg on_comm_hide 1 '^[01]$'
  fix_cfg on_wchan_hide 1 '^[01]$'
  fix_cfg on_stat_state 1 '^[01]$'
  fix_cfg on_open_trace 0 '^[01]$'
  fix_cfg on_hide_proc 0 '^[01]$'
  fix_cfg on_hidepro 0 '^[01]$'
  fix_cfg on_shadow 0 '^[01]$'
  fix_cfg on_ihook 0 '^[01]$'
  fix_cfg on_syshide 1 '^[01]$'
  fix_cfg log_hits 0 '^[01]$'
  fix_cfg on_log 0 '^[01]$'
  fix_cfg uid_min 2000 '^[0-9]+$'
  fix_cfg protect_pid 0 '^[0-9]+$'
  fix_cfg allow_uid 10376,10474 '^[0-9]+(,[0-9]+)*$'
  fix_cfg protect_comm fs19 '^[A-Za-z0-9_.-]+$'
  fix_cfg hide_ports 27042,27043,38888 '^[0-9]+(,[0-9]+)*$'
  chmod 600 "$MODPATH/config" 2>/dev/null
fi

# 不再强制重置 on_shadow / on_ihook：
# v7.58 曾因影子页未验证把这两个开关归零，但 v7.61+ 已恢复影子页开关，
# 保留旧 config 后又被归零会导致用户刷包后开关莫名关闭。

ui_print "- $MODID (arm64)"
ui_print "- 11 kprobes, on_shadow/on_ihook 按 config 保留"
ui_print "- 与 SUSFS 2.4 的 38 个 hook 槽位零交集"
ui_print "- 重启后由 post-fs-data.sh 加载；也可手动 sh $INSTALLED/load.sh"
ui_print "- 注意：加载成功后 /sys/module/mymod 会被主动隐藏，属正常"
