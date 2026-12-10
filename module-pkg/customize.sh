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

ui_print "- $MODID (arm64)"
ui_print "- 11 kprobes, on_ihook=0"
ui_print "- 与 SUSFS 2.4 的 38 个 hook 槽位零交集"
ui_print "- 重启后由 post-fs-data.sh 加载；也可手动 sh $INSTALLED/load.sh"
ui_print "- 注意：加载成功后 /sys/module/mymod 会被主动隐藏，属正常"
