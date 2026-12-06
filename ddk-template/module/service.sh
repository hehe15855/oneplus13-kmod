#!/system/bin/sh
# 开机/安装后加载。先原生 insmod，失败再落 ksud insmod（ksud 会补 vermagic）。
PATH=/data/adb/ksu/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/mymod.ko"

[ -f "$KO" ] || exit 0
lsmod | grep -q '^mymod ' && exit 0

if ! insmod "$KO"; then
    ksud insmod "$KO"
fi
