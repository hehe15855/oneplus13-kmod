#!/bin/sh
# 出包前符号自检：.ko 里每个未定义符号都必须在内核里真实存在。
#
# 为什么需要：build-ddk 用 KBUILD_MODPOST_WARN=1 绕过 GKI 未导出符号，
# 那个开关把「真的缺符号」也降级成警告，于是 .ko 照样编出来，
# 直到 insmod 才报 ENOENT。v7.14 就是这样栽的（ih_proccreate_handler
# 只声明没实现）：编过、链过、装上直接失败。
#
# 基线：symvers/kallsyms.device.txt（设备 /proc/kallsyms 的符号名）。
# 设备换内核或大版本升级后要重新导一次。
set -e
KO=${1:?用法: verify-symbols.sh path/to/mymod.ko}
BASE=$(dirname "$0")/../symvers/kallsyms.device.txt

[ -f "$KO" ]   || { echo "找不到 $KO"; exit 2; }
[ -f "$BASE" ] || { echo "找不到符号基线 $BASE"; exit 2; }

SELF=$(mktemp)
readelf -sW "$KO" 2>/dev/null | awk '$7!="UND" && $8!="" {print $8}' | sort -u > "$SELF"

MISSING=""
COUNT=0
for sym in $(readelf -sW "$KO" 2>/dev/null | awk '$7=="UND" && $8!="" {print $8}' | sort -u); do
    COUNT=$((COUNT + 1))
    grep -qxF "$sym" "$SELF" && continue
    grep -qxF "$sym" "$BASE" && continue
    MISSING="$MISSING $sym"
done
rm -f "$SELF"

if [ -n "$MISSING" ]; then
    echo "符号自检失败：$COUNT 个未定义符号里有缺失" >&2
    for s in $MISSING; do echo "  缺: $s" >&2; done
    echo "" >&2
    echo "这些符号内核里没有，insmod 会报 ENOENT。" >&2
    echo "常见原因：写了调用没实现函数、符号名拼错、或内核没导出。" >&2
    exit 1
fi
echo "符号自检通过（$COUNT 个未定义符号全部在内核中存在）"
