#!/system/bin/sh
# mymod 加载器。开机或手动执行；幂等。
MODDIR=${0%/*}
[ -f "$MODDIR/disable" ] && exit 0
[ -f "$MODDIR/remove" ] && exit 0
[ "$(getprop persist.sys.safemode)" != 1 ] || exit 0
[ "$(getprop ro.sys.safemode)" != 1 ] || exit 0
umask 077

set_description() {
  prop="$MODDIR/module.prop"
  [ -f "$prop" ] || return 0
  sed -i "s#^description=.*#description=$1#" "$prop" 2>/dev/null
}

# 把需要从 /proc/modules 和 /proc/kallsyms 里抹掉的名字登记进 SUSFS。
#
# 格式必须是 "add <name>"：
#   set a b c   → 覆盖整个名单
#   add/del x   → 增删一个
#   裸写         → 也走覆盖，会把别人挤掉
# 用 >> 追加同样不行：proc 每次 write 收到的是完整缓冲，会被当成覆盖。
#
# 为什么要连 fgetpriority 和 kernelsu 一起藏：
#   实测 App 视角读 /proc/modules 时，只有我们自己的 mymod 是藏的，
#   kernelsu 和 fgetpriority 都露着 —— 那两个名字一亮，root 就暴露了，
#   我们藏得再干净也白搭。
susfs_hide() {
  f=/proc/susfs_hide_modules
  if [ ! -w "$f" ]; then
    echo "susfs: /proc/susfs_hide_modules not writable, skip"
    return 0
  fi

  # mymod 每次都必须 del + add，不能"已在列表就跳过"。
  #
  # 原因：SUSFS 的 /sys/module/<name> 隐藏规则是在 add 那一刻挂上的，
  # 名字已经在列表里时它不会再挂。而模块每次重载 kobject 都是新建对象，
  # 旧规则指向的那个已经释放了 —— 结果就是名字在、规则不在，
  # App 照样能 ls 到 /sys/module/mymod。
  #
  # 实测（2026-12-09）：只 add 不重装时 rules=1 failed=6，App 与 shell
  # 都能看到该目录；del+add 之后 rules=2，App 与 shell 都是
  # "No such file or directory"，root 仍可正常读取。
  echo "del mymod" > "$f" 2>/dev/null
  echo "add mymod" > "$f" 2>/dev/null
  if grep -qw mymod "$f" 2>/dev/null; then
    echo "susfs: mymod registered (sysfs rule reinstalled)"
  else
    echo "susfs: mymod FAILED"
  fi

  # 其他模块只在缺失时补进去，不反复重挂。
  for m in fgetpriority kernelsu; do
    if grep -qw "$m" "$f" 2>/dev/null; then
      echo "susfs: $m already in list"
    else
      echo "add $m" > "$f" 2>/dev/null
      grep -qw "$m" "$f" 2>/dev/null && echo "susfs: $m registered" || echo "susfs: $m FAILED"
    fi
  done
}

exec >"$MODDIR/load.log" 2>&1
echo "mymod loader: $(date)"
BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)

# ── 读配置（由 WebUI 写入；没有就用默认）──────────────────
# 格式：一行一个 key=0/1。缺项走默认，非法值当默认。
CONF="$MODDIR/config"

# ── 配置自愈：新版本加了键，旧 config 里没有，这里补上 ──
#
# 为什么需要：模块升级时会保留用户原来的 config，新版本新增的键就不存在，
# 内核读到的是代码里的默认值。更麻烦的是管理器面板——它的 KEYS 数组按
# 固定键表重写 config，键集合对不上的话，一保存就把这些键丢掉。
#
# 这里只「缺则追加」，不覆盖用户改过的值，重复跑也不会写第二遍。
ensure_key() {
    grep -q "^$1=" "$CONF" 2>/dev/null || echo "$1=$2" >> "$CONF"
}
if [ -f "$CONF" ]; then
    ensure_key on_comm_hide 1
    ensure_key on_wchan_hide 1
    ensure_key on_stat_state 1
    ensure_key on_open_trace 0
    # on_hide_proc 是重写过的 iterate_shared 版：只过滤遍历结果，不碰代码段、
    # 不改内核入口，实测安全。当年 7.12 卡开机的是**老方案** on_hidepro
    # （换 i_fop/i_op），那条现在默认 0、面板也不给开关，代码留着不启用。
    # 这里显式写 0：新装默认**关**，要的人自己在面板上开。
    # 注意 main.c 里 `= true` 只是「config 缺这个键时的兜底」，不是新装默认值 ——
    # 兜底与安装默认值不同是故意的，别为了「三处一致」把它推成 1。
    # 面板 KEYS 曾漏过这个键 —— 一保存就从 config 抹掉、重载后又变回兜底值，
    # 所以代码 / 这里 / 面板键表三处都必须有它。
    ensure_key on_hide_proc 0
    ensure_key on_ihook 0
    ensure_key on_syshide 1
    ensure_key on_log 0
    # 其余键缺了就补出厂值：保留旧 config 时（customize.sh），新增键全靠这里补，
    # 否则升级后新开关根本不存在，代码按默认值走。缺则追加，不覆盖用户改过的值。
    ensure_key on_tcp 1
    ensure_key on_adb 1
    ensure_key on_status 1
    ensure_key on_maps 1
    ensure_key on_kill 1
    ensure_key on_attr 1
    ensure_key on_connect 1
    ensure_key on_hidepro 0
    ensure_key on_shadow 0
    ensure_key log_hits 0
    ensure_key uid_min 2000
    ensure_key allow_uid 10376,10474
    ensure_key protect_comm fs19
    ensure_key hide_ports 27042,27043,38888
    # protect_pid 之前只有 main.c 解析、没有补键：老 config 里没这键也能跑（默认 0），
    # 但和其余 22 个键不对称，面板存过一次之后才出现。补上，让 23 键从第一次加载就齐。
    ensure_key protect_pid 0
    chmod 600 "$CONF" 2>/dev/null
fi
cfgs() {
  # 字符串版：不像 cfg 那样只收数字
  if [ -f "$CONF" ]; then
    v=$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$CONF" 2>/dev/null | tail -1 | cut -d= -f2 | tr -d ' 	')
    [ -n "$v" ] && { echo "$v"; return; }
  fi
  echo "$2"
}

cfg() {
  # $1=key  $2=默认值
  if [ -f "$CONF" ]; then
    v=$(grep -E "^[[:space:]]*$1[[:space:]]*=" "$CONF" 2>/dev/null | tail -1 | cut -d= -f2 | tr -d ' 	
')
    case "$v" in ''|*[!0-9]*) ;; *) echo "$v"; return ;; esac
  fi
  echo "$2"
}

ON_TCP=$(cfg on_tcp 1)
ON_ADB=$(cfg on_adb 1)
ON_STATUS=$(cfg on_status 1)
ON_MAPS=$(cfg on_maps 1)
ON_KILL=$(cfg on_kill 1)
ON_ATTR=$(cfg on_attr 1)
ON_CONNECT=$(cfg on_connect 1)
ON_HIDEPRO=$(cfg on_hidepro 0)
ON_SHADOW=$(cfg on_shadow 0)
ON_LOG=$(cfg log_hits 0)
UID_MIN=$(cfg uid_min 2000)
PROTECT=$(cfgs protect_comm fs19)

# v6.2: 模块不再用 module_param（会触发 sysfs warning 暴露模块名）
# 所有参数由内核模块从 config 文件读，insmod 不传参数。
MODPARAMS=""

# 动态填 protect_pid：frida-server 改名后 pid 每次不同，
# 内核侧用 pid 数字直接比对，不查 pid 表、不拿锁。
# 找不到目标就把 pid 清成 0：模块看到 protect_pid<=0 直接返回，
# 不碰 pt_regs。这样即使上次残留了旧 pid，也绝不会误执行。
FPID=$(pgrep -x "$PROTECT" 2>/dev/null | head -1)
  if [ -f "$CONF" ]; then
  # 只写 protect_pid。探针在 v6.8 已整体移除，config 里不再有 on_getpid_probe，
  # 这里顺手把它清掉，免得旧包升级时残留一行没人读的配置。
  grep -v -e '^protect_pid=' -e '^on_getpid_probe=' "$CONF" > "$CONF.tmp" 2>/dev/null
  echo "protect_pid=${FPID:-0}" >> "$CONF.tmp"
  chmod 0644 "$CONF.tmp" 2>/dev/null
  mv "$CONF.tmp" "$CONF"
fi

# ── 加载器选择 ───────────────────────────────────────────
# 安卓上系统 /system/bin/insmod 会被 SELinux 挡住，报
# "No such file or directory"（其实是 EACCES 伪装成 ENOENT）。
# ksud / magisk 的通道才拿得到真正加载模块的权限。
KSUD=""
for c in /data/adb/ksud /data/adb/ksu/bin/ksud /system/bin/ksud; do
  [ -x "$c" ] && { KSUD="$c"; break; }
done
[ -z "$KSUD" ] && KSUD=$(command -v ksud 2>/dev/null)

do_insmod() {
  if [ -n "$KSUD" ]; then
    "$KSUD" insmod "$1" $2 2>&1
  else
    insmod "$1" $2 2>&1
  fi
}

do_rmmod() {
  # 卸载必须用系统 rmmod（toybox 的软链接），ksud 没有 rmmod 子命令
  # ——实测 ksud rmmod 会报 "unrecognized subcommand 'rmmod'"，
  # 于是旧的 mymod 一直留在内核里，新版本 insmod 就报 EEXIST
  # ("File exists (os error 17)") 而整条加载失败。
  rmmod "$1" 2>&1
}


REL=$(cat /proc/sys/kernel/osrelease 2>/dev/null) || REL="unknown"
WANT=$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | cut -d= -f2)
KO="$MODDIR/mymod.ko"

[ -f "$KO" ] || { echo "mymod.ko missing"; set_description "❌ mymod.ko missing"; exit 1; }

echo "want=$WANT rel=$REL"
# 记一行基线：模块只在「真发生让位」时才打 mymod handover，所以下面只认
# 本次 insmod 之后新增的行，避免把上次加载的历史记录当成这次的。
DMESG_BASE=$(dmesg 2>/dev/null | wc -l)
echo -n "rmmod: "
do_rmmod mymod 2>&1 && { echo "unloaded old instance"; sleep 1; }

KPTR_OLD=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo 2)
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null

INSMOD_OUT=$(do_insmod "$KO" "$MODPARAMS" 2>&1)
RC=$?                 # ← 必须紧跟 insmod 的赋值，任何命令都会覆盖 $?
[ -n "$INSMOD_OUT" ] && echo "$INSMOD_OUT"

# 状态抓进模块自己的目录（不新增 /proc 或 /sys 节点）
STATUS_LOG="$MODDIR/status.log"
{
  echo "=== $(date '+%F %T') ==="
  echo "params: $MODPARAMS"
  echo "insmod_rc: $RC"
  if dmesg 2>/dev/null | grep -aq "mymod status:"; then
    dmesg 2>/dev/null | grep -a "mymod status:" | tail -1
  else
    echo "(dmesg 读不到模块输出：以行为验证为准)"
  fi
} >> "$STATUS_LOG" 2>/dev/null
chmod 600 "$STATUS_LOG" 2>/dev/null
echo "insmod rc=$RC"

# 让位清单：哪些 hook 因为入口已被别的模块占了而没装。
# 模块会在 init 末尾打一行 "mymod handover: kill,tkill"，这里摘出冒号后的部分，
# 面板读这个文件显示。none = 全部装上，unknown = 读不到 dmesg。
HANDOVER_LOG="$MODDIR/handover.log"
# 模块现在只在有让位时才打这一行（none 是常态，不打），所以：
#   抓到 → 写具体名字；抓不到 → 全部装上，写 none。
# 只扫本次加载之后新增的 dmesg 行（DMESG_BASE 之前的是历史记录，不算）。
NEW_LOG=$(dmesg 2>/dev/null | tail -n +$(( ${DMESG_BASE:-0} + 1 )) | grep -a "mymod handover:")
if [ -n "$NEW_LOG" ]; then
  echo "$NEW_LOG" | tail -1 | sed 's/.*mymod handover: *//' > "$HANDOVER_LOG" 2>/dev/null
elif [ -n "$(dmesg 2>/dev/null | head -1)" ]; then
  echo "none" > "$HANDOVER_LOG" 2>/dev/null
else
  echo "unknown" > "$HANDOVER_LOG" 2>/dev/null
fi
chmod 600 "$HANDOVER_LOG" 2>/dev/null

echo "$KPTR_OLD" > /proc/sys/kernel/kptr_restrict 2>/dev/null

if [ $RC -ne 0 ]; then
  # insmod 失败分两种，必须分开处理：
  #
  #   EEXIST（"File exists" / "os error 17"）——旧模块还在跑，覆盖安装
  #     的必经之路。要用新的替换旧的，只能先 rmmod 再 insmod。
  #
  #   其它（符号缺失、vermagic 不符等）——真失败，卸载也没用。
  #     以前一律 rmmod 重试，结果在"模块本来就在跑"之外的情况下也去
  #     卸一次，等于白白走一遍卸载路径。而 rmmod 在 kobject 已摘出
  #     sysfs 时会让 mod_sysfs_teardown 空指针 Oops（ramoops 实录：
  #     rmmod → free_module → mod_sysfs_teardown → sysfs_remove_group →
  #     kernfs_find_and_get_ns，Oops 96000006）。能不去就不去。
  case "$INSMOD_OUT" in
    *"File exists"*|*"os error 17"*|*EEXIST*)
      echo "retry once (module already loaded, reloading)"
      do_rmmod mymod 2>/dev/null
      sleep 1
      echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
      INSMOD_OUT=$(do_insmod "$KO" "$MODPARAMS" 2>&1)
      RC=$?
      [ -n "$INSMOD_OUT" ] && echo "$INSMOD_OUT"
      echo "$KPTR_OLD" > /proc/sys/kernel/kptr_restrict 2>/dev/null
      echo "insmod retry rc=$RC"
      ;;
    *)
      echo "insmod failed, not a reload case, skip rmmod"
      echo "$INSMOD_OUT"
      ;;
  esac
fi

if [ $RC -eq 0 ]; then
  [ -n "$BOOT_ID" ] && printf '%s\n%s\n' "$BOOT_ID" "$WANT" > "$MODDIR/load_state"
  susfs_hide
  set_description "✅ loaded | $WANT | kernel $REL"
else
  set_description "❌ load failed rc=$RC | $WANT | kernel $REL"
fi
exit $RC
