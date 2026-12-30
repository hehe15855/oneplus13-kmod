#!/bin/sh
# precheck.sh — 推送前自检：找「被引用但没声明」的全局符号
#
# 起因：v2.5 把 on_adb 提到文件前面时，连带的 static atomic64_t n_adb 丢了，
# 本地没发现，推到 CI 才报 use of undeclared identifier。
# 做法很笨但有效：把「被 & 取址的名字」和「所有 static 行里出现的名字」各列一遍，取差集。
#
# 用法：sh precheck.sh [main.c]
set -u
F=${1:-/root/workspace/kmod-ci/ddk-template/kernel/main.c}
[ -f "$F" ] || { echo "no such file: $F"; exit 2; }

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

# 1) 被 & 取址的符号
grep -oE '&[a-z_][a-z0-9_]*' "$F" | sed 's/^&//' | sort -u > "$T/refs"

# 2) 声明来源：
#    a. 每一行 static 声明里出现的所有标识符（这样 a, b, c 同一行也能全覆盖）
#    b. module_param / module_param_named 的参数名
#    c. #define 的宏名
#    d. DEFINE_PER_CPU(type, name) 的 name
{
  grep -E '^static ' "$F" | grep -oE '[a-z_][a-z0-9_]*'
  grep -oE '^static .*' "$F" | grep -oE '[a-z_][a-z0-9_]*'
  grep -oE 'module_param(_named)?\([a-z_][a-z0-9_]*' "$F" | sed -E 's/.*\(//'
  grep -oE '^#define +[a-z_][a-z0-9_]*' "$F" | sed -E 's/^#define +//'
  grep -oE 'DEFINE_PER_CPU\([^)]*\)' "$F" | grep -oE '[a-z_][a-z0-9_]*'
  grep -oE '^(void|int|long|unsigned) [*]*[a-z_][a-z0-9_]*' "$F" | grep -oE '[a-z_][a-z0-9_]*$' 
} | sort -u > "$T/decls"

# 3) 差集：只看内核里常见的全局前缀，避免把结构体成员、局部变量当误报
comm -23 "$T/refs" "$T/decls" | grep -E '^(n_|on_|kp_|span_|my_|ih_|self_|mymod_)' > "$T/miss" || true

if [ -s "$T/miss" ]; then
  echo "FAIL: 以下符号被引用但没有声明"
  sed 's/^/  - /' "$T/miss"
  exit 1
fi

echo "OK: 引用与声明一致"
exit 0
