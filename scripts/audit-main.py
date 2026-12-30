#!/usr/bin/env python3
"""mymod 静态审验：括号平衡 / 重复定义 / 声明与定义配对 / config 键三方一致。

不编译也能抓到的错误只有这几类，但都是真会炸的那些（改注释吃括号、
函数写了没声明、面板键表漏一个导致保存时静默删键）。"""
import re, sys, os

ROOT = '/root/workspace/kmod-ci'
MAIN = f'{ROOT}/ddk-template/kernel/main.c'

def strip_code(src):
    """去掉注释与字符串字面量，只留下真正的代码符号。"""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and i + 1 < n and src[i+1] == '*':
            j = src.find('*/', i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == '/' and i + 1 < n and src[i+1] == '/':
            j = src.find('\n', i)
            i = n if j < 0 else j
            continue
        if c in '"\'':
            q = c; i += 1
            while i < n:
                if src[i] == '\\': i += 2; continue
                if src[i] == q: i += 1; break
                i += 1
            out.append('S')
            continue
        out.append(c); i += 1
    return ''.join(out)

def main():
    src = open(MAIN, encoding='utf-8').read()
    code = strip_code(src)
    bad = 0

    print('== 1. 括号平衡（已去注释与字符串）')
    for a, b in [('{','}'), ('(',')'), ('[',']')]:
        ca, cb = code.count(a), code.count(b)
        flag = 'OK' if ca == cb else 'MISMATCH'
        print(f'  {a}{b}: {ca} / {cb}  {flag}')
        if ca != cb: bad += 1

    print('== 2. static 函数重复定义')
    defs = re.findall(r'^static\s+[A-Za-z_][\w\s\*]*?\b(\w+)\s*\([^;{]*\)\s*\{', code, re.M)
    seen = {}
    dup = 0
    for f in defs:
        seen[f] = seen.get(f, 0) + 1
    for f, k in sorted(seen.items()):
        if k > 1:
            print(f'  DUP {f} x{k}'); dup += 1
    print(f'  static 函数定义 {len(defs)} 个，重复 {dup} 个')
    if dup: bad += 1

    print('== 3. 关键函数存在性')
    for need in ['seq_entry','pid_is_target','ih_probe_common','has_proc_sus',
                 'shadow_arm_page','ih_install','ihook_init','ihook_exit','m_status']:
        ok = re.search(r'\b'+need+r'\s*\(', code) is not None
        print(f'  {need:18s} {"found" if ok else "MISSING"}')
        if not ok: bad += 1

    print('== 4. entry_handler 绑定数（应为 7 个 kretprobe）')
    eh = len(re.findall(r'\.entry_handler\s*=\s*seq_entry', code))
    print(f'  .entry_handler = seq_entry : {eh} 处')
    if eh != 7: bad += 1

    print('== 5. config 键三方一致')
    keys_main = set(re.findall(r'strcmp\(k,\s*"(\w+)"\)', src))
    loadsh = open(f'{ROOT}/module-pkg/load.sh', encoding='utf-8').read()
    keys_load = set(re.findall(r'ensure_key\s+(\w+)', loadsh))
    html = open(f'{ROOT}/module-pkg/webroot/index.html', encoding='utf-8').read()
    keys_html = set()
    for var in ('KEYS','NUMKEYS','STRKEYS'):
        mm = re.search(r'var '+var+r' = \[([^\]]+)\]', html, re.S)
        if mm:
            keys_html |= set(re.findall(r'"(\w+)"', mm.group(1)))
    print(f'  main.c {len(keys_main)}  load.sh {len(keys_load)}  index.html KEYS {len(keys_html)}')
    only_main = keys_main - keys_html
    only_html = keys_html - keys_main
    if only_main:
        print('  ⚠ main.c 有、面板 KEYS 没有（保存面板会被删）:', ' '.join(sorted(only_main))); bad += 1
    if only_html:
        print('  ⚠ 面板 KEYS 有、main.c 不认:', ' '.join(sorted(only_html))); bad += 1
    miss_load = keys_main - keys_load
    if miss_load:
        print('  ⚠ main.c 有、load.sh 没 ensure_key:', ' '.join(sorted(miss_load))); bad += 1
    if not (only_main or only_html or miss_load):
        print('  三方一致')

    print()
    print('结论:', 'FAIL' if bad else 'PASS', f'（{bad} 项问题）')
    return 1 if bad else 0

sys.exit(main())