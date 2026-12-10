# 出包前符号自检

## 为什么

build-ddk 流水线用 `KBUILD_MODPOST_WARN=1` 绕过 GKI 未导出符号（`filp_open`
那批）。这个开关同时把「真的缺符号」也降级成警告 —— .ko 照样能编出来，
直到 `insmod` 才报 `ENOENT`。

v7.14 就是这样栽的：加了 `IH_THUNK_SWALLOW(proccreate, 9)`，汇编里
`bl ih_proccreate_handler`，但那个函数没写。编译过、链接过、装上失败。

## 怎么用

出包前必跑：

```sh
sh scripts/verify-symbols.sh /tmp/out/mymod.ko
```

退出码 0 = 通过；1 = 有缺失（会列出来）；2 = 文件或基线缺失。

## 基线从哪来

`symvers/kallsyms.device.txt` = 设备 `/proc/kallsyms` 的符号名集合，
由 psh 导出：

```sh
psh 'cat /proc/kallsyms' | awk '{print $3}' | grep -v '^$' | sort -u \
  > symvers/kallsyms.device.txt
```

约 13 万行、2MB，不进仓库（太大），换内核或大版本升级后重导一次。

## 它查什么

`.ko` 里每个 `UND` 符号，逐个在基线里查。模块自己提供的符号
（`init_module` / `cleanup_module` / `__this_module` / 内部函数）先排除。

**注意**：设备 `/proc/kallsyms` 会被 SUSFS 删行（实测 3192 行），
但删的是读取输出，符号本身还在，导出的基线够用。
