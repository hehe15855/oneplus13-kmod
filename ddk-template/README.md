# DDK 模块模板

从 `aerath-stuff/fgetpriority` 的构建体系抄来的骨架：**同样的 DDK 容器、同样的 strip、同样的安装脚本**，逻辑留空给你填。

为什么不用 `kmod-ci/` 那套：那套是自己 clone 内核树 + 编 vmlinux + 手工对齐 vermagic，六次重启没进去；这套用的是 Android 官方 DDK 镜像，产物结构跟能加载的模块一致。

## 目录

```
ddk-template/
├── kernel/
│   ├── main.c        ← 你要写的地方
│   ├── Kconfig
│   └── Makefile.ddk  ← 构建入口，改 MODULE_NAME 这里
├── module/
│   ├── module.prop   ← 模块 id / 名字 / 版本
│   ├── service.sh    ← 开机加载，先 insmod 后落 ksud
│   └── uninstall.sh
└── .github/workflows/build.yaml  ← DDK 容器矩阵构建
```

## 三个地方要改名

把 `mymod` 换成你要的名字，三处都要改：

1. `kernel/Makefile.ddk` 的 `MODULE_NAME`
2. `module/module.prop` 的 `id` 和 `name`
3. `module/service.sh` 里的 `KO=` 路径和 `lsmod | grep`

**名字别重复**：`ksud insmod` 遇到同名模块会报 EEXIST（`os error 17`）。

## 怎么编

本机编不了（内存不够，`available` 只有 2.4G）。两条路：

**走 CI**：推到 GitHub，`build.yaml` 会用 `ghcr.io/ylarod/ddk:android15-6.6` 容器编，出来 `mymod.ko`。

**本地有 Docker** 的话直接：

```bash
docker run --rm -v $PWD:/w -w /w/kernel ghcr.io/ylarod/ddk:android15-6.6 \
  sh -c 'KDIR=$KERNEL_SRC make -f Makefile.ddk modules && llvm-strip -d mymod.ko'
```

## 怎么装

编出来的 `.ko` 放进 `module/ko/mymod.ko`，整个 `module/` 目录打成 zip，`id` 要和 `module.prop` 一致，然后 SukiSU 里安装。

手动加载调试更快：

```bash
psh 'cp mymod.ko /data/local/tmp/ && ksud insmod /data/local/tmp/mymod.ko'
psh 'lsmod | grep mymod'
psh 'rmmod mymod'
```

## 三条硬规矩（踩过的）

1. **`llvm-strip -d` 不能省** —— 不去调试段，产物多 8 个 `.debug_*`，跟能加载的模块结构不一致。
2. **模块名要唯一** —— `ksud insmod` 撞名直接 EEXIST，看起来像格式错误。
3. **原子上下文不能睡** —— kprobe 的 `pre_handler`、`seq_file` 的 show 回调里，别用 `mutex_lock`、别 `kmalloc(GFP_KERNEL)`，用栈上 buffer（≤128B）。

## 跟老流程的差异（记着，别回去踩）

| | 老流程 `kmod-ci/` | 这套 DDK |
|---|---|---|
| 内核树 | 自己 clone 再改 SUBLEVEL | 容器里预置 |
| 符号表 | 自己编 vmlinux + 设备 symvers | DDK 自带 |
| 后处理 | 无 | `llvm-strip -d` |
| 结果 | 六次重启没进去 | 待验证 |

## 已知没验证的

这套模板还没真正编过一版。第一步应该是：**什么都不改，先编一次空壳，能进再说**。
进去了再往 `main.c` 里加东西，加一处验一处。