# 内核模块 CI 编译

用 GitHub Actions 编译 Android 内核模块，绕开本机内存不足。

## 目标设备

```
机型   一加 13（PJZ110）
内核   6.6.89-android15-8-gf4dc45704e54-abogki446052083-4k
芯片   SM8750（骁龙 8 Elite）
系统   ColorOS 16.0.3.501
```

## 原理

源码是公开的，CI 直接从 GitHub 拉，**不需要上传**：

```
Google GKI      github.com/aosp-mirror/kernel_common  (android15-6.6)
一加厂商源码     github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8750
```

本仓库只放：驱动源码（几 KB）+ 内核配置（200 KB）+ workflow。

## 用法

1. 推到 GitHub（公开或私有都行）
2. Actions 页面点 `Build Kernel Module` → `Run workflow`
3. 等 15-25 分钟
4. 下载 artifact `hello-ko`，里面是 `hello.ko`

## 手机上加载

```bash
# 推到手机
psh 'cp /sdcard/hello.ko /data/local/tmp/ && chmod 644 /data/local/tmp/hello.ko'

# 加载（ksud 走 kallsyms，绕过 CRC 检查）
psh 'ksud insmod /data/local/tmp/hello.ko'

# 验证
psh 'lsmod | grep hello'
psh 'dmesg | tail -5'

# 卸载
psh 'ksud kmod unload hello'
```

**不设自启、不放进 /data/adb/modules** —— 出问题重启即恢复。

## 可能遇到的问题

| 现象 | 原因 | 解法 |
|---|---|---|
| `invalid module format` | clang 版本与内核不一致 | 换 AOSP prebuilt clang（见下） |
| `Unknown symbol` | 内核配置里该符号没导出 | 换用本机 .config（仓库里已带） |
| 编译报错缺头文件 | sparse checkout 漏目录 | 本 workflow 用全量 clone，不会出现 |
| `make prepare` 超时 | runner 太慢 | 调大 timeout 或用更大的 runner |

## 换 AOSP prebuilt clang（备用）

如果系统 clang 编出来的模块加载失败，改用官方工具链：

```yaml
      - name: Get AOSP clang
        run: |
          git clone --depth 1 \
            https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86 \
            aosp-clang
          echo "$PWD/aosp-clang/clang-r510928/bin" >> $GITHUB_PATH
```

内核构建信息里的 clang 是 `Android (11368308) clang 18.0.0`，对应 r510928。
