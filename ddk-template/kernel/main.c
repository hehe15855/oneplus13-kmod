// SPDX-License-Identifier: GPL-2.0-only
/*
 * 最小可加载模块骨架 —— 构建体系照抄 fgetpriority，逻辑留空。
 *
 * 现在这个模块能进内核，但不做任何事。要加功能就写在 mymod_init 里，
 * 或者照 kmod-ci/src/probe.c.draft 那样注册 kprobe/kretprobe/tracepoint。
 *
 * 三条踩过的坑：
 *   1. 别在这里 printk 打印敏感路径 —— dmesg 会留下证据
 *   2. init 里失败要倒序回滚，别留半注册状态
 *   3. 原子上下文（kprobe pre_handler / seq_file show）不能睡眠、不能 kmalloc(GFP_KERNEL)
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

#if !defined(__aarch64__)
#error "ARM64 only"
#endif

static int __init mymod_init(void)
{
    /* TODO: 你的代码 */
    return 0;
}

static void __exit mymod_exit(void)
{
    /* TODO: 与 init 相反的顺序回滚 */
}

module_init(mymod_init);
module_exit(mymod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("skeleton module built with Android DDK");
MODULE_VERSION("0.1");
