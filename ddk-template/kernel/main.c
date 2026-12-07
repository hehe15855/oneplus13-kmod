// SPDX-License-Identifier: GPL-2.0-only
/* 最小验证模块 v0.1-min：只打印一行，立即返回。 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>

#define DRV "mymod"

static int __init mymod_init(void)
{
    pr_info(DRV ": MINIMAL init reached\n");
    return 0;
}

static void __exit mymod_exit(void)
{
    pr_info(DRV ": MINIMAL exit\n");
}

module_init(mymod_init);
module_exit(mymod_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("minimal load test");
MODULE_VERSION("0.1-min");
