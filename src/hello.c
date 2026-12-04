// 极简探测模块：init 只返回 0，exit 空，不打印任何东西
// 目的：排除 printk / 日志路径，只验证模块格式本身能否进内核
#include <linux/module.h>

static int __init hello_init(void)
{
    return 0;
}

static void __exit hello_exit(void)
{
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("empty probe module");