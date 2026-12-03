// 最小内核模块：只打印，不碰任何内核结构
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/utsrelease.h>

static int __init hello_init(void) {
    pr_info("hello: loaded, kernel %s\n", UTS_RELEASE);
    return 0;
}

static void __exit hello_exit(void) {
    pr_info("hello: unloaded\n");
}

module_init(hello_init);
module_exit(hello_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("minimal test module");
MODULE_VERSION("1.0");
