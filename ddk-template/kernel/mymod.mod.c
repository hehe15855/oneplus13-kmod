#include <linux/module.h>
#define INCLUDE_VERMAGIC
#include <linux/build-salt.h>
#include <linux/elfnote-lto.h>
#include <linux/export-internal.h>
#include <linux/vermagic.h>
#include <linux/compiler.h>

#ifdef CONFIG_UNWINDER_ORC
#include <asm/orc_header.h>
ORC_HEADER;
#endif

BUILD_SALT;
BUILD_LTO_INFO;

MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);

__visible struct module __this_module
__section(".gnu.linkonce.this_module") = {
	.name = KBUILD_MODNAME,
	.init = init_module,
#ifdef CONFIG_MODULE_UNLOAD
	.exit = cleanup_module,
#endif
	.arch = MODULE_ARCH_INIT,
};

#ifdef CONFIG_RETPOLINE
MODULE_INFO(retpoline, "Y");
#endif



static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0x8b618d08, "overflowuid" },
	{ 0xa65c6def, "alt_cb_patch_nops" },
	{ 0xf0fdf6cb, "__stack_chk_fail" },
	{ 0xe1289bdd, "find_get_pid" },
	{ 0x8d522714, "__rcu_read_lock" },
	{ 0x9a82d2d4, "pid_task" },
	{ 0xa916b694, "strnlen" },
	{ 0x349cba85, "strchr" },
	{ 0x98cf60b3, "strlen" },
	{ 0x263c3152, "bcmp" },
	{ 0x2469810f, "__rcu_read_unlock" },
	{ 0xc8ce1450, "put_pid" },
	{ 0xcbd4898c, "fortify_panic" },
	{ 0x34db050b, "_raw_spin_lock_irqsave" },
	{ 0x472cf3b, "register_kprobe" },
	{ 0xd35cce70, "_raw_spin_unlock_irqrestore" },
	{ 0xeb78b1ed, "unregister_kprobe" },
	{ 0x74661383, "kmalloc_caches" },
	{ 0xa8541c9b, "kmalloc_trace" },
	{ 0x37a0cba, "kfree" },
	{ 0xdcb764ad, "memset" },
	{ 0x4e775369, "find_vma" },
	{ 0x92997ed8, "_printk" },
	{ 0x9a85eebb, "__arch_copy_to_user" },
	{ 0x2939a88e, "system_cpucaps" },
	{ 0x4829a47e, "memcpy" },
	{ 0x8c8569cb, "kstrtoint" },
	{ 0xf12a4332, "find_vpid" },
	{ 0xefbeb173, "kernel_read" },
	{ 0x5728d8b8, "filp_close" },
	{ 0xe2d5255a, "strcmp" },
	{ 0x3b6c41ea, "kstrtouint" },
	{ 0x96848186, "scnprintf" },
	{ 0xdd64e639, "strscpy" },
	{ 0x20000329, "simple_strtoul" },
	{ 0xa608af5e, "register_kretprobe" },
	{ 0xa7d60d36, "kobject_del" },
	{ 0x253af43d, "delayed_work_timer_fn" },
	{ 0x79cf5987, "init_timer_key" },
	{ 0x2d3385d3, "system_wq" },
	{ 0xbf57e89e, "queue_delayed_work_on" },
	{ 0x28d608ae, "kobject_add" },
	{ 0xf8beca97, "cancel_delayed_work_sync" },
	{ 0x2eefea83, "__tracepoint_mmap_lock_start_locking" },
	{ 0x3355da1c, "down_read" },
	{ 0x710039b1, "__tracepoint_mmap_lock_acquire_returned" },
	{ 0x2ae025cb, "__tracepoint_mmap_lock_released" },
	{ 0x6b50e951, "up_read" },
	{ 0xa269a4fe, "__mmap_lock_do_trace_start_locking" },
	{ 0x29dfc0f2, "__mmap_lock_do_trace_acquire_returned" },
	{ 0x52a9c24e, "__mmap_lock_do_trace_released" },
	{ 0x2be0c009, "__arch_copy_from_user" },
	{ 0x5ff55291, "unregister_kretprobe" },
	{ 0x9f984513, "strrchr" },
	{ 0x1e6d26a8, "strstr" },
	{ 0x6a061282, "follow_pte" },
	{ 0xb5b54b34, "_raw_spin_unlock" },
	{ 0xd728a45d, "contpte_ptep_get" },
	{ 0x6a5cb5ee, "__get_free_pages" },
	{ 0xb93558f, "get_task_mm" },
	{ 0x4302d0eb, "free_pages" },
	{ 0x1924390a, "mmput" },
	{ 0xa0eae826, "smp_call_function" },
	{ 0x4e276f37, "module_layout" },
};

MODULE_INFO(depends, "");

