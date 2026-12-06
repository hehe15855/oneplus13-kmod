// SPDX-License-Identifier: GPL-2.0-only
/*
 * mymod v0.2 —— 第一个过滤点：/proc/<pid>/maps
 *
 * 阶段一：只观测，不改任何输出。
 * 目的：验证 kprobe 能挂到 show_map_vma、能拿到 vma 的 vm_file 名字、
 *       能识别出 frida/gum/lspd 这类模块。跑通了再进阶段二（回滚 seq_file 的 count）。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <linux/atomic.h>

#define DRV "mymod"
#define NAME_MAX_LEN 128

static bool log_hits = true;
module_param(log_hits, bool, 0644);
MODULE_PARM_DESC(log_hits, "log matched map lines");

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);
MODULE_PARM_DESC(uid_min, "only watch uids >= this (app uids start at 10000)");

static atomic64_t n_total = ATOMIC64_INIT(0);
static atomic64_t n_hit = ATOMIC64_INIT(0);

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
};

static bool has_sus(const char *s, size_t len)
{
	int i;
	if (!s || !len)
		return false;
	for (i = 0; i < ARRAY_SIZE(sus_tokens); i++) {
		const char *t = sus_tokens[i];
		size_t tl = strlen(t), j;
		if (tl > len)
			continue;
		for (j = 0; j + tl <= len; j++) {
			if (!memcmp(s + j, t, tl))
				return true;
		}
	}
	return false;
}

static bool vma_file_name(struct vm_area_struct *vma, char *buf, size_t buflen)
{
	struct file *file;
	const char *n;
	if (!vma)
		return false;
	file = vma->vm_file;
	if (!file || !file->f_path.dentry)
		return false;
	n = file->f_path.dentry->d_name.name;
	if (!n)
		return false;
	strscpy(buf, n, buflen);
	return true;
}

static int map_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct vm_area_struct *vma;
	char name[NAME_MAX_LEN];
	u32 uid;

	atomic64_inc(&n_total);

	vma = (struct vm_area_struct *)regs->regs[1];
	if (!vma)
		return 0;

	uid = from_kuid_munged(current_user_ns(), current_uid());
	if (uid < uid_min)
		return 0;

	if (!vma_file_name(vma, name, sizeof(name)))
		return 0;
	if (!has_sus(name, strlen(name)))
		return 0;

	atomic64_inc(&n_hit);
	if (log_hits)
		pr_info_ratelimited(DRV ": HIT uid=%u comm=%s name=%s\n",
				      uid, current->comm, name);
	return 0;
}

static struct kprobe kp_maps = {
	.symbol_name = "show_map_vma",
	.pre_handler = map_pre,
};

static int __init mymod_init(void)
{
	int ret;

	ret = register_kprobe(&kp_maps);
	if (ret) {
		pr_err(DRV ": register show_map_vma failed %d\n", ret);
		return ret;
	}
	pr_info(DRV ": watching show_map_vma, uid>=%u\n", uid_min);
	return 0;
}

static void __exit mymod_exit(void)
{
	unregister_kprobe(&kp_maps);
	pr_info(DRV ": unloaded, total=%lld hit=%lld\n",
		(long long)atomic64_read(&n_total), (long long)atomic64_read(&n_hit));
}

module_init(mymod_init);
module_exit(mymod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("maps watcher: kprobe on show_map_vma (observe only)");
MODULE_VERSION("0.2");
