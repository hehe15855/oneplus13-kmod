// SPDX-License-Identifier: GPL-2.0-only
/*
 * mymod v0.4 —— maps 隐藏，源头级
 *
 * 不再改 seq_file 的输出文本，而是临时把 vma->vm_file 置 NULL：
 *   show_map_vma 内部看到 file==NULL，就走匿名映射分支，
 *   这一行自然渲染成没有路径的样子 —— 不用改一个字节的 buf。
 *
 * 好处：/proc/<pid>/maps、smaps、numa_maps 读到的都一致，
 *       因为它们都从 vma 取信息，不是各自拼字符串。
 * post_handler 里立刻还原，进程自己照样能用这个映射。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/string.h>

#define DRV "mymod"

static bool log_hits;
module_param(log_hits, bool, 0644);
MODULE_PARM_DESC(log_hits, "log masked mappings");

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);
MODULE_PARM_DESC(uid_min, "only touch uids >= this");

static atomic64_t n_total = ATOMIC64_INIT(0);
static atomic64_t n_hit = ATOMIC64_INIT(0);

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
};

struct saved_ctx {
	struct vm_area_struct *vma;
	struct file *file;
	bool swapped;
};
static DEFINE_PER_CPU(struct saved_ctx, saved);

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
		for (j = 0; j + tl <= len; j++)
			if (!memcmp(s + j, t, tl))
				return true;
	}
	return false;
}

static bool vma_is_sus(struct vm_area_struct *vma)
{
	struct file *file;
	const char *n;
	if (!vma)
		return false;
	file = vma->vm_file;
	if (!file || !file->f_path.dentry)
		return false;
	n = file->f_path.dentry->d_name.name;
	return n && has_sus(n, strlen(n));
}

static int map_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];
	struct saved_ctx *s = this_cpu_ptr(&saved);

	atomic64_inc(&n_total);
	s->vma = NULL;
	s->file = NULL;
	s->swapped = false;

	if (!vma || !vma_is_sus(vma))
		return 0;

	if (from_kuid_munged(current_user_ns(), current_uid()) < uid_min)
		return 0;

	s->vma = vma;
	s->file = vma->vm_file;
	vma->vm_file = NULL;
	s->swapped = true;
	return 0;
}

static void map_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct saved_ctx *s = this_cpu_ptr(&saved);

	if (!s->swapped)
		return;

	if (s->vma)
		s->vma->vm_file = s->file;
	s->swapped = false;
	atomic64_inc(&n_hit);
	if (log_hits)
		pr_info_ratelimited(DRV ": masked mapping uid=%u comm=%s\n",
				      from_kuid_munged(current_user_ns(), current_uid()), current->comm);
}

static struct kprobe kp_maps = {
	.symbol_name = "show_map_vma",
	.pre_handler = map_pre,
	.post_handler = map_post,
};

static int __init mymod_init(void)
{
	int ret = register_kprobe(&kp_maps);
	if (ret) {
		pr_err(DRV ": register show_map_vma failed %d\n", ret);
		return ret;
	}
	pr_info(DRV ": source-level map mask active, uid>=%u\n", uid_min);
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
MODULE_DESCRIPTION("source-level maps masking via vm_file swap");
MODULE_VERSION("0.4");
