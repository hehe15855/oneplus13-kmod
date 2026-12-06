// SPDX-License-Identifier: GPL-2.0-only
/*
 * mymod v0.3 —— 第一个过滤点：/proc/<pid>/maps（幽灵页）
 *
 * 不做删行，做「改写」：
 *   show_map_vma 输出完一行后，如果这行指向敏感模块（frida/gum/lspd/riru…），
 *   把路径部分整体填成空格 —— 这一行留着，地址范围连续，看起来就是个匿名映射。
 *
 * 为什么不用删行：删行会在地址上留空洞（前后两行的起止地址接不上），
 * 拿到的 maps 一眼就能看出被动过。改写则地址完全连续。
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
MODULE_PARM_DESC(log_hits, "log rewritten lines");

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);
MODULE_PARM_DESC(uid_min, "only touch uids >= this");

static atomic64_t n_total = ATOMIC64_INIT(0);
static atomic64_t n_hit = ATOMIC64_INIT(0);

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
};

struct saved_ctx {
	struct seq_file *m;
	size_t count;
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

/* 从 line[start..end) 里，找出路径字段的起点（dev 之后的双空格） */
static size_t path_offset(const char *line, size_t len)
{
	size_t i;
	/* 跳过前 5 个字段：addr perms offset dev inode，用空格计数不好，改找最后一个 "  " */
	for (i = 0; i + 1 < len; i++) {
		if (line[i] == ' ' && line[i + 1] == ' ') {
			/* 跳过多余空格，看后面是不是可打印非空格 */
			size_t j = i + 2;
			while (j < len && line[j] == ' ')
				j++;
			if (j < len && line[j] != '\n')
				return i;
		}
	}
	return len;
}

static int map_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&saved);

	atomic64_inc(&n_total);
	s->m = m;
	s->count = m ? m->count : 0;
	return 0;
}

static void map_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&saved);
	size_t start, len, off, i;
	u32 uid;

	if (!m || m != s->m || !m->buf)
		return;
	start = s->count;
	if (m->count <= start)
		return;
	len = m->count - start;

	if (!has_sus(m->buf + start, len))
		return;

	uid = from_kuid_munged(current_user_ns(), current_uid());
	if (uid < uid_min)
		return;

	off = path_offset(m->buf + start, len);
	if (off >= len)
		return;

	/* 把路径字段整段填空格，保留行尾换行 */
	for (i = off; i < len; i++) {
		if (m->buf[start + i] == '\n')
			break;
		m->buf[start + i] = ' ';
	}

	atomic64_inc(&n_hit);
	if (log_hits)
		pr_info_ratelimited(DRV ": rewrote map line uid=%u comm=%s\n",
				      uid, current->comm);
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
	pr_info(DRV ": ghost-map active, uid>=%u\n", uid_min);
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
MODULE_DESCRIPTION("ghost map lines: rewrite sensitive /proc/pid/maps entries");
MODULE_VERSION("0.3");
