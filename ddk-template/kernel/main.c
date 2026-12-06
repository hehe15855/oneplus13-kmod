// SPDX-License-Identifier: GPL-2.0-only
/*
 * mymod v0.5 —— 四处运行时痕迹，一起隐藏
 *
 * 1. maps   : vma->vm_file 临时置空 -> 那行渲染成匿名映射
 * 2. comm   : 线程名含 gum/frida 的，输出时替换成占位符
 * 3. status : TracerPid 那一行改成 0
 * 4. tcp    : 27042/27043 那行整个吞掉（seq count 回退）
 *
 * 全部按「谁在读」过滤：只有 uid >= uid_min 的进程才看得到假的，
 * root 和自己人读到的永远是原样 —— 否则工具自己也会瞎。
 *
 * 每个 hook 有独立开关，出问题单独关，不必卸整个模块。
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
#include <linux/kobject.h>

#define DRV "mymod"

static bool on_maps = true;
module_param(on_maps, bool, 0644);
static bool on_comm = true;
module_param(on_comm, bool, 0644);
static bool on_status = true;
module_param(on_status, bool, 0644);
static bool on_tcp = true;
module_param(on_tcp, bool, 0644);

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);

static bool log_hits;
module_param(log_hits, bool, 0644);

static atomic64_t n_map, n_comm, n_stat, n_tcp, n_total;

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
};

static inline bool uid_is_app(void)
{
	return from_kuid_munged(current_user_ns(), current_uid()) >= uid_min;
}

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

static bool has_token(const char *s, size_t len, const char *t, size_t tl)
{
	size_t i;
	if (!s || !t || tl == 0 || tl > len)
		return false;
	for (i = 0; i + tl <= len; i++)
		if (!memcmp(s + i, t, tl))
			return true;
	return false;
}

/* ---------- 共享上下文 ---------- */
struct saved_ctx {
	struct vm_area_struct *vma;
	struct file *file;
	bool swapped;
	size_t count;
};
static DEFINE_PER_CPU(struct saved_ctx, ctx);

/* ---------- 1. maps ---------- */
static bool vma_is_sus(struct vm_area_struct *vma)
{
	struct file *f;
	const char *n;
	if (!vma)
		return false;
	f = vma->vm_file;
	if (!f || !f->f_path.dentry)
		return false;
	n = f->f_path.dentry->d_name.name;
	return n && has_sus(n, strlen(n));
}

static int maps_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];
	struct saved_ctx *s = this_cpu_ptr(&ctx);

	atomic64_inc(&n_total);
	s->vma = NULL;
	s->file = NULL;
	s->swapped = false;
	if (!on_maps || !vma || !vma_is_sus(vma) || !uid_is_app())
		return 0;
	s->vma = vma;
	s->file = vma->vm_file;
	vma->vm_file = NULL;
	s->swapped = true;
	return 0;
}

static void maps_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	if (!s->swapped)
		return;
	if (s->vma)
		s->vma->vm_file = s->file;
	s->swapped = false;
	atomic64_inc(&n_map);
}

/* ---------- 2. comm ---------- */
static int comm_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	s->count = (on_comm && m) ? m->count : 0;
	return 0;
}

static void comm_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len, i;

	if (!on_comm || !m || !m->buf)
		return;
	start = s->count;
	if (m->count <= start)
		return;
	len = m->count - start;
	if (!has_sus(m->buf + start, len))
		return;
	if (!uid_is_app())
		return;
	/* 整段换成 kworker，长度保持不变 */
	for (i = 0; i < len; i++) {
		char c = m->buf[start + i];
		if (c == '\n')
			break;
		m->buf[start + i] = (i < 7) ? "kworker"[i] : '0';
	}
	atomic64_inc(&n_comm);
}

/* ---------- 3. status: TracerPid ---------- */
static const char *const tracer_key = "TracerPid:";

static int status_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	s->count = (on_status && m) ? m->count : 0;
	return 0;
}

static void status_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len, i, klen = strlen(tracer_key);

	if (!on_status || !m || !m->buf)
		return;
	start = s->count;
	if (m->count <= start)
		return;
	len = m->count - start;
	if (!uid_is_app())
		return;
	if (len < klen || memcmp(m->buf + start, tracer_key, klen))
		return;
	/* 把冒号后面第一个非零数字到换行前全部改 0 */
	for (i = klen; i < len; i++) {
		char c = m->buf[start + i];
		if (c == '\n')
			break;
		if (c >= '0' && c <= '9')
			m->buf[start + i] = '0';
	}
	atomic64_inc(&n_stat);
}

/* ---------- 4. tcp: 吞掉 27042/27043 ---------- */
static int tcp_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	s->count = (on_tcp && m) ? m->count : 0;
	return 0;
}

static void tcp_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len;

	if (!on_tcp || !m || !m->buf)
		return;
	start = s->count;
	if (m->count <= start)
		return;
	len = m->count - start;
	if (!uid_is_app())
		return;
	/* 69A2 = 27042, 69A3 = 27043 */
	if (!has_sus(m->buf + start, len) &&
	    !has_token(m->buf + start, len, "69A2", 4) &&
	    !has_token(m->buf + start, len, "69A3", 4))
		return;
	/* 整行回退：这行不进 buf */
	m->count = start;
	atomic64_inc(&n_tcp);
}

/* ---------- 注册 ---------- */
static struct kprobe kp_maps = { .symbol_name = "show_map_vma", .pre_handler = maps_pre, .post_handler = maps_post };
static struct kprobe kp_comm = { .symbol_name = "proc_task_name", .pre_handler = comm_pre, .post_handler = comm_post };
static struct kprobe kp_stat = { .symbol_name = "proc_pid_status", .pre_handler = status_pre, .post_handler = status_post };
static struct kprobe kp_tcp  = { .symbol_name = "tcp4_seq_show", .pre_handler = tcp_pre, .post_handler = tcp_post };

/* 照 fgetpriority：删 sysfs 前先存父节点，恢复时才放得回原位 */
static struct kobject *mymod_parent_backup;

static int __init mymod_init(void)
{
	int r1, r2, r3, r4;
	r1 = register_kprobe(&kp_maps);
	r2 = register_kprobe(&kp_comm);
	r3 = register_kprobe(&kp_stat);
	r4 = register_kprobe(&kp_tcp);
	pr_info(DRV ": hooks maps=%d comm=%d status=%d tcp=%d (uid>=%u)\n",
		r1, r2, r3, r4, uid_min);
	if (r1 && r2 && r3 && r4)
		return -EINVAL;

	/* 从 sysfs 摘掉 /sys/module/mymod（与 fgetpriority 同做法） */
	mymod_parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
	return 0;
}

static void __exit mymod_exit(void)
{
	/* 卸载前放回原位（用备份的父节点，不是 kernel_kobj） */
	kobject_add(&THIS_MODULE->mkobj.kobj, mymod_parent_backup, "%s", THIS_MODULE->name);
	unregister_kprobe(&kp_tcp);
	unregister_kprobe(&kp_stat);
	unregister_kprobe(&kp_comm);
	unregister_kprobe(&kp_maps);
	pr_info(DRV ": masks map=%lld comm=%lld status=%lld tcp=%lld\n",
		(long long)atomic64_read(&n_map), (long long)atomic64_read(&n_comm),
		(long long)atomic64_read(&n_stat), (long long)atomic64_read(&n_tcp));
}

module_init(mymod_init);
module_exit(mymod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("runtime hide: maps / comm / TracerPid / tcp");
MODULE_VERSION("0.5");
