// SPDX-License-Identifier: GPL-2.0-only
/*
 * probe_hide.c v0.1 —— 「探活层」隐藏（补 mymod v0.5 没覆盖的面）
 *
 * mymod v0.5 已藏：maps / comm / TracerPid / tcp(27042,27043)
 * 这一层还漏着两个口子：
 *   1) kill / tkill / tgkill(pid, 0)  —— 名字改成 kworker 了，但 kill 一问就知道还在
 *   2) sched_getattr(pid)             —— 调度属性可反推「有人提权在跑」
 *
 * 判定：pid 对应 task 的 comm 命中可疑词 -> 对 uid >= uid_min 的调用方返回 -ESRCH。
 * root（uid 0）读到的永远是原样，否则工具自己会瞎（清单 G3：双向成立）。
 *
 * 设计取自 LinYu 8.8（它新增了一整套 kill 系族接管），但用 kprobe 实现，
 * 不动代码段，天然没有 CRC / CFI 问题。每个 hook 独立开关，单点失败只降级。
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/uidgid.h>
#include <linux/atomic.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/errno.h>
#include <linux/kobject.h>

#define DRV "probe_hide"

static bool on_kill = true;
module_param(on_kill, bool, 0644);
static bool on_attr = true;
module_param(on_attr, bool, 0644);

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);

static bool log_hits;
module_param(log_hits, bool, 0644);

static atomic64_t n_kill, n_attr;

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd",
	"riru", "magisk", "zygisk", "gadget", "gdbserver",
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

/* 在 RCU 下读 comm：comm 是 task_struct 内嵌数组，逐字节 READ_ONCE 避免撕裂 */
static bool vpid_is_hidden(pid_t nr)
{
	struct pid *p;
	struct task_struct *t;
	char comm[TASK_COMM_LEN];
	bool hit = false;
	int i;

	if (nr <= 0)
		return false;
	p = find_vpid(nr);
	if (!p)
		return false;

	rcu_read_lock();
	t = pid_task(p, PIDTYPE_PID);
	if (t) {
		for (i = 0; i < TASK_COMM_LEN - 1; i++) {
			comm[i] = READ_ONCE(t->comm[i]);
			if (!comm[i])
				break;
		}
		comm[i] = '\0';
		hit = has_sus(comm, strlen(comm));
	}
	rcu_read_unlock();
	return hit;
}

/* ---------- kill(pid, sig) ---------- */
static DEFINE_PER_CPU(bool, hit_kill);

static int kill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];
	bool hit = false;

	this_cpu_write(hit_kill, false);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	/* sig == 0 才是探活；非 0 是真的发信号，绝不能拦 */
	if ((long)r->regs[1] != 0)
		return 0;
	if (vpid_is_hidden((pid_t)r->regs[0])) {
		hit = true;
		if (log_hits)
			pr_info(DRV ": kill(%d,0) -> ESRCH\n", (int)r->regs[0]);
	}
	this_cpu_write(hit_kill, hit);
	return 0;
}

static void kill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!this_cpu_read(hit_kill))
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_kill, false);
	atomic64_inc(&n_kill);
}

/* ---------- tkill(tid, sig) ---------- */
static DEFINE_PER_CPU(bool, hit_tkill);

static int tkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];
	bool hit = false;

	this_cpu_write(hit_tkill, false);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (vpid_is_hidden((pid_t)r->regs[0]))
		hit = true;
	this_cpu_write(hit_tkill, hit);
	return 0;
}

static void tkill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!this_cpu_read(hit_tkill))
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_tkill, false);
	atomic64_inc(&n_kill);
}

/* ---------- tgkill(tgid, tid, sig) ---------- */
static DEFINE_PER_CPU(bool, hit_tgkill);

static int tgkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];
	bool hit = false;

	this_cpu_write(hit_tgkill, false);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[2] != 0)
		return 0;
	if (vpid_is_hidden((pid_t)r->regs[1]))
		hit = true;
	this_cpu_write(hit_tgkill, hit);
	return 0;
}

static void tgkill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!this_cpu_read(hit_tgkill))
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_tgkill, false);
	atomic64_inc(&n_kill);
}

/* ---------- sched_getattr(pid, ...) ---------- */
static DEFINE_PER_CPU(bool, hit_attr);

static int attr_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];
	bool hit = false;

	this_cpu_write(hit_attr, false);
	if (!on_attr || !r || !uid_is_app())
		return 0;
	if (vpid_is_hidden((pid_t)r->regs[0])) {
		/* 改成不存在的 pid，让内核自己回 -ESRCH（buffer 不会被填） */
		r->regs[0] = 0x7fffffffUL;
		hit = true;
	}
	this_cpu_write(hit_attr, hit);
	return 0;
}

static void attr_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (!this_cpu_read(hit_attr))
		return;
	/* 双保险：即使内核换了实现，返回值也钉成 -ESRCH */
	if (!regs->regs[0])
		regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_attr, false);
	atomic64_inc(&n_attr);
}

/* ---------- 注册（每个独立，失败只降级） ---------- */
static struct kprobe kp_kill = {
	.symbol_name = "__arm64_sys_kill",
	.pre_handler = kill_pre,
	.post_handler = kill_post,
};
static struct kprobe kp_tkill = {
	.symbol_name = "__arm64_sys_tkill",
	.pre_handler = tkill_pre,
	.post_handler = tkill_post,
};
static struct kprobe kp_tgkill = {
	.symbol_name = "__arm64_sys_tgkill",
	.pre_handler = tgkill_pre,
	.post_handler = tgkill_post,
};
static struct kprobe kp_attr = {
	.symbol_name = "__arm64_sys_sched_getattr",
	.pre_handler = attr_pre,
	.post_handler = attr_post,
};

static int registered;

static struct kobject *parent_backup;

static int __init probe_hide_init(void)
{
	int r_kill, r_tkill, r_tgkill, r_attr;

	r_kill   = register_kprobe(&kp_kill);
	r_tkill  = register_kprobe(&kp_tkill);
	r_tgkill = register_kprobe(&kp_tgkill);
	r_attr   = register_kprobe(&kp_attr);

	pr_info(DRV ": hooks kill=%d tkill=%d tgkill=%d attr=%d (uid>=%u)\n",
		r_kill, r_tkill, r_tgkill, r_attr, uid_min);

	/* 全部失败才算失败；部分成功就按部分生效，不连坐 */
	if (r_kill && r_tkill && r_tgkill && r_attr)
		return -EINVAL;

	registered = 1;

	/* 与 mymod 同做法：从 /sys/module 摘掉自己 */
	parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
	return 0;
}

static void __exit probe_hide_exit(void)
{
	if (parent_backup)
		kobject_add(&THIS_MODULE->mkobj.kobj, parent_backup, "%s", THIS_MODULE->name);
	if (registered) {
		unregister_kprobe(&kp_attr);
		unregister_kprobe(&kp_tgkill);
		unregister_kprobe(&kp_tkill);
		unregister_kprobe(&kp_kill);
	}
	pr_info(DRV ": exit, hits kill=%lld attr=%lld\n",
		(long long)atomic64_read(&n_kill), (long long)atomic64_read(&n_attr));
}

module_init(probe_hide_init);
module_exit(probe_hide_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("local");
MODULE_DESCRIPTION("liveness-layer hide: kill/tkill/tgkill/sched_getattr");
MODULE_VERSION("0.1");
