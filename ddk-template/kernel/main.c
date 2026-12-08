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
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/kobject.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/errno.h>
#include <linux/sched/task.h>
#include <asm/set_memory.h>
#include <asm/cacheflush.h>
#include <linux/moduleloader.h>
#include <linux/kallsyms.h>

#define DRV "mymod"

static bool on_maps = true;
static bool on_comm = true;
module_param(on_comm, bool, 0644);
static bool on_status = true;
module_param(on_status, bool, 0644);
static bool on_tcp = true;
module_param(on_tcp, bool, 0644);

static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0644);

static bool on_adb = true;
module_param(on_adb, bool, 0644);

static bool log_hits;
module_param(log_hits, bool, 0644);

static atomic64_t n_map, n_comm, n_stat, n_tcp, n_total, n_adb;

static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
};

struct saved_ctx {
	struct vm_area_struct *vma;
	struct file *file;
	bool swapped;
	size_t count;
	unsigned long stamp;	/* pre 时刻的 jiffies，用于识别 pre/post 失配 */
};
static DEFINE_PER_CPU(struct saved_ctx, ctx);

static inline bool uid_is_app(void)
{
	/* 中断上下文里 current 不代表「谁在读」，直接放行到不改写的分支，
	 * 避免拿一个无意义 uid 去决定要不要动 seq_file 缓冲。 */
	if (in_interrupt())
		return false;
	return from_kuid_munged(current_user_ns(), current_uid()) >= uid_min;
}

/*
 * pre/post 区间是否可信。
 *
 * seq_file 在高频读取下会把 m->buf 写满后 flush 并重置 m->count，
 * 而且 pre 与 post 之间可能被同一 CPU 上的另一次调用插队，覆盖 s->count。
 * 一旦区间失真，直接拿它去改写 buf 就是越界写 —— 检测软件一压就崩。
 * 所以每次改写前必须同时满足：
 *   1) pre 与 post 属于同一次调用（jiffies 未跨 tick）
 *   2) 起点与长度都落在 seq_file 现有缓冲区内
 */
/* 与 SUSFS / LinYu「多个 hook 复用同一个分发器但不互相踩」同思路：
 * comm / status / tcp 各自一个槽，绝不共用一份区间状态。
 * 检测软件会并发读这三个文件，共用一个 per-CPU 变量必然互相覆盖。
 */
enum { SPAN_COMM, SPAN_STATUS, SPAN_TCP, SPAN_UNIX, SPAN_NR };

struct span_ctx {
	size_t count;
	unsigned long stamp;
	unsigned int fail;	/* 连续失配次数；超阈值即自动关掉该入口 */
};
static DEFINE_PER_CPU(struct span_ctx, spans[SPAN_NR]);

static inline void span_begin(int k, struct seq_file *m, bool enabled)
{
	struct span_ctx *p = &this_cpu_ptr(spans)[k];

	p->count = (enabled && m) ? m->count : 0;
	p->stamp = jiffies;
}

/* 区间是否可信：同 tick、不回退、不越界。任一条不满足就放弃改写。 */
#define SPAN_FAIL_LIMIT 200

/* 槽位到开关的映射：自动降级时按这张表把对应能力关掉。 */
static bool *span_switch(int k)
{
	switch (k) {
	case SPAN_COMM:   return &on_comm;
	case SPAN_STATUS: return &on_status;
	case SPAN_TCP:    return &on_tcp;
	case SPAN_UNIX:   return &on_adb;
	}
	return NULL;
}

static inline bool span_ok(int k, struct seq_file *m, size_t *start, size_t *len)
{
	struct span_ctx *p = &this_cpu_ptr(spans)[k];

	bool ok = true;

	if (!m || !m->buf || !m->size) {
		ok = false;
	} else if (time_after(jiffies, p->stamp + 1)) {
		ok = false;
	} else if (p->count > m->count) {
		ok = false;
	} else if (p->count >= m->size) {
		ok = false;
	} else {
		*start = p->count;
		*len = m->count - p->count;
		if (*len == 0 || *len > m->size - *start)
			ok = false;
	}

	if (!ok) {
		/* 同一入口连续失配，说明当前负载下拿不到可信区间。
		 * 与其冒险写一次越界，不如直接关掉这一项 —— 少藏一层不会崩机。 */
		if (++p->fail > SPAN_FAIL_LIMIT) {
			bool *sw = span_switch(k);

			if (sw && *sw) {
				*sw = false;
				if (log_hits)
					pr_info(DRV ": span %d auto-disabled after %u rejects\n",
						k, p->fail);
			}
		}
		return false;
	}
	p->fail = 0;
	return true;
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

/*
 * 把 buf 里出现的 name 原地替换成等长占位串，长度与 count 都不变。
 *
 * 绝不能用 m->count = 0 来「隐藏一行」：m_show / s_show 是 seq_file 的
 * 逐行回调，m->count 是整块缓冲区的写入位置，清零会把之前所有已输出
 * 的内容一起丢掉；seq_read 随后认为缓冲为空、再次调用 show、再清零，
 * 形成读→清→再读的死循环，检测软件一读 /proc/modules 就把 CPU 打满。
 * 等长替换只写 buf 本来就有的字节，不改变 count，也不越界。
 */
static int scrub_name(char *buf, size_t len, const char *name, const char *fill)
{
	size_t nl, fl, i, hit = 0;

	if (!buf || !name || !fill)
		return 0;
	nl = strlen(name);
	fl = strlen(fill);
	if (!nl || nl > len)
		return 0;
	for (i = 0; i + nl <= len; i++) {
		if (memcmp(buf + i, name, nl))
			continue;
		if (fl)
			memcpy(buf + i, fill, min(nl, fl));
		if (nl > fl)
			memset(buf + i + fl, 'x', nl - fl);
		i += nl - 1;
		hit++;
	}
	return (int)hit;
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

static int __maybe_unused maps_pre(struct kprobe *p, struct pt_regs *regs)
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

static void __maybe_unused maps_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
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
	span_begin(SPAN_COMM, m, on_comm);
	return 0;
}

static void comm_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len, i;

	if (!on_comm || !uid_is_app())
		return;
	if (!span_ok(SPAN_COMM, m, &start, &len)) {
		if (log_hits)
			pr_info(DRV ": comm span rejected (stale or oob)\n");
		return;
	}
	if (!has_sus(m->buf + start, len))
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
	span_begin(SPAN_STATUS, m, on_status);
	return 0;
}

static void status_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len, i, klen = strlen(tracer_key);

	if (!on_status || !uid_is_app())
		return;
	if (!span_ok(SPAN_STATUS, m, &start, &len))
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
	span_begin(SPAN_TCP, m, on_tcp);
	if (log_hits)
		pr_info(DRV ": tcp_pre m=%px count=%zu", m, m ? (size_t)m->count : 0);
	return 0;
}

static void tcp_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	struct saved_ctx *s = this_cpu_ptr(&ctx);
	size_t start, len;

	if (log_hits)
		pr_info(DRV ": tcp_post ENTER on_tcp=%d m=%px buf=%px pre_count=%zu now=%zu uid=%u app=%d",
			on_tcp ? 1 : 0, m, m ? m->buf : NULL, this_cpu_ptr(spans)[SPAN_TCP].count,
			m ? (size_t)m->count : 0,
			(unsigned int)from_kuid_munged(current_user_ns(), current_uid()),
			uid_is_app() ? 1 : 0);
	if (!on_tcp || !uid_is_app())
		return;
	if (!span_ok(SPAN_TCP, m, &start, &len)) {
		if (log_hits)
			pr_info(DRV ": tcp span rejected (stale or oob)\n");
		return;
	}
	/* 69A2 = 27042, 69A3 = 27043 */
	if (log_hits)
		pr_info(DRV ": tcp hit uid_app=%d start=%zu count=%zu len=%zu",
			uid_is_app() ? 1 : 0, start, (size_t)m->count, len);
	if (!has_sus(m->buf + start, len) &&
	    !has_token(m->buf + start, len, "69A2", 4) &&
	    !has_token(m->buf + start, len, "69A3", 4))
		return;
	/* 整行回退：只回退 count，再抹掉这一个字节，不再碰整段（越界风险） */
	m->count = start;
	if (m->buf && start < m->size)
		m->buf[start] = 0;
	if (log_hits)
		pr_info(DRV ": tcp HIDDEN line, count now %zu", (size_t)m->count);
	atomic64_inc(&n_tcp);
}

/* ---------- 5. 探活层 ---------- */
/*
 * 名字已经改成 kworker 了，但检测方还有两招最便宜的：
 *   kill(pid, 0)       —— 一问就知道还在
 *   sched_getattr(pid) —— 调度属性能反推「有人提权在跑」
 * 这里把这两招对自家人掐掉。只有 sig==0 的探活会被拦，真发信号一律放行。
 */
static bool on_kill = true;
module_param(on_kill, bool, 0644);
static bool on_attr = true;
module_param(on_attr, bool, 0644);

static atomic64_t n_self;
static atomic64_t n_kill, n_attr;

enum { HIT_NONE = 0, HIT_KILL, HIT_TKILL, HIT_TGKILL, HIT_ATTR };
static DEFINE_PER_CPU(unsigned int, hit_kind);

/* RCU 下逐个字节读 comm：task_struct 不会因为我们读它而消失 */
static void read_comm(struct task_struct *t, char *out)
{
	int i;

	for (i = 0; i < TASK_COMM_LEN - 1; i++) {
		out[i] = READ_ONCE(t->comm[i]);
		if (!out[i])
			break;
	}
	out[i] = 0;
}

static bool vpid_is_ours(pid_t nr)
{
	struct pid *p;
	struct task_struct *t;
	char comm[TASK_COMM_LEN];
	bool hit = false;

	if (nr <= 0)
		return false;
	p = find_vpid(nr);
	if (!p)
		return false;
	rcu_read_lock();
	t = pid_task(p, PIDTYPE_PID);
	if (t) {
		read_comm(t, comm);
		hit = has_sus(comm, strlen(comm));
	}
	rcu_read_unlock();
	return hit;
}

/* kill(pid, sig)：参数在用户 pt_regs 里，x0=pid x1=sig */
static int kill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	this_cpu_write(hit_kind, HIT_NONE);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (vpid_is_ours((pid_t)r->regs[0])) {
		this_cpu_write(hit_kind, HIT_KILL);
		if (log_hits)
			pr_info(DRV ": kill(%d,0) -> ESRCH", (int)r->regs[0]);
	}
	return 0;
}

static void kill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (this_cpu_read(hit_kind) != HIT_KILL)
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_kind, HIT_NONE);
	atomic64_inc(&n_kill);
}

/* tkill(tid, sig) */
static int tkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	this_cpu_write(hit_kind, HIT_NONE);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (vpid_is_ours((pid_t)r->regs[0]))
		this_cpu_write(hit_kind, HIT_TKILL);
	return 0;
}

static void tkill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (this_cpu_read(hit_kind) != HIT_TKILL)
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_kind, HIT_NONE);
	atomic64_inc(&n_kill);
}

/* tgkill(tgid, tid, sig)：sig 在 x2 */
static int tgkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	this_cpu_write(hit_kind, HIT_NONE);
	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[2] != 0)
		return 0;
	if (vpid_is_ours((pid_t)r->regs[1]))
		this_cpu_write(hit_kind, HIT_TGKILL);
	return 0;
}

static void tgkill_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (this_cpu_read(hit_kind) != HIT_TGKILL)
		return;
	regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_kind, HIT_NONE);
	atomic64_inc(&n_kill);
}

/* sched_getattr(pid, buf, size, flags)：把 pid 改成不存在的，让内核自己回 -ESRCH */
static int attr_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	this_cpu_write(hit_kind, HIT_NONE);
	if (!on_attr || !r || !uid_is_app())
		return 0;
	if (vpid_is_ours((pid_t)r->regs[0])) {
		r->regs[0] = 0x7fffffffUL;
		this_cpu_write(hit_kind, HIT_ATTR);
	}
	return 0;
}

static void attr_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	if (this_cpu_read(hit_kind) != HIT_ATTR)
		return;
	if (!regs->regs[0])
		regs->regs[0] = (unsigned long)(-ESRCH);
	this_cpu_write(hit_kind, HIT_NONE);
	atomic64_inc(&n_attr);
}
/* ---------- inline hook 的汇编跳板 ---------- */
/*
 * 关键：进 thunk 时 x0-x7 是原函数还没取走的 syscall 参数，
 * bl 进 C handler 会把它们全冲掉。所以必须先压栈，handler 返回后再恢复，
 * 然后才 br 到跳板去跑原指令 —— 否则原函数拿到的是垃圾参数。
 */

/*
 * 六个跳板形状相同，只有 handler 名不同，用宏生成。
 * 每个 thunk 用自己的数字标签（1f 只认最近的 1:），避免互相串。
 * 约定：handler 返回 0 -> 走原函数；非 0 -> 直接把该值返回给调用方。
 */
#define IH_THUNK(n, L)                                                        \
	".text\n"                                                             \
	".global ih_" #n "_thunk\n"                                           \
	"ih_" #n "_thunk:\n"                                                  \
	"  stp x0, x1, [sp, #-16]!\n"                                         \
	"  stp x2, x3, [sp, #-16]!\n"                                         \
	"  stp x4, x5, [sp, #-16]!\n"                                         \
	"  stp x6, x7, [sp, #-16]!\n"                                         \
	"  stp x29, x30, [sp, #-16]!\n"                                       \
	"  mov x29, sp\n"                                                     \
	"  bl  ih_" #n "_handler\n"                                           \
	"  mov x9, x0\n"                                                      \
	"  ldp x29, x30, [sp], #16\n"                                         \
	"  ldp x6, x7, [sp], #16\n"                                           \
	"  ldp x4, x5, [sp], #16\n"                                           \
	"  ldp x2, x3, [sp], #16\n"                                           \
	"  ldp x0, x1, [sp], #16\n"                                           \
	"  cbnz x9, " #L "f\n"                                                \
	"  adrp x16, ih_" #n "_ptr\n"                                         \
	"  ldr  x16, [x16, #:lo12:ih_" #n "_ptr]\n"                           \
	"  br   x16\n"                                                        \
	#L ": mov x0, x9\n"                                                   \
	"  ret\n"

/* filldir 反着来：返回 0 走原函数，非 0 表示「这项目录不要」，回 0 即可 */
#define IH_THUNK_SWALLOW(n, L)                                                \
	".text\n"                                                             \
	".global ih_" #n "_thunk\n"                                           \
	"ih_" #n "_thunk:\n"                                                  \
	"  stp x0, x1, [sp, #-16]!\n"                                         \
	"  stp x2, x3, [sp, #-16]!\n"                                         \
	"  stp x4, x5, [sp, #-16]!\n"                                         \
	"  stp x6, x7, [sp, #-16]!\n"                                         \
	"  stp x29, x30, [sp, #-16]!\n"                                       \
	"  mov x29, sp\n"                                                     \
	"  bl  ih_" #n "_handler\n"                                           \
	"  mov x9, x0\n"                                                      \
	"  ldp x29, x30, [sp], #16\n"                                         \
	"  ldp x6, x7, [sp], #16\n"                                           \
	"  ldp x4, x5, [sp], #16\n"                                           \
	"  ldp x2, x3, [sp], #16\n"                                           \
	"  ldp x0, x1, [sp], #16\n"                                           \
	"  cbz x9, " #L "f\n"                                                 \
	"  mov x0, #0\n"                                                      \
	"  ret\n"                                                             \
	#L ": adrp x16, ih_" #n "_ptr\n"                                      \
	"  ldr  x16, [x16, #:lo12:ih_" #n "_ptr]\n"                           \
	"  br   x16\n"

extern void ih_kill_thunk(void);
extern void ih_tkill_thunk(void);
extern void ih_tgkill_thunk(void);
extern void ih_attr_thunk(void);
__asm__(
	IH_THUNK(kill, 1)
	IH_THUNK(tkill, 2)
	IH_THUNK(tgkill, 3)
	IH_THUNK(attr, 4)
);

/* ---------- 7. inline hook：文本补丁 ---------- */
/*
 * 为什么要有这一层：kprobe 每次命中要陷一次异常，时序特征明显；
 * inline hook 只多一条跳转，跑起来跟原生几乎一样 —— 这是 LinYu 敢挂一堆
 * syscall 的原因。
 *
 * 打补丁用 aarch64_insn_patch_text（带 stop_machine 的数组版）。
 * 注意：nosync 版只写 insns[0] 一条，却按 4 条 flush —— 用它打 4 条补丁
 * 只会生效 1/4，后面仍是原指令，必然错乱。必须用数组版逐条写。
 *
 * 安全网：
 *   1) 前 4 条里有 PC 相对 → 放弃（跳板搬过去会算错）
 *   2) 前 4 条已经是 ldr x16,#8; br x16 → 说明别人挂过了，放弃
 *   3) 跳板内容写完 → set_memory_x → flush，顺序不能反
 *   4) 补丁失败立刻写回原 16 字节；卸载还原失败返回错误、不让卸
 *   5) 跳板内存卸载时 module_memfree，不泄漏
 */
static bool on_ihook = false;

typedef int (*ih_patch_arr_fn)(void *addrs[], u32 insns[], int cnt);
static ih_patch_arr_fn ih_patch_arr;

struct ihook {
	const char *sym;
	void *target;
	void *replace;
	u32 backup[4];
	void *tramp;
	bool installed;
};

/* 给汇编跳板读的 tramp 指针；used 防止被优化掉，汇编里只按名字引用 */
void *ih_kill_ptr   __attribute__((used));
void *ih_tkill_ptr  __attribute__((used));
void *ih_tgkill_ptr __attribute__((used));
void *ih_attr_ptr   __attribute__((used));

long ih_kill_handler(const struct pt_regs *regs);
long ih_tkill_handler(const struct pt_regs *regs);
long ih_tgkill_handler(const struct pt_regs *regs);
long ih_attr_handler(const struct pt_regs *regs);

/*
 * 用 kallsyms_on_each_symbol（导出）遍历符号表取地址。
 * 为什么不用 kprobe：aarch64_insn_patch_text 带 __kprobes 标记，在 kprobe
 * 黑名单里，register_kprobe 会被拒；而且注册/注销本身会在
 * /sys/kernel/debug/kprobes/list 留下一瞬的痕迹。遍历法两者都没有。
 * 注意：susfs 过滤的只是 /proc/kallsyms 的显示，不影响内核内部这张表。
 */

/*
 * 运行时取符号地址 —— 不走 EXPORT，也就不挑内核。
 *
 * 为什么不用 kallsyms_lookup_name：那个符号在 GKI 上不导出，链接就死了。
 * 为什么不用 kallsyms_on_each_symbol：同样不导出。
 * 所以直接读 /proc/kallsyms：filp_open / kernel_read / filp_close 都导出，
 * 而且这一步只在 init 里发生一次，不留任何 /proc 可见项。
 */
/* 用 kprobe 拿符号地址。
 *
 * kprobe 内部走内核自己的 kallsyms 表，不经过 /proc/kallsyms ——
 * 所以 SUSFS 对那个文件的过滤（这台机器上删了 33792 行）碰不到它，
 * 比读文件可靠得多。aarch64_insn_patch_text 带 __kprobes 标记，
 * 在黑名单里挂不上，那个仍然只能读文件。
 */
static unsigned long kp_lookup(const char *name)
{
	struct kprobe kp;
	unsigned long addr = 0;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (!register_kprobe(&kp)) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

/* 只走 kprobe 取地址。
 *
 * 原来还有一条读 /proc/kallsyms 的退路，但那条依赖 filp_open，
 * 而 filp_open 在 GKI 的 Module.symvers 里不存在 —— modpost 直接
 * 报 undefined，整个模块链接不出来。kprobe 内部走内核自己的
 * kallsyms 表，不需要 filp_open，所以只留这一条。
 */
static unsigned long my_lookup_name(const char *name)
{
	return kp_lookup(name);
}

/* 五个不导出的内核函数，全部走指针 */
static void *(*p_module_alloc)(unsigned long);
static void  (*p_module_memfree)(void *);
static int   (*p_set_memory_x)(unsigned long, int);
static int   (*p_set_memory_nx)(unsigned long, int);
static int   (*p_patch_text)(void *[], u32[], int);

static int __maybe_unused my_resolve_symbols(void)
{
	p_module_alloc   = (void *)my_lookup_name("module_alloc");
	p_module_memfree = (void *)my_lookup_name("module_memfree");
	p_set_memory_x   = (void *)my_lookup_name("set_memory_x");
	p_set_memory_nx  = (void *)my_lookup_name("set_memory_nx");
	p_patch_text     = (void *)my_lookup_name("aarch64_insn_patch_text");

	if (!p_module_alloc || !p_module_memfree || !p_set_memory_x ||
	    !p_set_memory_nx || !p_patch_text) {
		pr_err(DRV ": symbol resolve failed (alloc=%d free=%d x=%d nx=%d patch=%d)\n",
		       !!p_module_alloc, !!p_module_memfree, !!p_set_memory_x,
		       !!p_set_memory_nx, !!p_patch_text);
		return -ENOENT;
	}
	if (log_hits) pr_info(DRV ": symbols resolved via /proc/kallsyms\n");
	return 0;
}

static void *ih_lookup(const char *name)
{
	return (void *)my_lookup_name(name);
}

/* AArch64：前 4 条里只要有一条 PC 相对，搬进跳板就会算错 */
static bool ih_is_pcrel(u32 insn)
{
	if ((insn & 0x7C000000u) == 0x14000000u)   /* B        */
		return true;
	if ((insn & 0xFC000000u) == 0x94000000u)   /* BL       */
		return true;
	if ((insn & 0x9F000000u) == 0x10000000u)   /* ADR      */
		return true;
	if ((insn & 0x9F000000u) == 0x90000000u)   /* ADRP     */
		return true;
	if ((insn & 0x3B000000u) == 0x18000000u)   /* LDR ltrl */
		return true;
	if ((insn & 0x7E000000u) == 0x34000000u)   /* CBZ      */
		return true;
	if ((insn & 0x7E000000u) == 0x36000000u)   /* TBZ      */
		return true;
	return false;
}

/* 已经是 ldr x16,#8 ; br x16 —— 说明这段被挂过了 */
/* 判断函数头是否已被别人改过。
 *
 * 只认一种格式会漏：SUSFS / KSU 那些框架各用各的跳转形态，漏判就会把人家的
 * 补丁覆盖掉，对方的隐藏当场失效。宁可误判（跳过不装）也不误伤。
 *
 * 认这三种：
 *   1. LDR Xt, #8  + BR Xt      （本人与多数框架用，寄存器任意）
 *   2. B target                 （opcode 000101，直接跳）
 *   3. ADRP + ADD + BR          （先算地址再跳）
 */
static bool ih_already_hooked(const u32 *insn)
{
	u32 i0 = insn[0], i1 = insn[1];

	if ((i0 & 0xFF000000u) == 0x58000000u &&
	    (i1 & 0xFFFFFC1Fu) == 0xD61F0000u)
		return true;

	if ((i0 & 0xFC000000u) == 0x14000000u)
		return true;

	if ((i0 & 0x9F000000u) == 0x90000000u &&
	    (i1 & 0xFFC00000u) == 0x91000000u)
		return true;

	return false;
}

/* 逐条写 4 条指令；stop_machine 保证没有 CPU 正卡在中间 */
static int ih_write4(void *addr, const u32 *insns)
{
	void *addrs[4];
	int i;

	for (i = 0; i < 4; i++)
		addrs[i] = (char *)addr + i * 4;
	return ih_patch_arr(addrs, (u32 *)insns, 4);
}

static int ih_install(struct ihook *h, void **slot, const char *sym, void *replace)
{
	u32 patch[4];
	u32 *t;
	int i, ret;

	memset(h, 0, sizeof(*h));
	h->sym = sym;
	h->replace = replace;
	h->target = ih_lookup(sym);
	if (!h->target) {
		if (log_hits) pr_info(DRV ": ihook %s: symbol not found\n", sym);
		return -ENOENT;
	}
	if (!ih_patch_arr) {
		if (log_hits) pr_info(DRV ": ihook %s: patch_text unavailable\n", sym);
		return -ENOSYS;
	}
	memcpy(h->backup, h->target, 16);
	if (ih_already_hooked(h->backup)) {
		if (log_hits) pr_info(DRV ": ihook %s: already hooked by someone else, skip\n", sym);
		return -EBUSY;
	}
	for (i = 0; i < 4; i++) {
		if (ih_is_pcrel(h->backup[i])) {
			if (log_hits) pr_info(DRV ": ihook %s: pcrel insn #%d, refuse\n", sym, i);
			return -EINVAL;
		}
	}

	/* 跳板：原 4 条 + 跳回 target+16 */
	h->tramp = p_module_alloc(PAGE_SIZE);
	if (!h->tramp)
		return -ENOMEM;
	memset(h->tramp, 0, PAGE_SIZE);
	t = (u32 *)h->tramp;
	for (i = 0; i < 4; i++)
		t[i] = h->backup[i];
	t[4] = 0x58000050u;            /* ldr x16, #8 */
	t[5] = 0xD61F0200u;            /* br  x16     */
	*(u64 *)&t[6] = (u64)h->target + 16;
	/* 先可执行，再刷 icache —— 顺序反了 CPU 可能取到还没刷新的空页。
	 * module_alloc 给的是 PAGE_KERNEL（不可执行）；这里失败就等于补丁打上去
	 * 也会在 CPU 取指时 SIGILL，所以必须当场放弃，不能只 warn 了事。 */
	if (p_set_memory_x((unsigned long)h->tramp, 1)) {
		pr_err(DRV ": ihook %s: set_memory_x failed, abort\n", sym);
		p_module_memfree(h->tramp);
		h->tramp = NULL;
		return -EIO;
	}
	flush_icache_range((unsigned long)h->tramp, (unsigned long)h->tramp + 32);
	*slot = h->tramp;

	/* 打补丁：ldr x16,#8 ; br x16 ; .quad replace */
	patch[0] = 0x58000050u;
	patch[1] = 0xD61F0200u;
	*(u64 *)&patch[2] = (u64)replace;
	ret = ih_write4(h->target, patch);
	if (ret) {
		if (log_hits) pr_info(DRV ": ihook %s: patch failed (%d), rollback\n", sym, ret);
		ih_write4(h->target, h->backup);
		p_set_memory_nx((unsigned long)h->tramp, 1);
		p_module_memfree(h->tramp);
		h->tramp = NULL;
		*slot = NULL;
		return -EIO;
	}
	h->installed = true;
	if (log_hits) pr_info(DRV ": ihook %s installed at %px -> %px\n", sym, h->target, replace);
	return 0;
}

/* handler 返回 0 = 交给原函数；非 0 = 直接把这个值返回给调用者。
 * inline hook 在 syscall 入口触发，current 就是发起调用的进程，所以
 * uid_is_app() 判的是调用方；参数在 pt_regs->regs[] 里，位置同 kprobe 版。
 */
long ih_kill_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	atomic64_inc(&n_kill);
	return -ESRCH;
}

long ih_tkill_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	atomic64_inc(&n_kill);
	return -ESRCH;
}

long ih_tgkill_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[2] != 0)
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[1]))
		return 0;
	atomic64_inc(&n_kill);
	return -ESRCH;
}

long ih_attr_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_attr || !r || !uid_is_app())
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	atomic64_inc(&n_attr);
	return -ESRCH;
}

static struct ihook ih_kill, ih_tkill, ih_tgkill, ih_attr;
static struct ihook ih_prctl_h, ih_fill_h;

static int __maybe_unused ihook_init(void)
{
	int ok = 0;

	if (!on_ihook)
		return 0;
	ih_patch_arr = (ih_patch_arr_fn)p_patch_text;
	if (!ih_patch_arr) {
		if (log_hits) pr_info(DRV ": ihook: no patch_text, fall back to kprobe\n");
		return 0;
	}
	if (!ih_install(&ih_kill,   &ih_kill_ptr,   "__arm64_sys_kill",          (void *)ih_kill_thunk))
		ok++;
	if (!ih_install(&ih_tkill,  &ih_tkill_ptr,  "__arm64_sys_tkill",         (void *)ih_tkill_thunk))
		ok++;
	if (!ih_install(&ih_tgkill, &ih_tgkill_ptr, "__arm64_sys_tgkill",        (void *)ih_tgkill_thunk))
		ok++;
	if (!ih_install(&ih_attr,   &ih_attr_ptr,   "__arm64_sys_sched_getattr", (void *)ih_attr_thunk))
		ok++;
	if (log_hits) pr_info(DRV ": ihook %d/4 installed\n", ok);
	return ok;
}

/*
 * 还原失败时的保命做法：把入口改成直接跳 tramp（tramp 里有原 4 条指令 +
 * 回 target+16）。tramp 是 module_alloc 的独立内存，模块卸载后仍然有效，
 * 所以不会出现「跳进已释放模块代码」那种必崩，最多是 hook 失效。
 */
static int __maybe_unused ihook_exit(void)
{
	struct ihook *hs[6];
	int bad = 0, i;

	/* 六个都要还原：漏一个，模块卸载后那条补丁就跳进已释放的内存 */
	hs[0] = &ih_attr;   hs[1] = &ih_tgkill; hs[2] = &ih_tkill;
	hs[3] = &ih_kill;   hs[4] = &ih_prctl_h; hs[5] = &ih_fill_h;
	for (i = 0; i < 6; i++) {
		struct ihook *h = hs[i];
		u32 safe[4];

		if (!h->installed)
			continue;
		if (ih_write4(h->target, h->backup)) {
			safe[0] = 0x58000050u;
			safe[1] = 0xD61F0200u;
			*(u64 *)&safe[2] = (u64)h->tramp;
			ih_write4(h->target, safe);
			pr_err(DRV ": ihook %s restore failed, repatched to tramp\n", h->sym);
			bad++;
			continue;
		}
		h->installed = false;
		if (log_hits) pr_info(DRV ": ihook %s restored\n", h->sym);
		if (h->tramp) {
			p_set_memory_nx((unsigned long)h->tramp, 1);
			p_module_memfree(h->tramp);
			h->tramp = NULL;
		}
	}
	return bad;
}

/* ---------- 8. 从 /proc/modules 与 /proc/kallsyms 里抹掉自己 ---------- */
/*
 * 学 susfs 的做法：这两个文件是模块最容易露馅的地方。
 *   /proc/modules  -> m_show() 每模块一行
 *   /proc/kallsyms -> s_show() 每符号一行，模块符号带 [模块名]
 *
 * 为什么用 kprobe 而不是 inline hook：要改的是「原函数写完 buf 之后」的内容，
 * inline hook 只能在入口拦，没有 post 时机。
 *
 * 为什么不直接照抄 susfs：它删的是它自己关心的行，删不到 mymod。
 * 但我们也不硬来 —— 先看入口是不是已经被别人 hook 过（它可能已经挂了），
 * 是就跳过，不叠加、不破坏。
 */
static bool on_hide_self = true;

static char my_self_name[MODULE_NAME_LEN];

static bool mem_has(const char *hay, size_t n, const char *needle)
{
	size_t k = strlen(needle), i;

	if (!k || n < k)
		return false;
	for (i = 0; i + k <= n; i++)
		if (!memcmp(hay + i, needle, k))
			return true;
	return false;
}

/* 入口已经是 ldr x16,#8 ; br x16 —— 别人挂过了 */
static bool sym_already_hooked(void *addr)
{
	u32 a, b;

	if (!addr)
		return true;
	a = *(u32 *)addr;
	b = *((u32 *)addr + 1);
	return (a & 0xFF00001Fu) == 0x58000010u && (b & 0xFFFFFC1Fu) == 0xD61F0000u;
}

static DEFINE_PER_CPU(size_t, self_start);

static void self_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m;

	if (!on_hide_self || !regs || !my_self_name[0])
		return;
	m = (struct seq_file *)regs->regs[0];
	if (!m || !m->buf || !m->count)
		return;
	/* 只处理本次 show 新增的那一行，不动 count（见 scrub_name 注释） */
	{
		size_t start = this_cpu_read(self_start);
		size_t n;

		if (start >= m->count || start >= m->size)
			return;
		n = m->count - start;
		if (n > m->size - start)
			return;
		if (scrub_name(m->buf + start, n, my_self_name, "kworker0") > 0)
			atomic64_inc(&n_self);
	}
}

/* 独立起点：m_show / s_show 只处理本次 show 新增的这一行，
 * 不去扫整块缓冲区（/proc/kallsyms 有几万行，全扫是 O(n^2)）。 */

static int self_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];

	this_cpu_write(self_start, (on_hide_self && m) ? m->count : 0);
	return 0;
}

static struct kprobe kp_mods = { .symbol_name = "m_show", .pre_handler = self_pre, .post_handler = self_post };
static struct kprobe kp_ksym = { .symbol_name = "s_show", .pre_handler = self_pre, .post_handler = self_post };

static int self_hide_init(void)
{
	int a = 0, b = 0;

	if (!on_hide_self)
		return 0;
	strscpy(my_self_name, THIS_MODULE->name, sizeof(my_self_name));

	if (!sym_already_hooked(ih_lookup("m_show")))
		a = register_kprobe(&kp_mods);
	if (!sym_already_hooked(ih_lookup("s_show")))
		b = register_kprobe(&kp_ksym);
	if (log_hits)
		pr_info(DRV ": self-hide modules=%d kallsyms=%d (name=%s)\n", a, b, my_self_name);
	return (a ? 0 : 1) + (b ? 0 : 1);
}

static void self_hide_exit(void)
{
	if (kp_mods.addr)
		unregister_kprobe(&kp_mods);
	if (kp_ksym.addr)
		unregister_kprobe(&kp_ksym);
}


/* ---------- 9. /proc/net/unix：吞掉 adbd 的 socket ---------- */
/*
 * 检测方判断「机器在被调试」，最直接的一条就是 /proc/net/unix 里有没有
 * adbd 的 socket（抽象名 @adb，或文件 socket /dev/socket/adbd）。
 * 属性那条路（init.svc.adbd / ro.debuggable）在内核碰不到，那是 userspace。
 */
static int unix_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];

	span_begin(SPAN_UNIX, m, on_adb);
	return 0;
}

static void unix_post(struct kprobe *p, struct pt_regs *regs, unsigned long flags)
{
	struct seq_file *m = (struct seq_file *)regs->regs[0];
	size_t start, len;

	if (!on_adb || !uid_is_app())
		return;
	if (!span_ok(SPAN_UNIX, m, &start, &len))
		return;
	if (!has_token(m->buf + start, len, "@adb", 4) &&
	    !has_token(m->buf + start, len, "adbd", 4))
		return;
	m->count = start;
	if (start < m->size)
		m->buf[start] = 0;
	atomic64_inc(&n_adb);
}

static struct kprobe kp_unix = { .symbol_name = "unix_seq_show",
				 .pre_handler = unix_pre,
				 .post_handler = unix_post };


static bool on_hide_proc = true;
module_param(on_hide_proc, bool, 0644);

/* ---------- 10. 访问通道（学 LinYu 的 supercall，但不建 /dev 节点） ---------- */
/*
 * LinYu 走 supercall + task_work_add，不建字符设备 —— /dev 节点本身就是痕迹。
 * 我们走 prctl：option 是 int，1..71 是标准值，用一个高位魔数当入口，
 * hook __arm64_sys_prctl，识别到就自己处理，否则放行。
 *
 * 用户态：syscall(SYS_prctl, MYMOD_MAGIC, cmd, arg, 0, 0)
 */
#define MYMOD_MAGIC 0x4D794D64   /* 'MyMd' */
#define MC_STATUS   1
#define MC_SWITCH   2
#define MC_HIDEPID  3

struct mymod_status {
	u32 ver;
	u32 flags;
	u64 n_map, n_comm, n_stat, n_tcp, n_kill, n_attr, n_self, n_adb, n_hidepro;
	u32 ihook_cnt;
	u32 hide_pids;
};

#define HIDE_MAX 64
static pid_t hide_pids[HIDE_MAX];
static int hide_pid_cnt;
static DEFINE_SPINLOCK(hide_lock);
static atomic64_t n_hidepro;

static bool pid_in_table(pid_t pid)
{
	unsigned long fl;
	bool hit = false;
	int i;

	/* 写侧在 prctl 里用 spin_lock_irqsave，读侧（filldir 上下文）也得加锁，
	 * 否则 64 位读在 32 位写的中途被撕裂 */
	spin_lock_irqsave(&hide_lock, fl);
	for (i = 0; i < hide_pid_cnt; i++)
		if (hide_pids[i] == pid) {
			hit = true;
			break;
		}
	spin_unlock_irqrestore(&hide_lock, fl);
	return hit;
}

static long m_status(unsigned long uarg)
{
	struct mymod_status st;

	memset(&st, 0, sizeof(st));
	st.ver = 2;
	st.flags = (on_maps ? 1u : 0u) | (on_comm ? 2u : 0u) |
		   (on_status ? 4u : 0u) | (on_tcp ? 8u : 0u) |
		   (on_kill ? 16u : 0u) | (on_attr ? 32u : 0u) |
		   (on_hide_self ? 64u : 0u) | (on_adb ? 128u : 0u) |
		   (on_hide_proc ? 256u : 0u) |
		   ((ih_patch_arr && on_ihook) ? 512u : 0u);
	st.n_map = atomic64_read(&n_map);
	st.n_comm = atomic64_read(&n_comm);
	st.n_stat = atomic64_read(&n_stat);
	st.n_tcp = atomic64_read(&n_tcp);
	st.n_kill = atomic64_read(&n_kill);
	st.n_attr = atomic64_read(&n_attr);
	st.n_self = atomic64_read(&n_self);
	st.n_adb = atomic64_read(&n_adb);
	st.n_hidepro = atomic64_read(&n_hidepro);
	st.ihook_cnt = (ih_kill.installed ? 1u : 0u) + (ih_tkill.installed ? 1u : 0u) +
		       (ih_tgkill.installed ? 1u : 0u) + (ih_attr.installed ? 1u : 0u);
	{
		unsigned long fl;

		spin_lock_irqsave(&hide_lock, fl);
		st.hide_pids = (u32)hide_pid_cnt;
		spin_unlock_irqrestore(&hide_lock, fl);
	}
	if (copy_to_user((void __user *)uarg, &st, sizeof(st)))
		return -EFAULT;
	return 0;
}

static long m_switch(unsigned long arg)
{
	u32 field = (u32)(arg >> 16);
	bool v = (arg & 0xFFFF) != 0;

	switch (field) {
	case 0: on_maps = v; break;
	case 1: on_comm = v; break;
	case 2: on_status = v; break;
	case 3: on_tcp = v; break;
	case 4: on_kill = v; break;
	case 5: on_attr = v; break;
	case 6: on_hide_self = v; break;
	case 7: on_adb = v; break;
	case 8: on_hide_proc = v; break;
	default: return -EINVAL;
	}
	return 0;
}

long ih_prctl_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;
	int cmd;
	unsigned long arg3;

	if (!r)
		return 0;
	if ((int)r->regs[0] != MYMOD_MAGIC)
		return 0;
	/* 只有 root/system 能走这条通道；app 调了直接当非法参数打发，
	 * 否则任何应用都能 MC_SWITCH 把隐藏关掉 */
	if (uid_is_app())
		return -EPERM;
	cmd = (int)r->regs[1];
	arg3 = (unsigned long)r->regs[2];

	switch (cmd) {
	case MC_STATUS:
		return m_status(arg3);
	case MC_SWITCH:
		return m_switch(arg3);
	case MC_HIDEPID:
		{
			unsigned long fl;
			long ret = 0;

			if ((long)arg3 <= 0)
				return -EINVAL;
			spin_lock_irqsave(&hide_lock, fl);
			if (hide_pid_cnt >= HIDE_MAX)
				ret = -ENOSPC;
			else
				hide_pids[hide_pid_cnt++] = (pid_t)arg3;
			spin_unlock_irqrestore(&hide_lock, fl);
			return ret;
		}
	default:
		return -EINVAL;
	}
}

/* ---------- 11. 进程隐藏（filldir64） ---------- */
/*
 * LinYu 用 proc_pid_readdir replay；我们直接挂 filldir64 —— 目录项写进
 * user buffer 的最后一站，拦住就等于没出现过，不用回退 ctx->pos，也就没有死循环。
 * thunk 约定：handler 返回 0 = 走原函数；返回 1 = 吞掉（直接返回 0）
 */
static bool name_is_hidden(const char *name, int namlen)
{
	char buf[16];
	pid_t pid;
	struct pid *p;
	struct task_struct *t;
	bool hit = false;

	if (namlen <= 0 || namlen >= (int)sizeof(buf))
		return false;
	memcpy(buf, name, namlen);
	buf[namlen] = 0;
	if (kstrtoint(buf, 10, &pid) || pid <= 0)
		return false;
	if (pid_in_table(pid))
		return true;
	rcu_read_lock();
	p = find_vpid(pid);
	if (p) {
		t = pid_task(p, PIDTYPE_PID);
		if (t) {
			char comm[TASK_COMM_LEN];

			read_comm(t, comm);
			hit = has_sus(comm, strlen(comm)) || !strncmp(comm, "adb", 3);
		}
	}
	rcu_read_unlock();
	return hit;
}

long ih_filldir_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;
	const char *name;
	int namlen;

	if (!on_hide_proc || !r || !uid_is_app())
		return 0;
	name = (const char *)r->regs[1];
	namlen = (int)r->regs[2];
	if (!name || namlen <= 0)
		return 0;
	if (!name_is_hidden(name, namlen))
		return 0;
	atomic64_inc(&n_hidepro);
	return 1;
}

void *ih_prctl_ptr   __attribute__((used));
void *ih_filldir_ptr __attribute__((used));
extern void ih_prctl_thunk(void);
extern void ih_filldir_thunk(void);
__asm__(
	IH_THUNK(prctl, 5)
	IH_THUNK_SWALLOW(filldir, 6)
);

/* ---------- 注册 ---------- */
static struct kprobe kp_comm = { .symbol_name = "proc_task_name", .pre_handler = comm_pre, .post_handler = comm_post };
static struct kprobe kp_stat = { .symbol_name = "proc_pid_status", .pre_handler = status_pre, .post_handler = status_post };
static struct kprobe kp_tcp  = { .symbol_name = "tcp4_seq_show", .pre_handler = tcp_pre, .post_handler = tcp_post };
static struct kprobe kp_tcp6 = { .symbol_name = "tcp6_seq_show", .pre_handler = tcp_pre, .post_handler = tcp_post };
static struct kprobe kp_kill   = { .symbol_name = "__arm64_sys_kill",   .pre_handler = kill_pre,   .post_handler = kill_post };
static struct kprobe kp_tkill  = { .symbol_name = "__arm64_sys_tkill",  .pre_handler = tkill_pre,  .post_handler = tkill_post };
static struct kprobe kp_tgkill = { .symbol_name = "__arm64_sys_tgkill", .pre_handler = tgkill_pre, .post_handler = tgkill_post };
static struct kprobe kp_attr   = { .symbol_name = "__arm64_sys_sched_getattr", .pre_handler = attr_pre, .post_handler = attr_post };

/* 照 fgetpriority：删 sysfs 前先存父节点，恢复时才放得回原位 */
static struct kobject *mymod_parent_backup;

/* LinYu 式：先探后装。
 * 探不到符号就不注册 —— 一个装不上的入口留在体系里只会增加不确定行为。
 */
static bool sym_present(const char *name)
{
	return kp_lookup(name) != 0;
}

static int arm(struct kprobe *kp)
{
	if (!kp->symbol_name || !sym_present(kp->symbol_name))
		return -ENOENT;
	return register_kprobe(kp);
}

/* LinYu 式：失败即回滚。返回错误前先把已装的全部收回，不留半个模块。 */
static void disarm_all(void)
{
	struct kprobe *all[] = {
		&kp_comm, &kp_stat, &kp_tcp, &kp_tcp6, &kp_unix,
		&kp_kill, &kp_tkill, &kp_tgkill, &kp_attr,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(all); i++)
		if (all[i]->addr)
			unregister_kprobe(all[i]);
}

static int __init mymod_init(void)
{
	int crit_fail = 0, soft_fail = 0;

	/*
	 * 分组思路（学 LinYu 的「每层独立降级」）：
	 *
	 *   探活层 —— kill / tkill / tgkill / sched_getattr
	 *     只改 syscall 的返回值，不碰任何共享缓冲，天然安全。
	 *     四个全装不上才认为模块没有意义。
	 *
	 *   改 buf 层 —— comm / TracerPid / tcp / tcp6 / unix
	 *     要在 seq_file 缓冲里动字节，属于高风险项。
	 *     任何一个装不上，只把对应开关关掉，模块照常加载。
	 */
	if (arm(&kp_kill))
		crit_fail++;
	if (arm(&kp_tkill))
		crit_fail++;
	if (arm(&kp_tgkill))
		crit_fail++;
	if (arm(&kp_attr))
		crit_fail++;

	if (crit_fail >= 4) {
		pr_err(DRV ": probe layer unavailable, refuse to load\n");
		disarm_all();
		return -ENODEV;
	}

	if (arm(&kp_comm)) {
		soft_fail++;
		on_comm = false;
	}
	if (arm(&kp_stat)) {
		soft_fail++;
		on_status = false;
	}
	if (arm(&kp_tcp)) {
		soft_fail++;
		on_tcp = false;
	}
	if (arm(&kp_tcp6))
		soft_fail++;
	if (arm(&kp_unix)) {
		soft_fail++;
		on_adb = false;
	}

	if (log_hits)
		pr_info(DRV ": armed probe=%d/4 buf-fail=%d uid>=%u\n",
			4 - crit_fail, soft_fail, uid_min);

	/* 从 sysfs 摘掉 /sys/module/mymod（与 fgetpriority 同做法） */
	mymod_parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);

	/* 自身隐藏：/proc/modules(m_show) 与 /proc/kallsyms(s_show) */
	self_hide_init();

	return 0;
}

static void __exit mymod_exit(void)
{
	self_hide_exit();

	/* 卸载前放回原位（用备份的父节点，不是 kernel_kobj） */
	if (kobject_add(&THIS_MODULE->mkobj.kobj, mymod_parent_backup, "%s", THIS_MODULE->name))
		pr_err(DRV ": kobject_add failed on exit (sysfs entry not restored)\n");
	/* 只注销真正装上的：对未注册的 kprobe 调 unregister 会触发 WARN，
	 * 那条 WARN 落在 dmesg 里本身就是一条「有人动过内核」的线索。 */
	disarm_all();
	if (log_hits)
		pr_info(DRV ": masks map=%lld comm=%lld status=%lld tcp=%lld\n",
			(long long)atomic64_read(&n_map), (long long)atomic64_read(&n_comm),
			(long long)atomic64_read(&n_stat), (long long)atomic64_read(&n_tcp));
}

module_init(mymod_init);
module_exit(mymod_exit);

MODULE_LICENSE("GPL");

MODULE_AUTHOR("local");
MODULE_DESCRIPTION("runtime hide: maps/smaps/comm/TracerPid/tcp/tcp6/liveness");
MODULE_VERSION("2.5-ddk-linyu");
