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
#include <linux/jump_label.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/kobject.h>
#include <linux/proc_fs.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/errno.h>
#include <linux/sched/task.h>
#include <asm/set_memory.h>
#include <asm/cacheflush.h>
#include <asm/pgtable.h>
#include <asm/pgtable-prot.h>
#include <asm/tlbflush.h>
#include <linux/moduleloader.h>
#include <linux/kallsyms.h>
#include <linux/namei.h>
#include <linux/socket.h>
#include <linux/uaccess.h>
#include <linux/path.h>
#include "shadow_dbi.h"
#include "shadow_ghost.h"

#define DRV "mymod"

/* 启动期日志门控：默认关，dmesg 里不留 mymod 的初始化痕迹。
 * 为什么：dmesg 是第三条泄漏通道（实测能 grep 到 3 处 mymod）；虽然
 * dmesg_restrict=1 挡住普通 App，但拿到 root 的检测方一次 dmesg 就全看到。
 * handover 那几条故意不走这个宏 —— 面板要靠它读状态。 */
static bool on_log __read_mostly;
#define DRV_LOG(fmt, ...) \
	do { if (on_log) pr_info(DRV ": " fmt, ##__VA_ARGS__); } while (0)

/* 计数器：per-CPU 而不是 atomic64。
 *
 * 为什么：这些计数器全在热路径上（seq_show 每行、syscall hook 每次命中、
 * readdir 每项）。atomic64 在多核上反复写同一个缓存行 → cache bouncing，
 * 是移动端功耗里最隐性的一笔。改成 this_cpu_inc 后是「本核内存加一」，
 * 无原子前缀、无跨核同步；读的时候（只在 ioctl 里）遍历各核求和。
 * 代价：各核数据可能瞬时不一致，对这些统计量无所谓。 */
enum {
	C_TOTAL, C_MAP, C_COMM, C_STAT, C_TCP, C_ADB,
	C_CONNECT, C_KILL, C_TKILL, C_TGKILL, C_ATTR, C_HIDEPRO, C_NR
};
static DEFINE_PER_CPU(u64, mymod_cnts[C_NR]);

/* 【调用约束】CNT_INC 只允许在进程上下文调用。
 *
 * arm64 上 this_cpu_inc 展开是 ldr/add/str 三条指令，不是单条原子操作：
 * 同一 CPU 上如果中断上下文和进程上下文同时加同一个 per-CPU 变量，
 * 中间的更新会丢一次。丢的只是统计精度，不会崩，但没有意义。
 *
 * v7.51 已逐点核过（21 处）：除 maps_pre 的 C_TOTAL 原来在 in_interrupt()
 * 判断之前、现已挪到门控之后，其余全部位于 uid_is_app() 门控之后
 * （该函数在中断上下文直接返回 false），或位于 seq_show / readdir / open
 * 这类只可能在进程上下文执行的路径。新增计数点时按这条自行核对。 */
#define CNT_INC(i)	this_cpu_inc(mymod_cnts[i])

/* 各核求和。调用方只有 ioctl / 卸载日志，都在进程上下文，不在热路径。
 *
 * 【为什么不需要 CPU 热插拔保护】DEFINE_PER_CPU 的静态变量在启动期就按
 * cpu_possible_mask 一次性分配好，CPU 下线不回收这块内存；for_each_possible_cpu
 * 走的是只读的 possible 掩码，不会出现野指针，也不会漏掉已下线核的历史计数。
 * 6.6 里也没有 get_online_cpus() 了，cpus_read_lock() 在这里同样不需要。
 *
 * 【为什么要 READ_ONCE】写侧是 this_cpu_inc，读侧可能在别的 CPU 上与它并发。
 * 对齐的 u64 单次加载不会撕裂，但要防编译器把这次读拆成两次。
 */
static u64 cnt_get(int i)
{
	u64 sum = 0;
	int cpu;

	/* 现有三个调用点都是枚举常量，这一句拦不到东西；
	 * 留着是为了以后有人接了用户态下标：越界读的是 per-CPU 区后面的
	 * 内核内存，几行比较换掉一次可能的崩，值。 */
	if (i < 0 || i >= C_NR)
		return 0;

	for_each_possible_cpu(cpu)
		sum += READ_ONCE(per_cpu(mymod_cnts, cpu)[i]);
	return sum;
}

static bool on_maps __read_mostly = true;
static bool on_status __read_mostly = true;
static bool on_tcp __read_mostly = true;

/* opentrace 的开关与状态。
 * 必须声明在 prctl 处理器之前 —— MC_TRACE_PID 分支要用它们，
 * 放到文件后半部分会报 use of undeclared identifier（v7.32 第一次编译就栽在这）。 */
static bool on_open_trace;
/* jump label：开关默认关时把热路径上的分支改写成 nop，连读 bool 的内存访问都省掉。
 * on_open_trace 挂在 openat2 一类高频路径上，用 static_branch 读。 */
DEFINE_STATIC_KEY_FALSE(mymod_open_trace_key);
#define OPEN_TRACE_ON()	static_branch_unlikely(&mymod_open_trace_key)
static pid_t trace_tgid;        /* 0 = 不跟踪任何进程 */
static unsigned long trace_window;
static int trace_budget;

/* 门槛从 10000 降到 2000。
 *
 * 【为什么要改】原来的 10000 只保住 App（uid 10202 这类）。实测发现
 * adb shell 是 uid 2000，直接落在保护范围外：它能读 /proc/net/tcp 里的
 * 38888、/proc/net/unix 里的 frida，也能直连端口 —— 等于对 shell 不设防。
 *
 * 2000 是 Android 的 shell 用户，比它更低的是 system(1000) 和 root(0)：
 * 那些进程高频 kill/connect，放进来风险高，而且它们本来也不该被拦。
 * 定在 2000 之后，shell 与 App 同受保护，system 及以上不受影响。 */
static unsigned int uid_min = 2000;

/* 白名单 uid：这些进程即便 uid >= uid_min 也不做隐藏、不拦 connect。
 *
 * 存在理由：本机 proot（DSH 容器）跑在自己的 App uid 下（实测 10376），
 * 满足 uid >= uid_min 的条件，于是被自己的 connect 层挡住了 ——
 * frida 客户端连 127.0.0.1:38888 直接 ECONNREFUSED，隐藏把自己人一起埋了。
 *
 * config 写法：allow_uid=10376,10474（逗号分隔，最多 8 个）。
 * 只影响「是否把它当要防的 app」，不影响它是被隐藏的目标。 */
static unsigned int allow_uids[8];
static int allow_uid_n;

static bool on_adb __read_mostly = true;

static bool log_hits __read_mostly;

/* connect 拦截：挡端口探测 */
static bool on_connect __read_mostly = true;



static const char *const sus_tokens[] = {
	"frida", "gum-js", "gum_j", "gumjs", "xposed", "lspd", "riru", "magisk", "zygisk",
	"linject",
};

/* 保护名单：进程名精确匹配（逗号分隔）。
 * 为什么需要：frida server 为了躲检测会改名（2026-12-15 起是 fs19，之前是 fs18），
 * sus_tokens 里的特征串一个都不命中，vpid_is_ours() 就认为"不是自己人"，
 * kill 探活直接放行 —— 改名躲了检测方，也躲了自己的模块。
 * 解法：把实际用的名字显式列进来，由 load.sh 从 config 传入。 */
static char protect_comm_buf[64] = "fs19";
static char *protect_comm = protect_comm_buf;
static int protect_pid;

/* 端口不再写死：从 config 的 hide_ports 读，init 时预转成 /proc/net/tcp
 * 里那种大写十六进制串，运行时只做 memcmp（kprobe 上下文里不能 snprintf）。 */
#define MAX_HIDE_PORTS 8
static unsigned short hide_ports[MAX_HIDE_PORTS] = { 27042, 27043, 38888 };
static char hide_hex[MAX_HIDE_PORTS][5] = { "69A2", "69A3", "97E8" };
static int hide_port_cnt = 3;


static void load_config(void);

static bool comm_in_list(const char *comm, const char *list)
{
	const char *p = list;
	size_t cl;

	if (!comm || !list || !*list)
		return false;
	cl = strlen(comm);
	while (p && *p) {
		const char *e = strchr(p, ',');
		size_t len = e ? (size_t)(e - p) : strlen(p);
		if (len == cl && !memcmp(p, comm, cl))
			return true;
		p = e ? e + 1 : NULL;
	}
	return false;
}

/* kretprobe 用的状态：entry 存 m 和旧 count，ret 用差值拿到「这次写了什么」。
 * 每条调用一份（ri->data），不进全局，天然线程安全。
 */
struct seq_state {
	struct seq_file *m;
	size_t old_count;
	bool hit;
};

struct saved_ctx {
	struct vm_area_struct *vma;
	struct file *file;
	bool swapped;
	size_t count;
	unsigned long stamp;	/* pre 时刻的 jiffies，用于识别 pre/post 失配 */
};
static DEFINE_PER_CPU(struct saved_ctx, ctx);

/* 这里刻意用 noinline，不是随手写的。
 *
 * 实测（v7.2）：写成 static inline 时，编译器把这个循环内联进每一个
 * 调用点 —— uid_is_app() 被 14 个 handler 调用，于是 8 次数组比较在
 * 14 个地方各展开一份，每个 handler 多出 248~272 字节，.text 从 10.2KB
 * 涨到 14.3KB，整个 ko 从 62KB 涨到 74KB。
 *
 * 改成 noinline 后全局只留一份代码，代价是每次判断多一次函数调用
 * （几纳秒，在 kprobe handler 里可忽略）。体积换回来的收益更值。
 *
 * 第一行的 allow_uid_n == 0 快速路径同样重要：绝大多数机器不配白名单，
 * 那就不必进循环。 */
static noinline bool uid_allowed(unsigned int u)
{
	int i;

	if (!allow_uid_n)
		return false;
	for (i = 0; i < allow_uid_n; i++)
		if (allow_uids[i] == u)
			return true;
	return false;
}

static inline bool uid_is_app(void)
{
	unsigned int u;
	/* 中断上下文里 current 不代表「谁在读」，直接放行到不改写的分支，
	 * 避免拿一个无意义 uid 去决定要不要动 seq_file 缓冲。 */
	if (in_interrupt())
		return false;
	u = from_kuid_munged(current_user_ns(), current_uid());
	if (uid_allowed(u))
		return false;
	return u >= uid_min;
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

static bool has_sus(const char *s, size_t len)
{
	int i;
	/* len < 4 不可能命中：sus_tokens 里最短的是 "riru" / "lspd"（4 字节）。
	 * 往列表里加更短的词时，这里的下限要跟着改。 */
	if (!s || len < 4)
		return false;
	for (i = 0; i < ARRAY_SIZE(sus_tokens); i++) {
		const char *t = sus_tokens[i];
		size_t tl = strlen(t), j;
		if (tl > len)
			continue;
		for (j = 0; j + tl <= len; j++) {
			/* 先比首字节：comm 里绝大多数位置第一次比较就失败，
			 * 省掉 memcmp 的调用开销和后面几个字节的读取。 */
			if (s[j] != t[0])
				continue;
			if (!memcmp(s + j, t, tl))
				return true;
		}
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

/* 这一行里有没有我们藏起来的端口（hex 形态） */
static bool line_has_hidden_port(const char *s, size_t len)
{
	int i;

	for (i = 0; i < hide_port_cnt; i++)
		if (has_token(s, len, hide_hex[i], 4))
			return true;
	return false;
}

/* 数字端口是否在隐藏名单里 */
static bool port_is_hidden(unsigned short p)
{
	int i;

	for (i = 0; i < hide_port_cnt; i++)
		if (hide_ports[i] == p)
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

	s->vma = NULL;
	s->file = NULL;
	s->swapped = false;
	if (!on_maps || !vma || !uid_is_app())
		return 0;
	/* 计数放在门控之后。原来在最前面，那时还没排除 in_interrupt()：
	 * arm64 上 this_cpu_inc 是 ldr/add/str 三条指令，中断上下文和进程上下文
	 * 抢同一个 per-CPU 变量就会丢计数。挪下来之后两侧都是进程上下文。 */
	CNT_INC(C_TOTAL);

	/* 只处理「进程读自己的 maps」。
	 *
	 * 为什么加这一条：frida 在 attach 时会去读目标进程的
	 * /proc/<pid>/maps，那条路径上 current->mm 是 frida 的、vma 是目标的。
	 * 我们按文件名字把它正在处理的注入段摘掉，frida 的索引就乱了，
	 * 连带着把它管理的进程状态也弄坏 —— 实测开着 frida 时其他 App 会
	 * SEGV（sp=0 lr=0，栈被跳飞）。
	 *
	 * 我们真正要挡的只有一件事：App 读**自己的** maps 时看不到注入库。
	 * 跨进程读（要么检测软件有 ptrace 权限，要么 frida 自己在干活）
	 * 本来就不该由我们替它藏，放行。
	 *
	 * current->mm 在 kernel thread 里是 NULL，那种情况也放行。 */
	if (!current->mm || vma->vm_mm != current->mm)
		return 0;

	if (!vma_is_sus(vma))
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
	CNT_INC(C_MAP);
}

/* ---------- 2. comm ---------- */
/* ---------- 3. status: TracerPid ---------- */
static const char *const tracer_key = "TracerPid:";

static int status_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

static int status_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;
	size_t start, len, i, klen = strlen(tracer_key);

	if (!on_status || !uid_is_app() || !m || !m->buf)
		return 0;
	if (m->count <= s->old_count || s->old_count >= m->size)
		return 0;

	/* seq_file 写满一页会 flush 并重置 m->count，那时 old_count 比它大。
	 * 这种情况说明这次写的是从头开始的内容，区间就是 [0, count)。 */
	start = (m->count < s->old_count) ? 0 : s->old_count;
	len = m->count - start;
	if (!len || len < klen || memcmp(m->buf + start, tracer_key, klen))
		return 0;

	/* 把冒号后面第一个非零数字到换行前全部改 0 */
	for (i = klen; i < len; i++) {
		char c = m->buf[start + i];
		if (c == '\n')
			break;
		if (c >= '0' && c <= '9')
			m->buf[start + i] = '0';
	}
	CNT_INC(C_STAT);
	return 0;
}


/* ---------- 4. tcp: 吞掉 27042/27043 ---------- */
static int tcp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

/* 函数已返回：m->count 里已经写进这次那一行，从末尾往回找行首截掉 */
static int tcp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;
	size_t start, len, e;

	if (!on_tcp || !uid_is_app() || !m || !m->buf)
		return 0;
	if (m->count <= s->old_count || s->old_count >= m->size)
		return 0;

	start = (m->count < s->old_count) ? 0 : s->old_count;
	len = m->count - start;
	if (!len)
		return 0;
	/* 端口从 config 读（hide_ports），不再写死 */
	if (!has_sus(m->buf + start, len) &&
	    !line_has_hidden_port(m->buf + start, len))
		return 0;

	/* 往后找行尾，把这一整行切掉 */
	e = start;
	while (e < m->count && m->buf[e] != '\n')
		e++;
	if (e < m->count)
		e++;			/* 连换行一起切 */
	m->count = start;
	(void)e;
	CNT_INC(C_TCP);
	return 0;
}


/* connect 段的计数器：它在这个文件里比 kill 段出现得早，单独声明 */


/* 前向声明：跳转目标定义在 kill 段，这里先用 */
static noinline __nocfi long stub_econnrefused(void *a);

/* ---------- connect：挡端口探测 ---------- */
/*
 * 这一层原来只有 inline hook 版本（ih_connect_handler），而 inline hook
 * 需要 on_ihook=1 才会安装。默认 on_ihook=0，ihook_init 第一行就返回，
 * 所以 connect hook 从来没挂上过 —— 2026-12-09 实测：App 与 adb shell
 * 用 nc -z 127.0.0.1 38888 都是 rc=0，端口探测一路畅通。
 *
 * 【为什么不 hook __arm64_sys_connect】
 * 那条路要读用户态的 sockaddr，只能用 copy_from_user —— 而 pre_handler
 * 跑在 BRK 异常上下文，走缺页路径会卡死（v6.3 的教训）。想换
 * copy_from_user_nofault 也不行：实测 __ksymtab 里没有它，模块调不到。
 *
 * 【为什么 hook tcp_v4_connect / tcp_v6_connect】
 * 这两个函数拿到的 uaddr 已经是内核态地址（用户态那份早已拷贝过来），
 * 直接读内存是安全的，不需要任何 copy_from_user。
 * 而且它们不是 syscall wrapper —— 参数直接在寄存器里，不用再解一层 pt_regs。
 *
 * sockaddr_in 与 sockaddr_in6 的端口都在偏移 2，两字节大端，所以同一个
 * handler 能同时处理 IPv4 和 IPv6。
 */
static int connect_pre(struct kprobe *p, struct pt_regs *regs)
{
	unsigned char *sa;
	unsigned short port;

	if (!on_connect || !uid_is_app())
		return 0;

	/* tcp_v4_connect(struct sock *sk, struct sockaddr *uaddr, int addr_len)
	 * x0=sk  x1=uaddr  x2=addr_len，都是直接参数 */
	sa = (unsigned char *)regs->regs[1];
	if (!sa)
		return 0;
	/* 必须是指向内核的指针：用户态地址在这里出现说明判断有误，直接放行 */
	if ((unsigned long)sa < 0xffff000000000000UL)
		return 0;
	if ((int)regs->regs[2] < 4)
		return 0;

	port = ((unsigned short)sa[2] << 8) | (unsigned short)sa[3];
	if (!port_is_hidden(port))
		return 0;

	CNT_INC(C_CONNECT);
	/* 对调用方等价于「这个端口没有服务在听」 */
	instruction_pointer_set(regs, (unsigned long)stub_econnrefused);
	return 1;
}

static struct kprobe kp_connect = {
	.symbol_name = "tcp_v4_connect",
	.pre_handler = connect_pre,
};

static struct kprobe kp_connect6 = {
	.symbol_name = "tcp_v6_connect",
	.pre_handler = connect_pre,
};

/* ---------- 5. 探活层 ---------- */
/*
 * 名字已经改成 kworker 了，但检测方还有两招最便宜的：
 *   kill(pid, 0)       —— 一问就知道还在
 *   sched_getattr(pid) —— 调度属性能反推「有人提权在跑」
 * 这里把这两招对自家人掐掉。只有 sig==0 的探活会被拦，真发信号一律放行。
 */
static bool on_kill __read_mostly = true;
static bool on_attr __read_mostly = true;



/* ---------- 跳转目标 ----------
 *
 * 这四个函数是 kprobe pre_handler 里 instruction_pointer_set() 的落点。
 *
 * 为什么能这么干（v6.5-probe2 已在真机验证）：
 *   pre_handler 返回 1 时，ARM64 的 BRK 异常通过 ERET 返回，CPU 直接从
 *   新的 PC 继续，x0..x7 与 x30(LR) 都保持原状。所以跳到这里等于
 *   「原函数立即返回这个值」，它的函数体一行都不会执行。
 *
 * 对比之前两条走不通的路：
 *   v6.3 在 pre 里调 copy_from_kernel_nofault —— BRK 上下文里走缺页路径，
 *        看门狗复位。
 *   v6.4 在 post 里改 regs->regs[0] —— 那时 x0 还是参数不是返回值，
 *        把指针改成 -3，函数拿它解引用，锁死。
 *
 * 必须是 noinline 且独立地址；__nocfi 防止带 CFI 的内核在跳转时做类型校验。
 */
static noinline __nocfi long stub_esrch(void *a)
{
	return -ESRCH;
}

/* connect 用：对调用方等价于「这个端口没有服务在听」 */
static noinline __nocfi long stub_econnrefused(void *a)
{
	return -ECONNREFUSED;
}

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
	/* find_get_pid 会持引用，pid 在 put_pid 之前不会被释放。
	 * 之前用 find_vpid，返回的指针没有引用保护，从它返回到这里之间
	 * 目标 pid 可能正在被释放，pid_task 就会访问已释放内存 —— 检测软件
	 * 大量探测已退出 / 不存在的 pid 时一踩一个准，panic_on_oops=1 直接重启。
	 */
	p = find_get_pid(nr);
	if (!p)
		return false;
	rcu_read_lock();
	t = pid_task(p, PIDTYPE_PID);
	if (t) {
		read_comm(t, comm);
		hit = has_sus(comm, strlen(comm)) || comm_in_list(comm, protect_comm);
	}
	rcu_read_unlock();
	put_pid(p);
	return hit;
}

/* kill(pid, sig)：参数在用户 pt_regs 里，x0=pid x1=sig */
static int kill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	/* 三重门控，顺序按代价从低到高：
	 *   uid —— 系统进程（uid < uid_min）在这里就出去，绝不波及开机流程
	 *   pid —— 只认我们那一个目标
	 *   sig —— 只拦 kill -0（探活），别的信号照常走，免得影响正常功能
	 * 过了这三关才碰寄存器。 */
	if (!on_kill || protect_pid <= 0 || !r || !uid_is_app())
		return 0;
	if ((unsigned long)r < 0xffff000000000000UL)
		return 0;
	if ((pid_t)r->regs[0] != protect_pid)
		return 0;
	if ((int)r->regs[1] != 0)
		return 0;

	CNT_INC(C_KILL);
	instruction_pointer_set(regs, (unsigned long)stub_esrch);
	return 1;	/* 不单步、不进 post，函数体直接跳过 */
}

/* tkill(tid, sig) */
static int tkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	/* tkill(pid, sig)：参数位置与 kill 相同 */
	if (!on_kill || protect_pid <= 0 || !r || !uid_is_app())
		return 0;
	if ((unsigned long)r < 0xffff000000000000UL)
		return 0;
	if ((pid_t)r->regs[0] != protect_pid)
		return 0;
	if ((int)r->regs[1] != 0)
		return 0;

	CNT_INC(C_TKILL);
	instruction_pointer_set(regs, (unsigned long)stub_esrch);
	return 1;
}

/* tgkill(tgid, tid, sig)：sig 在 x2 */
static int tgkill_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	/* tgkill(tgid, pid, sig)：pid 在**第二个**位置，sig 在第三个。
	 * 这里写错一个下标就会拦错进程，所以单独写注释钉住。 */
	if (!on_kill || protect_pid <= 0 || !r || !uid_is_app())
		return 0;
	if ((unsigned long)r < 0xffff000000000000UL)
		return 0;
	if ((pid_t)r->regs[1] != protect_pid)
		return 0;
	if ((int)r->regs[2] != 0)
		return 0;

	CNT_INC(C_TGKILL);
	instruction_pointer_set(regs, (unsigned long)stub_esrch);
	return 1;
}

/* sched_getattr(pid, buf, size, flags)：目标进程的调度属性同样不让读 */
static int attr_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs->regs[0];

	/* sched_getattr(pid, uattr, size, flags)：只看第一个参数。
	 * 这里不需要判 sig —— 读属性本来就没有信号。 */
	if (!on_attr || protect_pid <= 0 || !r || !uid_is_app())
		return 0;
	if ((unsigned long)r < 0xffff000000000000UL)
		return 0;
	if ((pid_t)r->regs[0] != protect_pid)
		return 0;

	CNT_INC(C_ATTR);
	instruction_pointer_set(regs, (unsigned long)stub_esrch);
	return 1;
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
/* 拦截分支的约定（2026-12-15）：x9==1 表示「已处理且成功返回 0」。
 * 不能直接拿 0 当拦截值 —— 上一行 cbnz 已经把 0 当成「放行」了。
 * prctl 成功后用户态必须拿到 0，所以 handler 返回 1，这里翻成 0。
 * kill/tkill/connect 那几条只返回 -errno，不会用到 1，特判安全。
 * 标签用 .L<name>_ret：数字标签不能拼接成 5_ret 当符号名（汇编符号不能以数字开头）。 */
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
	#L ": cmp x9, #1\n"                                                   \
	"  b.ne .L" #n "_ret\n"                                               \
	"  mov  x9, #0\n"                                                     \
	".L" #n "_ret: mov x0, x9\n"                                          \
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
	/* 影子页的 do_mem_abort 跳板。标签 7（1-4 是探活，5 prctl，6 filldir）。
	 * 必须在这里用宏生成 —— ih_thunk.S 没进 Makefile（mymod-y 只有 main.o），
	 * 靠它的话 ih_abort_thunk 就是未定义符号，insmod 直接 ENOENT。 */
	IH_THUNK(abort, 7)
	IH_THUNK(connect, 8)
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
static bool on_ihook __read_mostly;

/* 为什么必须自己摘 /sys/module/mymod：
 *   SUSFS 的 hide_modules 只处理 /proc/modules 和 /proc/kallsyms，
 *   /sys/module 这一层它管不住（实测它自报 /sys/module rules=2 failed=3，
 *   落空的正是 mymod 和 susfs_guard_lkm）。fgetpriority / kernelsu 都是
 *   靠 kobject_del 自己摘的。
 * 摘掉之后不需要再 add 回来 —— 见 exit 里的说明。 */


typedef int (*ih_patch_arr_fn)(void *addrs[], u32 insns[], int cnt);
static ih_patch_arr_fn ih_patch_arr;

/*
 * ---------- BTI：清掉页的 guarded 属性 ----------
 *
 * ARM64 的 BTI 规定：任何 br 跳到的目标，第一条指令必须是 bti j/c。
 * 我们的跳板是 module_alloc 出来的裸页，没有 bti 标记；而目标函数入口
 * 被换成 br x16 之后，那条 br 过去就会触发 BTI 异常。内核 panic_on_oops=1，
 * 于是表现为「一装上就重启」。
 *
 * SUSFS 的做法是把这两页的 PTE_GP 位清掉（hk_inline_guard 就是干这个的，
 * 注释写得很清楚：「value alone is not writable」——要改的是页表项本身）。
 * 这里照做：装之前清、卸之后恢复。
 */
struct bti_guard {
	unsigned long page;
	pte_t *pte;
	pteval_t old;
	bool active;
};

static int bti_unguard(struct bti_guard *g, unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *pte;
	pteval_t val;

	memset(g, 0, sizeof(*g));
	g->page = addr & PAGE_MASK;

	pgd = pgd_offset_k(addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return -EFAULT;
	p4d = p4d_offset(pgd, addr);
	if (!p4d || p4d_none(*p4d) || p4d_bad(*p4d))
		return -EFAULT;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return -EFAULT;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return -EFAULT;
	pte = pte_offset_kernel(pmd, addr);
	if (!pte || pte_none(*pte))
		return -EFAULT;

	val = pte_val(*pte);
	g->pte = pte;
	g->old = val;
	g->active = true;

	if (!(val & PTE_GP))
		return 0;	/* 本来就没 guard，不用动 */

	set_pte(pte, __pte(val & ~(pteval_t)PTE_GP));
	flush_tlb_kernel_range(g->page, g->page + PAGE_SIZE);
	return 1;		/* 1 = 真的清掉了 */
}

static void bti_reguard(struct bti_guard *g)
{
	if (!g->active || !g->pte)
		return;
	g->active = false;
	if (!(g->old & PTE_GP))
		return;
	set_pte(g->pte, __pte(g->old));
	flush_tlb_kernel_range(g->page, g->page + PAGE_SIZE);
}

struct ihook {
	const char *sym;
	void *target;
	void *replace;
	u32 backup[4];
	void *tramp;
	bool installed;
	struct bti_guard g_tramp;
	struct bti_guard g_target;
};

/* 给汇编跳板读的 tramp 指针；used 防止被优化掉，汇编里只按名字引用 */
void *ih_kill_ptr   __attribute__((used));
void *ih_tkill_ptr  __attribute__((used));
void *ih_tgkill_ptr __attribute__((used));
void *ih_attr_ptr   __attribute__((used));
void *ih_abort_ptr  __attribute__((used));
void *ih_connect_ptr __attribute__((used));
void *ih_pidfd_ptr   __attribute__((used));

long ih_kill_handler(const struct pt_regs *regs);
long ih_tkill_handler(const struct pt_regs *regs);
long ih_tgkill_handler(const struct pt_regs *regs);
long ih_attr_handler(const struct pt_regs *regs);
long ih_abort_handler(unsigned long addr, unsigned int esr, struct pt_regs *uregs);
long ih_connect_handler(const struct pt_regs *regs);
long ih_pidfd_handler(const struct pt_regs *regs);
extern void ih_abort_thunk(void);
extern void ih_pidfd_thunk(void);
extern void ih_connect_thunk(void);
/* prctl 的 thunk / ptr 定义在文件末尾（__asm__ 块旁），ihook_init 在 1400 行就用，
 * 必须先声明，否则报 use of undeclared identifier。 */
extern void *ih_prctl_ptr;
extern void ih_prctl_thunk(void);

/* 影子页入口：定义在文件末尾，这里先声明 */
static int  shadow_arm_page(unsigned long va);
static void shadow_rollback_to(int start);
/* 已保护的页数。定义在这里是因为 prctl 分支要读它做回滚起点，
 * 而影子页实现体在文件后半部分。 */
static int  shadow_npages;
/* 影子页表的串行化。
 *
 * prctl(MC_SHADOW) 对 App 开放，而 shadow_npages / shadow_va_tab / shadow_gp
 * 是全局的。两个线程同时 arm 会同时读到同一个 slot，把两次 ghost_alloc
 * 写进同一格：前者泄漏，npages 自增还可能丢更新。
 * 装配（arm / rollback / disarm）全部在这把锁里做。
 *
 * abort handler 在 fault 上下文不能睡，不取这把锁 —— 它靠
 * smp_load_acquire(shadow_npages) 只读已经发布完的槽位。 */
static DEFINE_MUTEX(shadow_lock);
/* 定义在文件后半部分；prctl 的 MC_SHADOW 分支要用它做总开关 */
extern bool on_shadow_decl(void);
/* 影子页总开关。默认关。
 *
 * 【2026-12-15 崩因已定位并修正】v7.57 接通 prctl 入口后，调
 * prctl(0x4D794D64, 4, va, 0, 0) 直接黑屏，console-ramoops 只留下
 * 「gh-watchdog hypervisor: wdog expired」，Linux 连 Oops 都没报。
 *
 * 根因是**装配顺序**，不是页表操作本身：
 *   旧顺序：ghost 建好 → 原页打 UXN → 查符号 → 装 do_mem_abort → 最后登记槽位
 *   打 UXN 那一刻原页对用户态就不可执行了；只要 TLB 一刷、又有谁执行到它，
 *   fault 立刻进来 —— 而那时 handler 还没装、槽位表里也还没这一页。
 *   原生 do_mem_abort 不认识这种 fault，直接崩。
 *
 * 现在改成：ghost 建好 → 符号就位 → handler 装上 → 槽位登记 → 最后才 UXN。
 * 任何时刻进来的 fault 都有处理者、也找得到对应 ghost。
 *
 * 但这一版**还没在真机验证过**。开它之前请先备份能刷回来的包，崩了就刷回。
 * 建议第一次只 arm 一页（cmd=4 单页），别用 cmd=5 区间模式。 */
static bool on_shadow __read_mostly;
static void shadow_disarm(void);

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

/*
 * 有些符号带 __kprobes 标记（典型：aarch64_insn_patch_text），
 * register_kprobe 会被内核直接拒绝，kp_lookup 拿不到地址。
 *
 * 但 kallsyms_lookup_name 本身不在黑名单里 —— 能先用 kprobe 拿到它，
 * 再让它去查那些挂不上的符号。这样就不需要读 /proc/kallsyms
 * （那条路依赖 filp_open，GKI 不导出）。
 */
static unsigned long (*p_kallsyms_lookup)(const char *name);

static unsigned long kallsyms_bridge(const char *name)
{
	if (!p_kallsyms_lookup)
		p_kallsyms_lookup = (void *)kp_lookup("kallsyms_lookup_name");
	if (!p_kallsyms_lookup)
		return 0;
	return p_kallsyms_lookup(name);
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
	unsigned long a = kp_lookup(name);

	if (a)
		return a;
	/* kprobe 挂不上（__kprobes 黑名单）就换 kallsyms_lookup_name 去查 */
	return kallsyms_bridge(name);
}

/* 五个不导出的内核函数，全部走指针 */
static void *(*p_module_alloc)(unsigned long);
static void  (*p_module_memfree)(void *);
static int   (*p_set_memory_x)(unsigned long, int);
static int   (*p_set_memory_nx)(unsigned long, int);
static int   (*p_patch_text)(void *[], u32[], int);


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

/* 定义在文件末尾的 arm() 旁边；ih_install 里被占时也要记一笔 */
static void ho_note(const char *sym);
static int ih_sym_resolve(void);

static int ih_install(struct ihook *h, void **slot, const char *sym, void *replace)
{
	u32 patch[4];
	u32 *t;
	int i, ret;

	/* 任何入口进 ih_install 之前都必须先过这一关：
	 * 下面第一句就会解引用 p_module_alloc / p_set_memory_x。 */
	if (ih_sym_resolve()) {
		if (log_hits) pr_debug(DRV ": ihook %s: symbols unavailable\n", sym);
		return -ENOSYS;
	}

	memset(h, 0, sizeof(*h));
	h->sym = sym;
	h->replace = replace;
	h->target = ih_lookup(sym);
	if (!h->target) {
		if (log_hits) pr_debug(DRV ": ihook %s: symbol not found\n", sym);
		return -ENOENT;
	}
	if (!ih_patch_arr) {
		if (log_hits) pr_debug(DRV ": ihook %s: patch_text unavailable\n", sym);
		return -ENOSYS;
	}
	memcpy(h->backup, h->target, 16);
	/* 诊断：把入口前 4 条指令打出来。判断能不能装、卡在哪一条，
	 * 靠猜没用 —— 要看指令本身（adrp/ldr/b/bl/cbz 都是 pcrel）。
	 * 每条 hook 都打，共 6 条，一次性拿到全部证据。 */
	if (log_hits)
		pr_info(DRV ": ihook %s @%px inst=[%08x %08x %08x %08x]\n",
		       sym, h->target, h->backup[0], h->backup[1], h->backup[2], h->backup[3]);
	if (ih_already_hooked(h->backup)) {
		DRV_LOG("%s is taken by others, step aside\n", sym);
		ho_note(sym);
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
	/* bti j 必须在最前面：ARM64 的 BTI 要求 br 跳到的目标第一条是 bti，
	 * 否则就是内核态异常。原函数的 4 条指令因此整体后移一格。 */
	t[0] = 0xD50324DFu;            /* bti j */
	for (i = 0; i < 4; i++)
		t[i + 1] = h->backup[i];
	t[5] = 0x58000050u;            /* ldr x16, #8 */
	t[6] = 0xD61F0200u;            /* br  x16     */
	*(u64 *)&t[7] = (u64)h->target + 16;
	/* 先可执行，再刷 icache —— 顺序反了 CPU 可能取到还没刷新的空页。
	 * module_alloc 给的是 PAGE_KERNEL（不可执行）；这里失败就等于补丁打上去
	 * 也会在 CPU 取指时 SIGILL，所以必须当场放弃，不能只 warn 了事。 */
	if (p_set_memory_x((unsigned long)h->tramp, 1)) {
		if (log_hits) pr_info(DRV ": ihook %s: set_memory_x failed, abort\n", sym);
		p_module_memfree(h->tramp);
		h->tramp = NULL;
		return -EIO;
	}
	flush_icache_range((unsigned long)h->tramp, (unsigned long)h->tramp + 48);
	*slot = h->tramp;

	/* BTI：清掉跳板页和目标页的 guarded 属性。顺序必须在 patch 之前 ——
	 * 补丁一生效，随时可能有 br 跳到跳板上，那时再清就晚了。 */
	bti_unguard(&h->g_tramp, (unsigned long)h->tramp);
	bti_unguard(&h->g_target, (unsigned long)h->target);

	/* 打补丁：ldr x16,#8 ; br x16 ; .quad replace */
	patch[0] = 0x58000050u;
	patch[1] = 0xD61F0200u;
	*(u64 *)&patch[2] = (u64)replace;
	ret = ih_write4(h->target, patch);
	if (ret) {
		if (log_hits) pr_debug(DRV ": ihook %s: patch failed (%d), rollback\n", sym, ret);
		ih_write4(h->target, h->backup);
		bti_reguard(&h->g_target);
		bti_reguard(&h->g_tramp);
		p_set_memory_nx((unsigned long)h->tramp, 1);
		p_module_memfree(h->tramp);
		h->tramp = NULL;
		*slot = NULL;
		return -EIO;
	}
	h->installed = true;
	if (log_hits) pr_debug(DRV ": ihook %s installed at %px -> %px\n", sym, h->target, replace);
	return 0;
}

/* 还原 ih_install 做过的一切，顺序与安装相反。
 *
 * 影子页的 do_mem_abort hook 靠它卸掉。注意必须先还原目标函数的原指令，
 * 再放掉跳板 —— 反过来的话，补丁还指着已释放的跳板，下一次中断就跳到野页。 */
static void ih_remove(struct ihook *h)
{
	if (!h || !h->target || !h->tramp)
		return;

	/* 1. 只在入口还挂着我们自己那条补丁时才写回原指令。
	 *
	 * LinYu 这类后装模块会把前 16 字节换成它自己的跳转。这时候再无条件
	 * 写回我们的 backup，等于把它的补丁踩掉 —— 两个模块一起废。
	 *
	 * 判据：补丁前两条是 ldr x16,#8 / br x16，第三条四字是我们的跳板地址。
	 */
	{
		u32 *cur = (u32 *)h->target;
		/* 补丁里嵌的是 replace（thunk），不是 tramp（跳板）：
		 *   patch[0] = ldr x16,#8 ; patch[1] = br x16 ; patch[2..3] = replace
		 * 拿 tramp 去比会永远不相等，导致卸载时永远跳过还原，
		 * 补丁留在入口指向已释放的 thunk —— 下一次 syscall 直接跳野地址。 */
		u32 own_lo = (u32)((unsigned long)h->replace & 0xffffffffu);

		if (cur[0] == 0x58000050u && cur[1] == 0xd61f0200u && cur[2] == own_lo) {
			ih_write4(h->target, h->backup);
		} else {
			DRV_LOG("ihook at %px: taken over by others, skip restore\n",
				h->target);
		}
	}

	/* 2. 恢复 BTI guarded 属性 */
	bti_reguard(&h->g_target);
	bti_reguard(&h->g_tramp);

	/* 3. 跳板置回不可执行再释放 */
	p_set_memory_nx((unsigned long)h->tramp, 1);
	p_module_memfree(h->tramp);
	h->tramp = NULL;
	h->target = NULL;
	h->installed = false;
}


/* handler 返回 0 = 交给原函数；非 0 = 直接把这个值返回给调用者。
 * inline hook 在 syscall 入口触发，current 就是发起调用的进程，所以
 * uid_is_app() 判的是调用方；参数在 pt_regs->regs[] 里，位置同 kprobe 版。
 */
/* ---------- connect：挡端口探测 ---------- */
/*
 * 为什么需要这一层：frida-server 在 27042 监听时，检测软件根本不用读
 * /proc/net/tcp —— 它直接 connect(127.0.0.1, 27042)，连上就说明有 frida。
 * 前面所有 /proc 层的隐藏对这一招完全无效（实测：中国移动就是这样判定
 * 并主动崩溃的，fault addr 0x97c 每次都一样）。
 *
 * 这里在 syscall 入口判断目标端口，命中就返回 -ECONNREFUSED ——
 * 对调用方等价于「这个端口没有服务在听」，跟没装 frida 时一模一样。
 * 只拦 app（uid >= uid_min），root 自己连不受影响。
 */
long ih_connect_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;
	unsigned short hdr[2];		/* sa_family + sin_port 原始字节 */
	void __user *uaddr;
	int addrlen;
	unsigned short family, port;

	if (!on_connect || !r || !uid_is_app())
		return 0;

	uaddr   = (void __user *)r->regs[1];
	addrlen = (int)r->regs[2];
	if (!uaddr || addrlen < 4)
		return 0;

	/* 只读前 4 字节：AF_INET 与 AF_INET6 的 family/port 位置相同 */
	if (copy_from_user(hdr, uaddr, sizeof(hdr)))
		return 0;

	family = hdr[0];
	if (family != AF_INET && family != AF_INET6)
		return 0;

	port = ntohs(hdr[1]);
	if (port_is_hidden(port)) {
		CNT_INC(C_CONNECT);
		return -ECONNREFUSED;
	}
	return 0;
}

long ih_kill_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_kill || !r || !uid_is_app())
		return 0;
	if ((long)r->regs[1] != 0)
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	CNT_INC(C_KILL);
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
	CNT_INC(C_KILL);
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
	CNT_INC(C_KILL);
	return -ESRCH;
}

long ih_attr_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_attr || !r || !uid_is_app())
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	CNT_INC(C_ATTR);
	return -ESRCH;
}

static struct ihook ih_kill, ih_tkill, ih_tgkill, ih_attr, ih_connect;

/* pidfd_open(pid, flags) 的 arg0 就是 pid，和 kill 完全同构。
 *
 * Android 11+ 的检测方越来越多走 pidfd —— 它比 kill 更"现代"，
 * 而且拿得到真正的 fd 之后还能 send_signal / poll。LinYu 拦的是
 * send_signal 那一端（需要 pidfd_pid 从 fd 反查 pid，那个符号没导出）；
 * 我们拦 open 这一端：一个参数、零新符号，效果一样（fd 拿不到，
 * 后面所有 pidfd 操作都无从谈起）。 */
long ih_pidfd_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;

	if (!on_kill || !r || !uid_is_app())
		return 0;
	if (!vpid_is_ours((pid_t)r->regs[0]))
		return 0;
	CNT_INC(C_KILL);
	return -ESRCH;
}

static struct ihook ih_pidfd;

/* 影子页：UXN 双页，保护用户态代码页不被读内存抓到 */
/* 影子页代码已内联到本文件末尾（见 SHADOW PAGE 段） */
static struct ihook ih_prctl_h, ih_fill_h;

/* filldir 的槽位与 thunk 定义在文件末尾的 asm 块旁边，但 ihook_init 要先用到，
 * 这里补前置声明。少了这两行就是隐式声明：编译报 implicit declaration，
 * 运行时把 void 函数指针当 void* 传也未必对。 */
extern void *ih_filldir_ptr;
extern void ih_filldir_thunk(void);

/* 五个内核符号只在一个地方解析，所有入口共用。
 *
 * 【为什么抽出来】v7.50 里 ihook_init 自己查一遍，shadow_arm_page 又只补查了
 * aarch64_insn_patch_text，没补查 module_alloc 那四个。于是 on_ihook=0（默认）
 * 而 on_shadow=1 时，影子页那条路会带着 NULL 的 p_module_alloc 进 ih_install，
 * 第一句 p_module_alloc(PAGE_SIZE) 就是空指针调用 —— PC 跳到 0，
 * panic_on_oops=1 直接重启。同一类死法换了个入口复发。
 *
 * 约定：返回 0 才说明五个符号齐全、ih_patch_arr 可用；
 * 任何一条缺失返回 -ENOENT，且不留下"半套可用"的状态。
 *
 * 注意 ih_patch_arr 只在这里、且在全部检查通过之后才赋值 ——
 * 让"ih_patch_arr 非 NULL"等价于"符号齐全"，下游不必再各自查一遍。
 */
static int ih_sym_resolve(void)
{
	if (!p_patch_text)
		p_patch_text = (void *)my_lookup_name("aarch64_insn_patch_text");
	if (!p_module_alloc)
		p_module_alloc = (void *)my_lookup_name("module_alloc");
	if (!p_module_memfree)
		p_module_memfree = (void *)my_lookup_name("module_memfree");
	if (!p_set_memory_x)
		p_set_memory_x = (void *)my_lookup_name("set_memory_x");
	if (!p_set_memory_nx)
		p_set_memory_nx = (void *)my_lookup_name("set_memory_nx");

	if (!p_patch_text || !p_module_alloc || !p_module_memfree ||
	    !p_set_memory_x || !p_set_memory_nx)
		return -ENOENT;

	ih_patch_arr = (ih_patch_arr_fn)p_patch_text;
	return 0;
}

static int ihook_init(void)
{
	int ok = 0;

	if (!on_ihook)
		return 0;
	/* 五个符号一次解析，缺一个就整体退回 kprobe。
	 * 【v7.51】原来这里自己查一遍、shadow 那边另查一份，两边不同步；
	 * 现在统一走 ih_sym_resolve()。 */
	if (ih_sym_resolve()) {
		DRV_LOG("ihook: symbols missing (patch=%px alloc=%px free=%px x=%px nx=%px), staying on kprobe\n",
			p_patch_text, p_module_alloc, p_module_memfree,
			p_set_memory_x, p_set_memory_nx);
		return 0;
	}
	if (log_hits) DRV_LOG("ihook: patch_text=%px, installing\n", p_patch_text);

	if (!ih_install(&ih_kill,   &ih_kill_ptr,   "__arm64_sys_kill",          (void *)ih_kill_thunk))
		ok++;
	if (!ih_install(&ih_tkill,  &ih_tkill_ptr,  "__arm64_sys_tkill",         (void *)ih_tkill_thunk))
		ok++;
	if (!ih_install(&ih_tgkill, &ih_tgkill_ptr, "__arm64_sys_tgkill",        (void *)ih_tgkill_thunk))
		ok++;
	if (!ih_install(&ih_attr,   &ih_attr_ptr,   "__arm64_sys_sched_getattr", (void *)ih_attr_thunk))
		ok++;
	/* connect 是额外的一层，不计入 4/4 的判断 —— 装不上不该让整个
	 * 探活层退回 kprobe。失败只是少一层防护，记日志即可。 */
	if (ih_install(&ih_connect, &ih_connect_ptr, "__arm64_sys_connect", (void *)ih_connect_thunk)) {
		if (log_hits) pr_debug(DRV ": connect hook unavailable, port probe stays open\n");
	}

	/* pidfd_open 探活：同样不计入 4/4。装不上只是少一条探活路，
	 * 不该让整个探活层退回 kprobe。 */
	if (ih_install(&ih_pidfd, &ih_pidfd_ptr, "__arm64_sys_pidfd_open",
		       (void *)ih_pidfd_thunk))
		if (log_hits) pr_debug(DRV ": pidfd_open hook unavailable\n");

	/* 影子页的 prctl 入口。thunk / handler / struct ihook 三样早就写好了，
	 * 唯独没人调用 ih_install —— 于是 prctl(0x4D794D64, 4, va, 0, 0) 一直
	 * 落回内核原生实现、稳定返回 EINVAL（2026-12-15 实测）。
	 * 不计入探活层的 4/4，装不上只是影子页没有入口。 */
	if (ih_install(&ih_prctl_h, &ih_prctl_ptr, "__arm64_sys_prctl", (void *)ih_prctl_thunk))
		if (log_hits) pr_info(DRV ": prctl hook unavailable, shadow page has no entry\n");

	if (log_hits) pr_debug(DRV ": ihook %d/4 installed\n", ok);
	return ok;
}

/*
 * 还原失败时的保命做法：把入口改成直接跳 tramp（tramp 里有原 4 条指令 +
 * 回 target+16）。tramp 是 module_alloc 的独立内存，模块卸载后仍然有效，
 * 所以不会出现「跳进已释放模块代码」那种必崩，最多是 hook 失效。
 */
static int ihook_exit(void)
{
	struct ihook *hs[8];
	int bad = 0, i;

	/* 六个都要还原：漏一个，模块卸载后那条补丁就跳进已释放的内存 */
	hs[0] = &ih_attr;   hs[1] = &ih_tgkill; hs[2] = &ih_tkill;
	hs[3] = &ih_kill;   hs[4] = &ih_prctl_h; hs[5] = &ih_fill_h;
	/* 【v7.51 P0】ih_connect 原来不在这个列表里，本该兜底的
	 * ih_remove(&ih_connect) 又写在 return 之后，是死代码。结果是：
	 * on_ihook=1 时 __arm64_sys_connect 前 16 字节被换成 br 到
	 * ih_connect_thunk，rmmod 后这条补丁留在内核里指着已卸载模块的代码 ——
	 * 之后任意一次 connect 都跳野地址。而 ihook 这条路径正是唯一真跑通的
	 * 路径，所以是必踩，不是概率问题。 */
	hs[6] = &ih_connect;
	hs[7] = &ih_pidfd;
	for (i = 0; i < 8; i++) {
		struct ihook *h = hs[i];
		u32 safe[4];

		if (!h->installed)
			continue;
		/* 只在入口还是自己那条补丁时才写回 backup。
		 * LinYu 这类后装模块会把入口换成它自己的跳转，这时候写回
		 * 我们记下的原指令，等于把它的补丁踩掉，两个模块一起废。
		 * 判据与 ih_install 一致：ldr x16,#8 / br x16 / <replace>。 */
		{
			u32 *cur = (u32 *)h->target;
			u32 own_lo = (u32)((unsigned long)h->replace & 0xffffffffu);

			if (cur[0] != 0x58000050u || cur[1] != 0xd61f0200u ||
			    cur[2] != own_lo) {
				DRV_LOG("ihook %s taken over, skip restore\n", h->sym);
				h->installed = false;
				bti_reguard(&h->g_target);
				bti_reguard(&h->g_tramp);
				if (h->tramp) {
					p_set_memory_nx((unsigned long)h->tramp, 1);
					p_module_memfree(h->tramp);
					h->tramp = NULL;
				}
				continue;
			}
		}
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
		/* 先把两个页的 guarded 属性恢复回去，再释放跳板 */
		bti_reguard(&h->g_target);
		bti_reguard(&h->g_tramp);
		if (log_hits) pr_debug(DRV ": ihook %s restored\n", h->sym);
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






/* 独立起点：m_show / s_show 只处理本次 show 新增的这一行，
 * 不去扫整块缓冲区（/proc/kallsyms 有几万行，全扫是 O(n^2)）。 */






/* ---------- 9. /proc/net/unix：吞掉 adbd 的 socket ---------- */
/*
 * 检测方判断「机器在被调试」，最直接的一条就是 /proc/net/unix 里有没有
 * adbd 的 socket（抽象名 @adb，或文件 socket /dev/socket/adbd）。
 * 属性那条路（init.svc.adbd / ro.debuggable）在内核碰不到，那是 userspace。
 */
static int unix_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

static int unix_post_common(struct seq_file *m, size_t start, size_t len)
{
	/* has_sus 那张表里本来就有 frida / gum-js，用它顺手盖住
	 * @/frida-zymbiote-* 这类抽象 namespace，不新增任何字符串。 */
	if (!has_sus(m->buf + start, len) &&
	    !has_token(m->buf + start, len, "@adb", 4) &&
	    !has_token(m->buf + start, len, "adbd", 4))
		return 0;
	m->count = start;
	if (m->buf && start < m->size)
		m->buf[start] = 0;
	CNT_INC(C_ADB);
	return 1;
}

static int unix_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;

	if (!on_adb || !uid_is_app() || !m || !m->buf)
		return 0;
	if (s->old_count >= m->size)
		return 0;
	{
		size_t st = (m->count < s->old_count) ? 0 : s->old_count;
		size_t ln = m->count - st;

		if (ln)
			unix_post_common(m, st, ln);
	}
	return 0;
}

static struct kretprobe kr_unix = {
	.kp.symbol_name = "unix_seq_show",
	.entry_handler = unix_entry,
	.handler = unix_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 128,
};


static bool on_hide_proc __read_mostly = true;
/* 是否自己摘 /sys/module/<name>。默认开（2026-12-15 定，回到 7.11 的结论）。
 *
 * 为什么必须摘：HIDE-CHECKLIST 12-09 实测，光靠 SUSFS 的 /sys/module 规则装不上
 * （failed=31）；不自己摘的话 App 能 ls 到 /sys/module/mymod。那条“交给 SUSFS”
 * 的路 7.11 就推翻了，别再走回去。
 *
 * 卸载时的 sections group WARNING 已在 mymod_exit 里通过
 * kobject_add + sysfs_create_group 补挂解决，不再置 taint bit 9。
 * 审计/排查要临时关：on_syshide=0。 */
static bool on_syshide __read_mostly = true;

/* /proc 目录项与 lookup 那两层。
 *
 * 默认关闭 —— 实测它会卡开机：
 *   post-fs-data 阶段 VFS 还没完全就绪就 kern_path("/proc")，
 *   同时 init 正在遍历 /proc，换 i_fop/i_op 会和它抢锁。
 *
 * 代码留着，等懒加载做出来再开。 */
static bool on_hidepro __read_mostly;

/* ---------- 10b. /proc 目录项过滤（学 kprochide：换 iterate_shared 指针） ---------- */
/*
 * 为什么不 hook filldir64：
 *   filldir64 是全局回调，所有 seq_file 都走；挂它等于改内核代码段 ——
 *   有 BTI 风险、有同名符号风险（kallsyms 里 tango32 还有一个）、
 *   改错了整台机器的目录都读不了。
 *
 * 这里改用 kprochide 的做法，纯数据操作，一行机器码不碰：
 *   1. kern_path("/proc") 拿 dentry->d_inode
 *   2. 备份 inode->i_fop
 *   3. 复制一份 fops，只把 iterate_shared 换成自己的
 *   4. 换回 inode
 *
 * 效果范围：ls /proc、readdir("/proc") 里看不到被藏的项。
 * 不覆盖：直接 open("/proc/<pid>")、暴力遍历 pid —— 那要另做一层，
 *         readdir 过滤只管列表。
 */
static struct inode *proc_inode_bak;
static const struct file_operations *proc_fops_bak;
static struct file_operations *proc_fops_own;

/* kern_path / path_put 不走符号引用。
 *
 * 原因：这两个符号虽然导出了（__ksymtab 里在），但 SUSFS 自己也 hook 了
 * kern_path 做路径隐藏，它的代码被 inline hook 改过，CRC 对不上，
 * 模块加载时 simplify_symbols 直接返回 -EINVAL：
 *     mymod: Unknown symbol kern_path (err -22)
 *
 * 改用 kp_lookup 拿地址再间接调用 —— kprobe 只认 kallsyms 里的函数地址，
 * 不经过 __versions / CRC 那条链，绕开了整个符号解析。
 */
typedef int (*kern_path_fn)(const char *name, unsigned int flags, struct path *path);
typedef void (*path_put_fn)(const struct path *path);

static kern_path_fn p_kern_path;
static path_put_fn  p_path_put;

/* 这两个实现挂在文件后半段（pid 表在 1318、词表匹配在 1437），
 * my_filldir 在前，必须先声明 —— 少了就是 implicit declaration。 */


static bool pid_in_table(pid_t pid);
static bool name_is_hidden(const char *name, int namlen);

/* 原始 dir_context 必须跟着**这一次调用**走，不能放全局。
 *
 * 放全局的后果：ls /proc 时若有两个进程同时 readdir（或 seq_file 重入），
 * 后一个把全局指针覆盖成它自己的 ctx；前一个回来时那个 ctx 已经在栈上
 * 随函数返回失效 —— 再解引用就是野指针，直接硬重启。
 *
 * 用 container_of 挂在栈上的包装结构里，每次调用一份，天然隔离。
 * dir_context 必须是第一个成员，container_of 才能算对偏移。
 */
struct my_dir_ctx {
	struct dir_context ctx;
	struct dir_context *orig;
};

static bool my_filldir(struct dir_context *ctx, const char *name, int namlen,
		      loff_t offset, u64 ino, unsigned int d_type)
{
	struct my_dir_ctx *m = container_of(ctx, struct my_dir_ctx, ctx);
	pid_t p = 0;
	int i;

	if (on_hide_proc && name && namlen > 0) {
		if (name_is_hidden(name, namlen))
			return false;
		for (i = 0; i < namlen && i < 10; i++) {
			if (name[i] < '0' || name[i] > '9')
				break;
			p = p * 10 + (name[i] - '0');
		}
		if (i == namlen && pid_in_table(p))
			return false;
	}
	return m->orig->actor(m->orig, name, namlen, offset, ino, d_type);
}

static int my_iterate_shared(struct file *file, struct dir_context *ctx)
{
	struct my_dir_ctx m;
	int r;

	m.ctx.actor = my_filldir;
	m.ctx.pos = ctx->pos;
	m.orig = ctx;

	r = proc_fops_bak->iterate_shared(file, &m.ctx);
	/* pos 必须同步回去，否则 ls 会从头重来、无限循环 */
	ctx->pos = m.ctx.pos;
	CNT_INC(C_HIDEPRO);
	return r;
}

/* 这两个实现挂在 hidepro_init 之后，但 init 里就要用到 —— 先声明。
 * （同类问题已经犯过五次，凡是"实现靠后、调用靠前"都必须在这里补。） */
static int hidepro_lookup_init(struct inode *pi);
static void hidepro_lookup_exit(struct inode *pi);

static int hidepro_init(void)
{
	struct path p;
	int r;

	if (!on_hide_proc)
		return 0;

	p_kern_path = (kern_path_fn)kp_lookup("kern_path");
	p_path_put  = (path_put_fn)kp_lookup("path_put");
	if (!p_kern_path || !p_path_put) {
		on_hide_proc = false;
		if (log_hits) pr_debug(DRV ": kern_path/path_put unavailable, hide_proc=0\n");
		return -ENOSYS;
	}

	r = p_kern_path("/proc", 0, &p);
	if (r) {
		on_hide_proc = false;
		if (log_hits) pr_debug(DRV ": kern_path(/proc) failed %d, hide_proc=0\n", r);
		return r;
	}

	proc_inode_bak = p.dentry->d_inode;
	proc_fops_bak = proc_inode_bak->i_fop;
	if (!proc_fops_bak || !proc_fops_bak->iterate_shared) {
		on_hide_proc = false;
		p_path_put(&p);
		if (log_hits) pr_debug(DRV ": /proc has no iterate_shared, hide_proc=0\n");
		return -EINVAL;
	}

	proc_fops_own = kzalloc(sizeof(*proc_fops_own), GFP_KERNEL);
	if (!proc_fops_own) {
		on_hide_proc = false;
		p_path_put(&p);
		return -ENOMEM;
	}
	*proc_fops_own = *proc_fops_bak;
	proc_fops_own->iterate_shared = my_iterate_shared;
	proc_inode_bak->i_fop = proc_fops_own;

	/* 第二层（名字解析 hook）暂停启用。
	 *
	 * 这一层从来没执行过：hidepro_init 一直没被调用（v7.12 才补上），
	 * 一启用就崩 —— 实测 7.12 装完 insmod 直接重启。
	 *
	 * 崩溃范围只到这一层：它挂 lookup 路径，ls /proc 每次都走。
	 * 第一层（换 iterate_shared）是纯过滤、只读遍历结果，风险小得多，
	 * 先单独上，验证稳定后再谈第二层。
	 *
	 * 代价：ls 看不到 /proc/<pid>，但直接 open 仍然能开。有意的取舍。 */

	p_path_put(&p);
	if (log_hits) pr_debug(DRV ": /proc iterate_shared replaced (fops_bak=%px)\n", proc_fops_bak);
	return 0;
}

/* ---------- 10c. /proc/<pid> 直接访问拦截 ---------- */
/*
 * 只改 readdir 不够：ls /proc 看不到，但 open("/proc/12345") 照样能开。
 * 检测软件暴力扫 pid 时就靠这个发现。
 *
 * /proc 顶层 inode 的 i_op->lookup 负责"给定名字找 inode"。
 * 换掉它，命中隐藏规则直接返回 -ENOENT —— 与"目录不存在"不可区分。
 * 同样是换指针，不碰机器码。
 */
static const struct inode_operations *proc_iops_bak;
static struct inode_operations *proc_iops_own;

static struct dentry *my_lookup(struct inode *dir, struct dentry *dentry,
				unsigned int flags)
{
	const char *nm;
	size_t len, i;
	pid_t p = 0;

	if (on_hide_proc && dentry && dentry->d_name.name) {
		nm = dentry->d_name.name;
		len = dentry->d_name.len;
		if (len > 0 && len <= 10) {
			for (i = 0; i < len; i++) {
				if (nm[i] < '0' || nm[i] > '9')
					break;
				p = p * 10 + (nm[i] - '0');
			}
			if (i == len && pid_in_table(p))
				return ERR_PTR(-ENOENT);
		}
		if (name_is_hidden(nm, len))
			return ERR_PTR(-ENOENT);
	}
	return proc_iops_bak->lookup(dir, dentry, flags);
}

static int hidepro_lookup_init(struct inode *pi)
{
	if (!pi || !pi->i_op || !pi->i_op->lookup)
		return -EINVAL;

	proc_iops_bak = pi->i_op;
	proc_iops_own = kzalloc(sizeof(*proc_iops_own), GFP_KERNEL);
	if (!proc_iops_own)
		return -ENOMEM;

	*proc_iops_own = *proc_iops_bak;
	proc_iops_own->lookup = my_lookup;
	pi->i_op = proc_iops_own;
	if (log_hits) pr_debug(DRV ": /proc i_op->lookup replaced\n");
	return 0;
}

static void hidepro_lookup_exit(struct inode *pi)
{
	if (!pi || !proc_iops_own)
		return;
	if (pi->i_op == proc_iops_own) {
		pi->i_op = proc_iops_bak;
		kfree(proc_iops_own);
	} else if (log_hits) {
		pr_debug(DRV ": /proc i_op taken over, own leaked on purpose\n");
	}
	proc_iops_own = NULL;
	proc_iops_bak = NULL;
}

static void hidepro_exit(void)
{
	if (proc_inode_bak)
		hidepro_lookup_exit(proc_inode_bak);

	if (proc_inode_bak && proc_fops_bak) {
		/* 只有当前还挂着我们那份才还原。
		 *
		 * 别人（别的 LKM）也可能来换 /proc 的 i_fop。如果它在我们之后又换了一次，
		 * 那 i_fop 已经指向它，此时无条件还原会把对方的覆盖掉；更要命的是
		 * proc_fops_own 在模块内存里，模块一卸载就成野指针 —— 谁还指着它谁崩。
		 *
		 * 所以先比一眼：还是我们的，才换回去；不是了，就不碰。
		 */
		if (proc_inode_bak->i_fop == proc_fops_own) {
			/* 还是我们的：还原并释放，不留残留 */
			proc_inode_bak->i_fop = proc_fops_bak;
			kfree(proc_fops_own);
			if (log_hits) pr_debug(DRV ": /proc fops restored, own freed\n");
		} else {
			/* 被别人覆盖了：i_fop 已经指向它，但它的 fops_bak 很可能
			 * 正指着我们这块内存。释放就是野指针，谁调谁崩。
			 * 所以故意不释放 —— 一次泄漏 sizeof(struct file_operations)，
			 * 换别人不崩。
			 */
			if (log_hits) pr_debug(DRV ": /proc fops taken over, own leaked on purpose\n");
		}
	}
	proc_inode_bak = NULL;
	proc_fops_bak = NULL;
}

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
#define MC_SHADOW       4   /* 影子页单页：arg3 = VA（页对齐） */
#define MC_SHADOW_RANGE 5   /* 影子页区间：arg3 = 起始 VA，arg4 = 页数
			     * （1..SHADOW_MAX_PAGES，当前 64）。全有或全无：
			     * 中途失败会把已装好的页全部回滚。 */
#define MC_TRACE_PID    6   /* opentrace：arg3=0 跟踪调用者自己，arg3=1 取消 */

/* 多页上限。放这里是因为 prctl 分支要校验页数，而影子页的实现
 * 在文件后半部分 —— 定义晚于使用就编不过。
 *
 * 64 槽：配合两档分配，常见页只需 12KB（ghost 8KB + 原页 4KB），
 * 64 页总计约 768KB + 静态结构 64×8KB≈530KB，模块总量可接受。
 * 覆盖 64 页 = 256KB 代码。 */
#define SHADOW_MAX_PAGES 64

struct mymod_status {
	u32 ver;
	u32 flags;
	u64 n_map, n_comm, n_stat, n_tcp, n_kill, n_attr, n_adb, n_hidepro;
	u32 ihook_cnt;
	u32 hide_pids;
};

#define HIDE_MAX 64
static pid_t hide_pids[HIDE_MAX];
static int hide_pid_cnt;
static DEFINE_SPINLOCK(hide_lock);

/* 惰性清理：把已经退出的 pid 从隐藏表里摘掉。
 *
 * 为什么必须有：hide_pids 是静态数组，进程退出后 pid 留着不动，
 * 而内核会复用 pid —— 下一个拿到这个 pid 的新进程会被我们误隐藏。
 * LinYu 用 release_task kprobe 做这件事；这里不挂新 kprobe
 * （少一个挂点就少一份和别人抢入口的风险），改成命中时校验 + 就地摘除。 */
static void hide_pid_forget(pid_t pid)
{
	unsigned long fl;
	int i;

	spin_lock_irqsave(&hide_lock, fl);
	for (i = 0; i < hide_pid_cnt; i++) {
		if (hide_pids[i] != pid)
			continue;
		hide_pids[i] = hide_pids[hide_pid_cnt - 1];
		hide_pid_cnt--;
		break;
	}
	spin_unlock_irqrestore(&hide_lock, fl);
}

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
	st.flags = (on_maps ? 1u : 0u) |
		   (on_status ? 4u : 0u) | (on_tcp ? 8u : 0u) |
		   (on_kill ? 16u : 0u) | (on_attr ? 32u : 0u) |
		   (on_adb ? 128u : 0u) |
		   (on_hide_proc ? 256u : 0u) |
		   ((ih_patch_arr && on_ihook) ? 512u : 0u);
	st.n_map = cnt_get(C_MAP);
	st.n_comm = cnt_get(C_COMM);
	st.n_stat = cnt_get(C_STAT);
	st.n_tcp = cnt_get(C_TCP);
	st.n_kill = cnt_get(C_KILL);
	st.n_attr = cnt_get(C_ATTR);
	st.n_adb = cnt_get(C_ADB);
	st.n_hidepro = cnt_get(C_HIDEPRO);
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
	case 2: on_status = v; break;
	case 3: on_tcp = v; break;
	case 4: on_kill = v; break;
	case 5: on_attr = v; break;
	case 7: on_adb = v; break;
	case 8: on_hide_proc = v; break;
	default: return -EINVAL;
	}
	return 0;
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

	/* 隐藏机制自己也是破绽：SUSFS 的 /proc/susfs_hide_modules 权限 777，
	 * 任何 App 读一下就知道"有哪些模块被藏了"。名字比 buf 长，所以直接
	 * 比对 name 指针，不经过 buf。 */
	if (namlen == 18 && !memcmp(name, "susfs_hide_modules", 18))
		return true;

	if (namlen <= 0 || namlen >= (int)sizeof(buf))
		return false;
	/* O(1) 快筛：/proc 下绝大多数条目名不是纯数字（cpuinfo、meminfo、vmstat…）。
	 * 第一个字节不是数字就必然解析不出 pid，直接放行，省掉每项的 memcpy 和
	 * kstrtoint —— 这条路径在每次 readdir 的每个目录项上都会走。 */
	if (name[0] < '0' || name[0] > '9')
		return false;
	memcpy(buf, name, namlen);
	buf[namlen] = 0;
	if (kstrtoint(buf, 10, &pid) || pid <= 0)
		return false;
	if (pid_in_table(pid)) {
		/* 命中后校验还活着：pid 会被复用，死 pid 留在表里会误伤新进程。 */
		bool alive = false;

		rcu_read_lock();
		p = find_vpid(pid);
		if (p && pid_task(p, PIDTYPE_PID))
			alive = true;
		rcu_read_unlock();
		if (alive)
			return true;
		hide_pid_forget(pid);
		return false;
	}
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


long __maybe_unused ih_prctl_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;
	int cmd;
	unsigned long arg3;

	if (!r)
		return 0;
	if ((int)r->regs[0] != MYMOD_MAGIC)
		return 0;
	cmd = (int)r->regs[1];
	arg3 = (unsigned long)r->regs[2];

	/* 影子页：只保护调用者自己的页，不碰任何全局状态，
	 * 所以这一条对 App 开放（App 才能给自己上影子页）。
	 *
	 * 但必须受 on_shadow 管：shadow_arm_at 会通过 aarch64_insn_patch_text
	 * 改 do_mem_abort 的代码段，那是一条从没在真机验证过的路径，出错就崩。
	 * 之前这里不检查开关，任何 App 一个 prctl 就能触发，风险不可控。
	 * 现在默认关，要 config 里写 on_shadow=1 才放行。 */
	if (cmd == MC_SHADOW || cmd == MC_SHADOW_RANGE) {
		unsigned long n = 1;
		int i, ok = 0;

		if (!on_shadow)
			return -EPERM;
		if (!arg3 || (arg3 & 0xFFF))
			return -EINVAL;

		/* 区间模式：一次报一段连续页（比如整个 .text 段）。
		 * 上限 SHADOW_MAX_PAGES，超了直接拒，不要按最大装一半
		 * ——那会让调用方以为整段都保护上了。 */
		if (cmd == MC_SHADOW_RANGE) {
			n = (unsigned long)r->regs[3];
			if (!n || n > SHADOW_MAX_PAGES)
				return -EINVAL;
		}

		{
			int start;
			int rc = 0;

			mutex_lock(&shadow_lock);
			start = shadow_npages;
			for (i = 0; i < (int)n; i++) {
				int r = shadow_arm_page(arg3 +
						(unsigned long)i * PAGE_SIZE);

				if (r == 0) {
					ok++;
					continue;
				}
				/* 全有或全无：中间任何一页失败，就把这次调用
				 * 装上的全部撤掉。部分保护比不保护更危险 ——
				 * 调用方会以为整段都护住了，实际漏掉的页照样
				 * 被校验，等于白做还多了崩溃面。 */
				shadow_rollback_to(start);
				rc = r;
				break;
			}
			mutex_unlock(&shadow_lock);
			if (rc)
				return rc;
		}
		/* 成功走 1：thunk 那边会把它翻成 0 返回给用户态。
		 * 直接返回 0 会被 thunk 当成「放行」，落回原生 prctl 拿到 EINVAL。 */
		return ok ? 1 : -EFAULT;
	}

	/* 其余命令只有 root/system 能走；app 调了直接当非法参数打发，
	 * 否则任何应用都能 MC_SWITCH 把隐藏关掉 */
	if (uid_is_app())
		return -EPERM;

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
	case MC_TRACE_PID:
		/* opentrace 只跟踪一个进程：arg3=0 跟踪调用者自己，1=取消。
		 * 只允许给自己设，别人替不了 —— 否则任何 App 都能把日志
		 * 挂到别人身上。 */
		if (!OPEN_TRACE_ON())
			return -EPERM;
		trace_tgid = arg3 ? 0 : current->tgid;
		trace_window = 0;
		trace_budget = 0;
		return 0;
	default:
		return -EINVAL;
	}
}

long __maybe_unused ih_filldir_handler(const struct pt_regs *regs)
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
	CNT_INC(C_HIDEPRO);
	return 1;
}

/* 【2026-12-09 教训】这两个 handler 不是死代码。
 *
 * 曾按 grep 结果把它们（连同另外三个）当成死代码删掉，结果 ko 加载报
 * 'Unknown symbol ih_prctl_handler / ih_filldir_handler'。原因是调用方在
 * ih_thunk.S 里 —— 汇编的 bl 指令 grep 不到，my_resolve 的引用计数自然是 1。
 *
 * 结论：判断死代码不能只看 C 源码的 grep，汇编里的 bl 也是引用。
 * 现在原文恢复；on_shadow / on_hidepro 仍为 0，所以逻辑上不会执行，
 * 但符号必须存在，否则模块加载不上。 */
void *ih_prctl_ptr   __attribute__((used));
void *ih_filldir_ptr __attribute__((used));
extern void ih_prctl_thunk(void);
extern void ih_filldir_thunk(void);
__asm__(
	IH_THUNK(prctl, 5)
	IH_THUNK_SWALLOW(filldir, 6)
	IH_THUNK(pidfd, 9)
);

static struct kretprobe kr_stat = {
	.kp.symbol_name = "proc_pid_status",
	.entry_handler = status_entry,
	.handler = status_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 128,
};
/* ---------- 4b. 线程名：吞掉 Frida 的特征 ---------- */
/*
 * 依据 B站 @一只勇敢的小佳 的实测（BV1p91zYuERf）：Frida 注入后一定会出现
 * 这几个线程名，写死在 frida-gum 里，检测方读 /proc/<pid>/task/<tid>/comm 必现：
 *   gmain        —— 运行主循环
 *   gdbus        —— 与 server 的通讯
 *   gum-js-loop  —— 跑 JS
 *   pool-frida   —— 工作线程池
 *
 * 他那边是魔改 Frida 源码改名；我们不动 Frida，在 comm 读取处替换。
 * 做法和 on_status 改 TracerPid 完全一样：kretprobe 拿 seq_file，
 * 返回前把刚写进去那段就地改掉。长度必须保持一致。
 */
static bool on_comm_hide __read_mostly = true;

static const char *const frida_comm[] = {
	"gmain", "gdbus", "gum-js-loop", "pool-frida",
};

static int comm_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

static int comm_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;
	size_t start, len, n, i, k;

	/* uid 守卫：只改 App 读到的内容。
	 * 少了这一句，system_server / init / root 读 /proc 时也会被改，
	 * 它们的 seq_file 计数被外部改小，读循环会卡住 —— 用户态 Watchdog
	 * 60 秒后重启整机。frida 一启动就会让这个钩子高频命中（ptrace_stop /
	 * T 状态 / gum 线程名同时出现），所以"平时没事、一起 frida 就重启"。 */
	if (!on_comm_hide || !m || !m->buf || !uid_is_app())
		return 0;
	if (m->count <= s->old_count || s->old_count >= m->size)
		return 0;

	start = (m->count < s->old_count) ? 0 : s->old_count;
	len = m->count - start;
	if (!len)
		return 0;

	n = len;
	while (n && (m->buf[start + n - 1] == '\n'))
		n--;
	if (!n)
		return 0;

	for (k = 0; k < ARRAY_SIZE(frida_comm); k++) {
		if (strlen(frida_comm[k]) != n)
			continue;
		if (memcmp(m->buf + start, frida_comm[k], n))
			continue;
		/* 同长度替换成内核里常见的普通线程名字形（x 填充最不容易撞上真名） */
		for (i = 0; i < n; i++)
			m->buf[start + i] = 'x';
		CNT_INC(C_STAT);
		break;
	}
	return 0;
}

static struct kretprobe kr_comm = {
	.kp.symbol_name = "comm_show",
	.entry_handler = comm_entry,
	.handler = comm_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 64,
};

/* ---------- 4c. wchan / stat 状态：抹掉"被调试"的痕迹 ---------- */
/*
 * kpm-panda-hide 列的另外两个检测点（它的 README 有完整符号表）：
 *   proc_pid_wchan —— 被 ptrace 停住的进程，/proc/<pid>/wchan 会显示
 *                     ptrace_stop，一眼就是"有人在调它"
 *   do_task_stat   —— /proc/<pid>/stat 第 3 字段是进程状态，
 *                     T/t 表示 stopped/tracing
 *
 * 两个都用 kretprobe 改 seq_file 输出，和 comm_show 一模一样的套路。
 */
static bool on_wchan_hide __read_mostly = true;

static int wchan_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

static int wchan_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;
	size_t start, len;

	/* uid 守卫：理由同 comm_ret —— 这条还会把 m->count 直接改小，
	 * 对 system_server 的 seq_file 做这件事最危险。 */
	if (!on_wchan_hide || !m || !m->buf || !uid_is_app())
		return 0;
	if (m->count <= s->old_count || s->old_count >= m->size)
		return 0;

	start = (m->count < s->old_count) ? 0 : s->old_count;
	len = m->count - start;
	if (len < 5)
		return 0;

	/* ptrace_stop / ptrace_stop_xxx 都盖掉；正常 wchan 是别的符号名 */
	if (len >= 11 && !memcmp(m->buf + start, "ptrace_stop", 11)) {
		m->buf[start] = '0';
		m->buf[start + 1] = '\n';
		m->count = start + 2;
		CNT_INC(C_STAT);
	}
	return 0;
}

static struct kretprobe kr_wchan = {
	.kp.symbol_name = "proc_pid_wchan",
	.entry_handler = wchan_entry,
	.handler = wchan_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 64,
};

static bool on_stat_state_hide = true;

static int stat_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;

	s->m = (struct seq_file *)regs->regs[0];
	s->old_count = s->m ? s->m->count : 0;
	return 0;
}

/* stat 第 3 字段：最后一个 ')' 后面是 " X "，X 是状态字符。
 * comm 里可能含 ')'，所以从后往前找。T/t = stopped/tracing，改成 S = sleeping。 */
static int stat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct seq_state *s = (struct seq_state *)ri->data;
	struct seq_file *m = s->m;
	size_t start, len, i;

	/* uid 守卫：理由同 comm_ret */
	if (!on_stat_state_hide || !m || !m->buf || !uid_is_app())
		return 0;
	if (m->count <= s->old_count || s->old_count >= m->size)
		return 0;

	start = (m->count < s->old_count) ? 0 : s->old_count;
	len = m->count - start;
	if (len < 8)
		return 0;

	for (i = start + len; i > start; i--) {
		if (m->buf[i - 1] != ')')
			continue;
		/* buf[i] 应是空格，buf[i+1] 是状态字符 */
		if (i + 1 < start + len && m->buf[i] == ' ') {
			char c = m->buf[i + 1];

			if (c == 'T' || c == 't') {
				m->buf[i + 1] = 'S';
				CNT_INC(C_STAT);
			}
		}
		break;
	}
	return 0;
}

static struct kretprobe kr_statstate = {
	.kp.symbol_name = "do_task_stat",
	.entry_handler = stat_entry,
	.handler = stat_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 128,
};

/* ---------- 5. open 侦察：谁在读 .so（日志版，不改行为） ---------- */
/*
 * 目的：验证"伪造磁盘 so"这条路有没有价值。
 *
 * 检测方算 CRC 的流程是 open(磁盘 so) → 读 → 算 hash，与内存比。
 * 我们的对策是让这次 open 读到别的文件。但在动手之前必须先确认两件事：
 *   1. 它到底会不会 open 磁盘 so（有的直接从 maps 内存读，不碰文件）
 *   2. 走的是 do_sys_openat2 还是别的地方
 *
 * 所以这一版只记日志，一个字都不改。开 on_open_trace=1 才生效。
 * 这是热路径（每次 open 都过），只在排查时开。
 */

/* init 里 kobject_del 前存的 parent，卸载时用来把 kobject 加回去 */
static struct kobject *kobj_parent_bak;

/* strncpy_from_user 没在 GKI 导出表里，直接 extern 会变成未定义符号、
 * insmod 报 ENOENT（v7.14 就是这么栽的）。走 my_lookup_name 动态取地址。 */
typedef long (*strncpy_from_user_fn)(char *dst, const char __user *src, long count);
static strncpy_from_user_fn p_strncpy_from_user;

static int openat_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* 256 而不是原来的 80。
	 *
	 * 原来 buf[80] 只留 79 字符，而 Android 应用自己的库路径都很长：
	 *   /data/app/~~pcjl4oNosekBQ9hY7U6_ow==/com.maple.detect-96qt.../lib/arm64/libmapledetect.so
	 * 大约 119 字符 —— 被截断后结尾不是 ".so"，下面的后缀判断直接跳过，
	 * 于是所有 /data/app 下的应用私有库**一条都记不到**，日志里只剩
	 * 系统库（路径短）。这个盲区正好盖住了我们最想看的那一类。
	 *
	 * 256 覆盖绝大多数路径；真超长的会在末尾打 "~" 标记出来，
	 * 免得又被当成"没有"。
	 */
	char buf[256];
	const char __user *fn = (const char __user *)regs->regs[1];
	long n;
	bool trunc = false;

	/* 第一道：只跟踪被显式点名的那个进程。
	 *
	 * opentrace 挂在 do_sys_openat2 —— 每次 open 都过的最热路径。
	 * 不加这层，系统里每个进程的每次 open 都要在这里做一次用户内存
	 * 拷贝；frida spawn 那种瞬间几千次 open 的场景会把 CPU 拖到看门狗
	 * 咬死（2026-12-10 实测 kernel_panic + gh-watchdog bite）。
	 * 加了之后，非目标进程只做一次比较就返回，完全不碰用户内存。 */
	if (!trace_tgid || current->tgid != trace_tgid)
		return 0;

	/* 第二道：限流，每秒最多 200 条，防止目标自己刷爆 dmesg */
	if (time_after(jiffies, trace_window)) {
		trace_window = jiffies + HZ;
		trace_budget = 200;
	}
	if (trace_budget-- <= 0)
		return 0;

	if (!fn)
		return 0;

	n = p_strncpy_from_user(buf, fn, sizeof(buf) - 2);
	if (n <= 0)
		return 0;
	if (n > (long)sizeof(buf) - 2) {
		/* 超长：截到这里，末尾标一个 ~ 让人知道不全 */
		n = sizeof(buf) - 2;
		trunc = true;
	}
	buf[n] = 0;
	if (trunc)
		buf[n - 1] = '~';

	/* 只看 .so（或被截断的 ~ 尾巴），其余一律放过，避免刷屏 */
	if (n > 3 && ((buf[n - 3] == '.' && buf[n - 2] == 's' && buf[n - 1] == 'o') ||
		      buf[n - 1] == '~')) {
		pr_info("mymod opentrace: %s\n", buf);
		CNT_INC(C_STAT);
	}
	return 0;
}

static struct kprobe kp_openat = {
	.symbol_name = "do_sys_openat2",
	.pre_handler = openat_pre,
};

static struct kretprobe kr_tcp = {
	.kp.symbol_name = "tcp4_seq_show",
	.entry_handler = tcp_entry,
	.handler = tcp_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 128,
};
static struct kretprobe kr_tcp6 = {
	.kp.symbol_name = "tcp6_seq_show",
	.entry_handler = tcp_entry,
	.handler = tcp_ret,
	.data_size = sizeof(struct seq_state),
	.maxactive = 128,
};
/* /proc/self/maps 里藏掉注入库：直接把 vm_file 摘掉，内核就不打印文件名。
 * 纯数据操作，不碰代码段，比改 buf 彻底。 */
static struct kprobe kp_maps = {
	.symbol_name = "show_map_vma",
	.pre_handler = maps_pre,
	.post_handler = maps_post,
};
static int kp_kill_err, kp_tkill_err, kp_tgkill_err, kp_attr_err;
static struct kprobe kp_kill   = { .symbol_name = "__arm64_sys_kill",   .pre_handler = kill_pre };
static struct kprobe kp_tkill  = { .symbol_name = "__arm64_sys_tkill",  .pre_handler = tkill_pre };
static struct kprobe kp_tgkill = { .symbol_name = "__arm64_sys_tgkill", .pre_handler = tgkill_pre };
static struct kprobe kp_attr   = { .symbol_name = "__arm64_sys_sched_getattr", .pre_handler = attr_pre };

/* 照 fgetpriority：删 sysfs 前先存父节点，恢复时才放得回原位 */


/* ── 入口归属：所有 kprobe 挂点共用一份判断 ──────────────────
 *
 * 同一台机器上可能还装着别的内核模块（LinYu、SUSFS 之类），它们会用
 * inline hook 把函数入口改成自己的跳转。这时候再往同一地址注册 kprobe，
 * kprobe 会把对方的跳转指令当成"原始指令"备份下来，等我们卸载时再原样
 * 写回 —— 对方的补丁就被还原没了，两个模块一起废。
 *
 * 所以每个挂点在注册前先看一眼入口：
 *   ldr x16,#8 ; br x16   别人打的跳板
 *   b <offset>            别人打的分支
 *   brk #imm16            别人已经在这里注册了 kprobe
 * 命中任一条就不挂，把名字记进 ho_skipped，init 末尾统一打一行给用户态读。
 */
static char ho_skipped[160];

/* 同一个符号可能被两条路径各记一次（inline hook 被占 → 退回 kprobe → 又被占），
 * 按逗号边界判重，避免清单里出现 "kill,kill"。 */
static bool ho_has(const char *s)
{
	const char *p = ho_skipped;
	size_t n = strlen(s);

	while ((p = strstr(p, s))) {
		bool left = (p == ho_skipped) || (p[-1] == ',');
		bool right = (p[n] == ',' || p[n] == '\0');

		if (left && right)
			return true;
		p += n;
	}
	return false;
}

static void ho_note(const char *sym)
{
	const char *s = strrchr(sym, '_');

	s = s ? s + 1 : sym;
	if (ho_has(s))
		return;
	if (ho_skipped[0])
		strlcat(ho_skipped, ",", sizeof(ho_skipped));
	strlcat(ho_skipped, s, sizeof(ho_skipped));
}

static bool entry_taken_by_other(void *addr)
{
	u32 i0, i1;

	if (!addr)
		return false;
	i0 = READ_ONCE(*(u32 *)addr);
	i1 = READ_ONCE(*((u32 *)addr + 1));

	if (i0 == 0x58000050u && i1 == 0xD61F0200u)
		return true;
	if ((i0 & 0x7C000000u) == 0x14000000u)
		return true;
	if ((i0 & 0xFFE0001Fu) == 0xD4200000u)
		return true;
	return false;
}

static int arm(struct kprobe *kp)
{
	/* 不预检符号是否存在：register_kprobe 自己会检查，它返回的 errno 才是真话。
	 * 这里只查一件事——入口是不是已经被别人占了。 */
	void *a = (void *)my_lookup_name(kp->symbol_name);

	if (a && entry_taken_by_other(a)) {
		DRV_LOG("%s is taken by others, step aside\n", kp->symbol_name);
		ho_note(kp->symbol_name);
		return 0;	/* 让位算成功，不占 crit_fail，不影响模块加载 */
	}
	return register_kprobe(kp);
}

static int arm_ret(struct kretprobe *kr)
{
	return register_kretprobe(kr);
}

/* LinYu 式：失败即回滚。返回错误前先把已装的全部收回，不留半个模块。 */
static void disarm_all(void)
{
	struct kprobe *all[] = {
		&kp_maps, &kp_kill, &kp_tkill, &kp_tgkill, &kp_attr, &kp_connect, &kp_connect6,
		&kp_openat,
	};
	struct kretprobe *rets[] = {
		&kr_stat, &kr_tcp, &kr_tcp6, &kr_unix, &kr_comm,
		&kr_wchan, &kr_statstate,
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(all); i++)
		if (all[i]->addr)
			unregister_kprobe(all[i]);
	for (i = 0; i < ARRAY_SIZE(rets); i++)
		if (rets[i]->kp.addr)
			unregister_kretprobe(rets[i]);
}

/* ── 运行中归属看护 ────────────────────────────────────────
 *
 * arm() 只管安装那一刻。真正的冲突在之后：mymod 先装上，LinYu 后装，
 * 它会把我们的 brk 覆盖成自己的跳转。这时候 kprobe 已经不可能命中，
 * 但我们毫不知情 —— 用户看到的是一层"装上了"、实际不工作的钩子。
 *
 * 每 5 秒看一眼。发现入口不再是 brk 就往 dmesg 打一条新的 handover 行，
 * 面板读 dmesg 就能看到实时状态。
 *
 * 刻意不撤销、不 unregister：撤销要写回指令，正好踩掉对方刚打上的补丁，
 * 那是这里最不该做的事。让位 = 停手，不是把人家推开。
 */
/* 看护节奏：前 12 轮（约 1 分钟）密集，之后每分钟一轮。
 * 再往后入口要么稳定、要么早被别人占了，没必要更勤。 */
#define HO_WATCH_BURST	12
#define HO_WATCH_LONG	(60 * HZ)

/* 看护定时用 deferrable timer + work，不用 delayed_work。
 *
 * 为什么：workqueue 没有 deferrable 选项，delayed_work 到点必叫醒 CPU。
 * 换成 TIMER_DEFERRABLE 后，CPU 深睡时不会被这条定时器单独唤醒 ——
 * 等别的系统事件叫醒 CPU 时顺带执行。移动端上这是实打实的省电。
 * timer 回调只 schedule_work，真正的检查（读指令、比较、printk）在 work 里做。 */
static struct timer_list ho_timer;
static struct work_struct ho_work;
static bool ho_watch_on;
/* 已经查过几轮。用来做周期性退避：刚加载时最容易被别人覆盖，查得勤；
 * 稳定后拉长间隔，别在移动端每 5 秒把 CPU 叫醒一次只为读 7 个入口的 4 个字节。 */
static unsigned int ho_watch_rounds;
/* 卸载时先置上，work 下次跑完就不再重排。
 * 现在退出路径是 del_timer_sync + cancel_work_sync 成对：前者保证不再有新
 * work 入队，后者等已在跑的那个结束。但这个标志仍要留着 —— work 可能在
 * del_timer 之前就被 schedule 了，进来时靠它立即返回，不再重排定时器。
 * 实际遇到过 rmmod 卡住、gh-watchdog 超时硬重启（ramoops 里
 * "Process Name: rmmod" + "Causing a PCOM Apps Watchdog bite"）。
 * 自己加标志，路径是确定的。 */
static bool ho_watch_stop;
static char ho_lost_last[120];
/* BRK 分发器是否已被别人换掉（只报一次）。LinYu 这类模块会自己安装
 * do_el0_brk64 的 dispatcher，而我们的 kprobe 全靠 BRK 陷入分发 ——
 * 一旦被换，kprobe 会静默失效，入口检查（kp_still_ours）看不出来。 */
static bool ho_brk_replaced;
/* do_el0_brk64 的地址只查一次。kallsyms 查找是遍历 5.8 万条符号，
 * 放看护循环里每 60 秒查一遍纯属浪费。查到就记住；查不到（某些内核
 * 叫 do_el0_brk）也记住这次结果，不再重复查。 */
static void *ho_brk_addr;
/* 地址只查一次，之后每轮只读指令判断是否被换。
 * 分开两个标志：查过（不管成败）和查到。否则符号不存在时会每轮重查。 */
static bool ho_brk_lookup_done;

static bool kp_still_ours(struct kprobe *kp)
{
	if (!kp->addr)
		return true;
	return (READ_ONCE(*(u32 *)kp->addr) & 0xFFE0001Fu) == 0xD4200000u;
}

/* timer 到点只做一件事：把检查丢给 work。真正的活（读指令、比较、
 * printk）不在硬/软中断上下文里做。 */
static void ho_timer_fn(struct timer_list *t)
{
	(void)t;
	/* 已经不许再跑的话别再往队列里塞一次，省一次空转。 */
	if (READ_ONCE(ho_watch_stop))
		return;
	schedule_work(&ho_work);
}

static void ho_watch_fn(struct work_struct *w)
{
	struct kprobe *all[] = {
		&kp_maps, &kp_kill, &kp_tkill, &kp_tgkill, &kp_attr,
		&kp_connect, &kp_connect6,
	};
	char lost[120] = "";
	int i;

	(void)w;
	if (READ_ONCE(ho_watch_stop))
		return;

	for (i = 0; i < ARRAY_SIZE(all); i++) {
		struct kprobe *kp = all[i];

		if (!kp->addr || kp_still_ours(kp))
			continue;
		if (lost[0])
			strlcat(lost, ",", sizeof(lost));
		strlcat(lost, kp->symbol_name, sizeof(lost));
	}
	/* 只在清单变化时报一次。5 秒一刷会把 dmesg 冲没了。 */
	if (lost[0] && strcmp(lost, ho_lost_last)) {
		strlcpy(ho_lost_last, lost, sizeof(ho_lost_last));
		pr_info("mymod handover: %s (lost after load)\n", lost);
	}

	/* BRK 分发器归属检查。
	 *
	 * kprobe 在 ARM64 上的实现就是把目标指令换成 BRK，陷入后由内核的
	 * do_el0_brk64 分发。LinYu 那类模块会把这个分发入口换成自己的，
	 * 换完之后：
	 *   - 我们的 kprobe 可能不再被调用（它的 dispatcher 不认识我们的编号）
	 *   - 但 kp->addr 上的 brk 指令还在，kp_still_ours() 依然返回 true
	 * 所以必须单独判断这个入口。只报告、不改回去 —— 改回去会踩掉对方的补丁，
	 * 那是两个模块一起废。
	 */
	if (!ho_brk_replaced) {
		void *brk;

		if (!ho_brk_lookup_done) {
			ho_brk_addr = (void *)my_lookup_name("do_el0_brk64");
			ho_brk_lookup_done = true;
		}
		brk = ho_brk_addr;
		if (brk) {
			u32 i0 = READ_ONCE(*(u32 *)brk);
			bool native = ((i0 & 0xFFE0001Fu) != 0xD4200000u) &&
				      ((i0 & 0x7C000000u) != 0x14000000u);

			if (!native) {
				ho_brk_replaced = true;
				pr_info("mymod handover: do_el0_brk64 dispatcher replaced by others; kprobes may stop firing\n");
			}
		}
	}

	/* 一个 kprobe 都没装上（全走了 inline hook）：这条看护没有对象，
	 * 直接停掉，不再重排。 */
	{
		int any = 0;
		for (i = 0; i < ARRAY_SIZE(all); i++)
			if (all[i]->addr) { any = 1; break; }
		if (!any)
			return;
	}

	/* 退避：前 HO_WATCH_BURST 轮 5 秒一查（刚加载这段时间最可能被覆盖），
	 * 之后降到 HO_WATCH_LONG。移动端上长期 5 秒一唤醒是纯耗电——
	 * 每次只为 7 个入口各读 4 字节。 */
	ho_watch_rounds++;
	/* 重排前必须再查一次 stop。
	 * exit 可能在函数开头那个检查点之后才置位 —— 那时这次 work 已经越过
	 * 检查点继续往下走了。这里不查，就会在模块卸载后留下一个还活着的
	 * timer：到期时 ho_timer_fn 访问已释放的模块内存，直接崩。 */
	if (!READ_ONCE(ho_watch_stop))
		mod_timer(&ho_timer, jiffies +
			  (ho_watch_rounds <= HO_WATCH_BURST ? 5 * HZ : HO_WATCH_LONG));
}

static int __init mymod_init(void)
{
	load_config();
	int crit_fail = 0, soft_fail = 0;

	/*
	 * 探活层只能二选一，绝不能同时挂。
	 *
	 * inline hook 会把 __arm64_sys_kill 入口前 4 条指令换成跳转；
	 * kprobe 又要在同一入口插 brk。两者叠在同一个地址上必然炸。
	 *
	 * 所以：inline 四个全装上 → 完全不碰 kprobe；
	 *       只装上部分 → 先把已装的 inline 还原，整体退回 kprobe。
	 */
	if (on_ihook) {
		int ih = ihook_init();

		if (ih == 4) {
			if (log_hits)
				pr_debug(DRV ": probe layer = inline (4/4), kprobe not armed\n");
		} else {
			if (ih > 0) {
				ihook_exit();
				if (log_hits)
					pr_debug(DRV ": inline partial %d/4, rolled back\n", ih);
			}
			if ((kp_kill_err = arm(&kp_kill)))
				crit_fail++;
			if ((kp_tkill_err = arm(&kp_tkill)))
				crit_fail++;
			if ((kp_tgkill_err = arm(&kp_tgkill)))
				crit_fail++;
			if ((kp_attr_err = arm(&kp_attr)))
				crit_fail++;
		}
	} else {
		/* 开关关了就别注册 —— 和下面 on_status / on_tcp 那些一个道理：
		 * 挂上去但 handler 直接 return 0，功能一样，可 kprobe 本身会出现在
		 * debugfs 的 kprobes/list 里。更关键的是：不注册就完全不会和第
		 * 三方模块抢同一个入口。 */
		if (on_kill) {
			if ((kp_kill_err = arm(&kp_kill)))
				crit_fail++;
			if ((kp_tkill_err = arm(&kp_tkill)))
				crit_fail++;
			if ((kp_tgkill_err = arm(&kp_tgkill)))
				crit_fail++;
		}
		if (on_attr) {
			if ((kp_attr_err = arm(&kp_attr)))
				crit_fail++;
		}
	}

	if (crit_fail >= 4) {
		pr_err(DRV ": probe layer unavailable, refuse to load\n");
		ihook_exit();
		disarm_all();
		return -ENODEV;
	}

	/* 改 buf 层的五个挂点，开关关了就不注册。
	 *
	 * 原来是无条件 arm()，handler 进去看开关再 return 0 —— 功能上等价，
	 * 但那五个 kprobe 会实实在在挂在 tcp4_seq_show / unix_seq_show 上，
	 * 挂载 debugfs 后 /sys/kernel/debug/kprobes/list 里一条条列得清清楚楚。
	 * 现在开关为 false 就一个都不注册，列表是空的。
	 */
	if (on_status && arm_ret(&kr_stat)) {
		soft_fail++;
		on_status = false;
	}
	if (on_comm_hide && arm_ret(&kr_comm)) {
		soft_fail++;
		on_comm_hide = false;
	}
	if (on_wchan_hide && arm_ret(&kr_wchan)) {
		soft_fail++;
		on_wchan_hide = false;
	}
	if (on_stat_state_hide && arm_ret(&kr_statstate)) {
		soft_fail++;
		on_stat_state_hide = false;
	}
	/* open 侦察：只在 log_hits 与 on_open_trace 同时开时才装。
	 * do_sys_openat2 是每次 open 都过的热路径，不该常驻。 */
	if (on_open_trace) {
		p_strncpy_from_user = (strncpy_from_user_fn)my_lookup_name("strncpy_from_user");
		if (!p_strncpy_from_user) {
			DRV_LOG("open trace: strncpy_from_user not found, disabled\n");
			on_open_trace = false;
		} else if (arm(&kp_openat)) {
			DRV_LOG("open trace: do_sys_openat2 hook failed, disabled\n");
			on_open_trace = false;
		} else {
			DRV_LOG("open trace armed (.so only)\n");
		}
	}
	if (on_tcp && arm_ret(&kr_tcp)) {
		soft_fail++;
		on_tcp = false;
	}
	if (on_tcp && arm_ret(&kr_tcp6))
		soft_fail++;
	if (on_adb && arm_ret(&kr_unix)) {
		soft_fail++;
		on_adb = false;
	}
	/* maps 层：App 读自己的 /proc/self/maps 会看到注入库，这层把它抹掉 */
	if (on_maps && arm(&kp_maps)) {
		soft_fail++;
		on_maps = false;
	}

	/* connect 拦截：装不上不算致命，只是端口探测这条路会露出。
	 * 装不上时把开关关掉，避免上层以为它在工作。 */
	if (on_connect) {
		int e4 = arm(&kp_connect);
		int e6 = arm(&kp_connect6);

		/* 两条都要：只挂上 v4 的话，走 IPv6 的探测照样能连上。
		 * 任意一条失败就把整层关掉，避免上层以为它在工作。 */
		if (e4 || e6) {
			if (!e4)
				unregister_kprobe(&kp_connect);
			if (!e6)
				unregister_kprobe(&kp_connect6);
			on_connect = false;
			if (log_hits)
				pr_debug(DRV ": connect probe unavailable (v4=%d v6=%d)\n", e4, e6);
		}
	}

	if (log_hits)
		pr_debug(DRV ": armed probe=%d/4 buf-fail=%d uid>=%u\n",
			4 - crit_fail, soft_fail, uid_min);

	/* 不自己摘 /sys/module/mymod —— 学 SUSFS 的做法。
	 *
	 * 【实测依据】susfs_guard_lkm 自己的 /sys/module 目录在系统里是可见的
	 * （/sys/module/susfs_guard_lkm 存在），它只让 SUSFS 负责从
	 * /proc/modules 和 /proc/kallsyms 删行，自己完全不动 kobject。
	 *
	 * 【自己 kobject_del 的后果】旧版内核卸载时 mod_sysfs_teardown 找不到
	 * sections 组会打 WARNING 并置 taint bit 9；现在 exit 会补挂回该组，
	 * 让内核正常清理。 /sys/module/mymod 在运行期仍由 on_syshide 摘掉。 */

	{
		unsigned int *tm = (unsigned int *)my_lookup_name("tainted_mask");

		if (tm) {
			/* 只清 tainted 的 bit 9，保留 bit 12/13。
			 *
			 * 【方向要搞对】这台机器 /proc/modules 里有 244 个 (O) 树外模块
			 * （camera_extension / qca_cld3_peach_v2 / oplus_bsp_* 等一加原厂
			 * 驱动），所以 bit 12 在开机时就被置上了 —— tainted=4096 是原厂
			 * 基线，不是我们造成的。
			 *
			 * 之前的版本把 bit 12/13 也清了，tainted 变成 0，反而比原厂还干净，
			 * 一个知道「一加 13 就该 4096」的检测方看到 0 立刻起疑。
			 *
			 * 真正该清的是 bit 9 TAINT_WARN：我们自己 kobject_del 引发的那条
			 * sysfs WARNING 留下的。on_syshide 默认开，卸载时还会再产生一次，
			 * 每次加载清一遍即可。
			 *
			 * 结果：tainted 回到 4096，与没改过的原厂机器完全一致。 */
			/* bit 9 也清：实测本机 /proc/modules 里本来就有 (O) 树外模块
			 * （camera_extension / qca_cld3_peach_v2 / oplus_bsp_* 等一加原厂驱动），
			 * 所以 bit 12 在模块加载前就是置上的；清完剩的 512 是 bit 9 TAINT_WARN，
			 * 历史 WARN 累积值，不清就永远留着。目标是 tainted 归零。 */
			*tm &= ~(1u << 9);
			pr_debug(DRV ": tainted cleared, now=%u\n", *tm);
		}
	}

	/* 一行状态，落 dmesg 由 load.sh 抓进模块目录的 status.log。
	 * 不新增任何 /proc 或 /sys 节点。 */
	/* struct kprobe 没有 registered 成员；errno 本身就是答案：
	 * 0 = 装上了，负数 = 失败原因（-2 ENOENT / -22 EINVAL / ...）。 */
	/* /proc 目录项过滤：换 inode 的 iterate_shared，全程不碰代码段。
	 *
	 * 【这里原来有 bug】hidepro_init 写好了、hidepro_exit 也在 exit 里调了，
	 * 唯独 init 里从来没有调用 —— 于是 my_filldir / my_iterate_shared 那一整套
	 * 一直是死代码，一次都没执行过。实测 ls /proc 里 susfs_hide_modules 还在，
	 * 就是这个原因。 */
	if (on_hide_proc) {
		if (hidepro_init())
			on_hide_proc = false;
	}

	/* 自己把 /sys/module/mymod 摘掉。
	 *
	 * 先看它在不在 sysfs 里：SUSFS 的 hide_modules 也管这一层（虽然实测
	 * 它自己报 /sys/module rules=2 failed=3，也就是没做成）。如果哪天那边
	 * 修好了，我们不重复摘同一个 kobject —— 重复摘会让 exit 时把备份的
	 * parent 加回一个已经不在树上的节点，那才是真冲突。
	 * state_in_sysfs 是内核自己维护的真话，比猜谁先谁后可靠。 */
	if (on_syshide && THIS_MODULE->mkobj.kobj.state_in_sysfs) {
		/* 卸载时要能加回去：kobject_del 内部会把 kobj->parent 置 NULL 并
		 * 放掉引用，所以必须在这里先存一份。
		 *
		 * 为什么必须加回去 —— ramoops 抓到的崩溃栈：
		 *   rmmod → free_module → mod_sysfs_teardown → sysfs_remove_group
		 *        → kernfs_find_and_get_ns  ← Oops 96000006 空指针
		 * 这个内核的 mod_sysfs_teardown 没有 state_in_sysfs 保护，直接调
		 * sysfs_remove_group；kobj 已经被摘掉、sd 是 NULL，一取就炸。 */
		kobj_parent_bak = THIS_MODULE->mkobj.kobj.parent;
		kobject_del(&THIS_MODULE->mkobj.kobj);
	} else if (log_hits) {
		pr_debug(DRV ": /sys/module already taken down by others, skip\n");
	}

	/* 让位清单：有谁被别的模块占了入口。用户态（load.sh → 面板）读这一行。 */
	/* 只在真发生让位时才打。全装上是常态（handover: none），那种情况下每开一次机
	 * 就在 dmesg 里留一行带 "mymod" 的记录，纯属白给痕迹。
	 * load.sh 那边改成：抓不到这行就写 none，抓到才写具体名字。 */
	if (ho_skipped[0])
		pr_info("mymod handover: %s\n", ho_skipped);

	/* 装完之后继续盯：别人后装会覆盖我们的入口，那时 kprobe 已经失效，
	 * 只有这里能发现。inline 模式不适用（入口本来就不是 brk）。 */
	if (!on_ihook) {
		timer_setup(&ho_timer, ho_timer_fn, TIMER_DEFERRABLE);
		INIT_WORK(&ho_work, ho_watch_fn);
		ho_watch_rounds = 0;
		mod_timer(&ho_timer, jiffies + 5 * HZ);
		ho_watch_on = true;
	}
	pr_debug("mymod status: ihook=%d/4 kp_kill=%d kp_tkill=%d kp_tgkill=%d kp_attr=%d on_kill=%d on_attr=%d protect=%s\n",
		(ih_kill.installed + ih_tkill.installed + ih_tgkill.installed + ih_attr.installed),
		kp_kill_err, kp_tkill_err, kp_tgkill_err, kp_attr_err,
		(int)on_kill, (int)on_attr,
		protect_comm ? protect_comm : "-");

	return 0;
}

static void __exit mymod_exit(void)
{
	/* 把 kobject 加回 sysfs，否则 mod_sysfs_teardown 会空指针 Oops。
	 * 只有 on_syshide=1 摘过才走到这里（kobj_parent_bak 非空即代表摘过）。
	 * 加回后再补建 sections 属性组，mod_sysfs_teardown 正常删组，不再触发
	 * sysfs_remove_group WARNING，也不置 taint bit 9。 */
	if (kobj_parent_bak && !THIS_MODULE->mkobj.kobj.state_in_sysfs) {
		int r = kobject_add(&THIS_MODULE->mkobj.kobj, kobj_parent_bak, NULL);
		if (r) {
			DRV_LOG("exit: kobject_add failed (%d), teardown may oops\n", r);
		} else if (THIS_MODULE->sect_attrs) {
			/* kobject_del() 把模块 sysfs 目录连同 sections 组一起摘了；
			 * 只把 kobject 加回来，mod_sysfs_teardown 去删 sections 组时
			 * 会报 sysfs_remove_group WARNING。这里把它补挂回去，让
			 * 内核按正常流程清理，不留 taint bit 9。 */
			int g = sysfs_create_group(&THIS_MODULE->mkobj.kobj,
						   (struct attribute_group *)THIS_MODULE->sect_attrs);
			if (g)
				DRV_LOG("exit: sections group restore failed (%d)\n", g);
		}
		kobj_parent_bak = NULL;
	}

	/* 先断源，再等收尾。
	 *
	 * 【为什么不再用两次 del_timer_sync】
	 * del → cancel → del 三连是能用的：唯一会重新武装定时器的地方是
	 * ho_watch_fn 末尾那个 mod_timer，cancel_work_sync 之前它可能刚好把
	 * timer 挂回去，所以得补删一次。代价是正确性依赖"第二次一定排在
	 * cancel 之后"，而 ho_watch_stop 只是一个裸 bool，编译器可以把
	 * ho_watch_fn 里那两处读合并。
	 *
	 * timer_shutdown_sync() 把 timer 标记成已关闭，此后任何 mod_timer
	 * 都直接返回 0、不再入队 —— 在源头断掉重排，一次删除就够，
	 * 即使某个 work 还卡在路上，它那次 mod_timer 也是空操作。 */
	WRITE_ONCE(ho_watch_stop, true);
	if (ho_watch_on) {
		timer_shutdown_sync(&ho_timer);
		cancel_work_sync(&ho_work);
		ho_watch_on = false;
	}

	/* 【注释与代码不一致的旧说法已删】早先这里写着「刻意不加回去，交给
	 * mod_sysfs_teardown 空操作收尾」，理由是查源码看到 kobject_del 对已摘掉
	 * 的节点是空操作。但 ramoops 里确实抓到过卸载时
	 *   mod_sysfs_teardown -> sysfs_remove_group -> kernfs_find_and_get_ns
	 * 的空指针（Oops 96000006），说明这个内核的 teardown 没有 state_in_sysfs
	 * 保护。所以当前行为以本函数开头为准：加回去。
	 *
	 * 代价是卸载时一条 sysfs WARNING + taint bit 9；panic_on_warn=0，不影响运行。
	 * 要改回"不加"，必须先在真机确认那条 Oops 不再出现。 */

	shadow_disarm();

	/* 先把 /proc 的 fops 还原，再动别的 */
	if (on_hidepro)
		hidepro_exit();

	/* 再把 inline hook 还原：漏一个，模块卸载后那条补丁就跳进已释放内存 */
	ihook_exit();

	/* 只注销真正装上的：对未注册的 kprobe 调 unregister 会触发 WARN，
	 * 那条 WARN 落在 dmesg 里本身就是一条「有人动过内核」的线索。 */
	disarm_all();
	if (log_hits)
		pr_debug(DRV ": masks map=%lld comm=%lld status=%lld tcp=%lld\n",
			(long long)cnt_get(C_MAP), (long long)cnt_get(C_COMM),
			(long long)cnt_get(C_STAT), (long long)cnt_get(C_TCP));
}

module_init(mymod_init);
module_exit(mymod_exit);

MODULE_LICENSE("GPL");

/* filp_open / kernel_read / filp_close 在 GKI 上被划进 VFS 的内部命名空间。
 *
 * 不写这一行，insmod 会报：
 *   mymod: Unknown symbol filp_open (err -2)
 *   mymod: module uses symbol (kernel_read) from namespace
 *          VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver,
 *          but does not import it.
 *
 * 名字是内核里写死的，一个字都不能改（带 NOT_a_driver 那段是上游原话）。
 * 之前几版能装是因为走本地编译，DDK 的 GKI config 会做这个检查。 */
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);

MODULE_AUTHOR("local");
MODULE_DESCRIPTION("runtime hide: maps/smaps/comm/TracerPid/tcp/tcp6/liveness");
/* 不写 MODULE_VERSION —— 让 /sys/module/mymod/version 保持为空。
 *
 * 实测原厂模块里 camera_extension 是 3.11，而 qca_cld3_peach_v2 /
 * oplus_bsp_geas_system / rmnet_aps 全是空。留一个 "7.1" 白名单里
 * 查不到，反倒显眼；版本号记在 module.prop 里，管理器界面照样能看到。 */

/* ══════════════════════════════════════════════════════════════════
 * SHADOW PAGE（UXN 双页影子执行）
 *
 * 从 shadow_uxn.c 内联进来。为什么不 #include：
 * CI 的 kbuild 环境下 "..." 相对路径搜索不可靠，实际报过
 * "shadow_uxn.c file not found"。内联最稳，代价是 main.c 变长。
 *
 * 原理：页保持可读（检测方读内存看到原指令），但 PTE 的 UXN 位置上，
 * 一旦执行就触发 instruction abort，我们在 do_mem_abort 里把 PC 挪到
 * 影子副本 —— 读原值、跑改值，靠的是权限位，不是两份物理页。
 *
 * 入口：prctl(MYMOD_MAGIC, MC_SHADOW, va)，由目标进程自己上报 VA。
 * ══════════════════════════════════════════════════════════════════ */

/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * shadow_uxn.c.txt —— UXN 影子执行（照 LinYu 8.8 的 uxn-dbi 改写）
 *
 * 这份是留档用的，没有编进 mymod。要用的时候：
 *   1) 把本文件改名为 shadow_uxn.c，去掉 .txt
 *   2) 在 main.c 里 #include "shadow_uxn.c"（或单独成模块）
 *   3) 确保 main.c 已经提供 ih_lookup / ih_write4 / set_memory_x 等
 *
 * ── 原理 ──────────────────────────────────────────────
 * LinYu 的结论（strings 证据）：
 *   [LinYu] ttbrh init max=%d mode=uxn-dbi
 *   [LinYu] ttbrh arm slot=%d ... ghost=0x%lx xfer=0x%lx
 *   [LinYu] %s: emulate skip inst=0x%08x
 *
 * uxn-dbi = User-eXecute-Never + 动态二进制插桩。
 * 页保持“可读”，所以检测方读内存看到的是**原指令**；
 * 但 PTE 的 UXN 位被置上，一旦执行就触发 instruction abort。
 * 我们在 abort 里把 PC 挪到影子副本 —— 读原值、跑改值，靠的是权限位，
 * 不是两份物理页。
 *
 * ── 关键坑（我踩过，先看这里）────────────────────────
 * 1) 用户态 abort **不走 die notifier**。arm64_notify_die() 里
 *    if (user_mode(regs)) 直接 force_sig，不会 notify_die()。
 *    所以 register_die_notifier 这条路是死的，只能 hook do_mem_abort。
 * 2) do_mem_abort 是所有 data/instruction abort 的总入口，
 *    正常缺页也会进来。handler 必须第一行就判 ESR，不匹配立刻 return 0。
 * 3) 必须用“能吞掉原函数”的 hook —— kprobe 做不到（kprobe 无法阻止
 *    被探测函数继续执行），所以这一层只能 inline hook。
 * 4) 改完 PTE 必须 flush_tlb_mm，否则别的核还在用旧 TLB，不触发 abort。
 * 5) 影子副本要 set_memory_x 之后才能跳（和 tramp 一样）。
 *
 * ── ESR 解析（AArch64）────────────────────────────────
 *   EC = (esr >> 26) & 0x3f
 *   0x20 = Instruction Abort from lower EL   ← 我们要的
 *   0x21 = Instruction Abort from same EL
 *   0x24 = Data Abort from lower EL          ← 只读校验走这里，不要拦
 *   0x25 = Data Abort from same EL
 *
 * ── 代价 ──────────────────────────────────────────────
 * do_mem_abort 被所有缺页触发。即使第一行就 return 0，也多了
 * 一次函数调用 + 几条比较。缺页本来就是微秒级，可接受；
 * 但这是真机必须实测的一项。
 */

#ifndef PTE_UXN
#define PTE_UXN (_AT(pteval_t, 1) << 54)
#endif

#define SHADOW_EC_IABT_LOWER 0x20u

static bool on_shadow __read_mostly;

/* 配置从 /data/adb/modules/mymod/config 读取。
 * 为什么要这样：module_param 会在 /sys/module/<name>/parameters 建 sysfs 组，
 * 而 SUSFS 把 /sys/module/<name> 藏了，内核建组失败会打
 * "sysfs group 'parameters' not found" 并把模块名写进 Modules linked in
 * —— 等于自己把名字抖出来。去掉 module_param 就没有这个组。 */
static void load_config(void)
{
	struct file *f;
	char buf[512];
	loff_t pos = 0;
	ssize_t n;
	char *line, *nl, *eq, *k, *v;

	f = filp_open("/data/adb/modules/mymod/config", O_RDONLY, 0);
	if (IS_ERR(f))
		return;
	n = kernel_read(f, buf, sizeof(buf) - 1, &pos);
	filp_close(f, NULL);
	if (n <= 0)
		return;
	buf[n] = 0;

	line = buf;
	while (line && *line) {
		nl = strchr(line, '\n');
		if (nl)
			*nl = 0;
		eq = strchr(line, '=');
		if (eq) {
			*eq = 0;
			k = line;
			v = eq + 1;
			if (!strcmp(k, "on_tcp")) on_tcp = (v[0] == '1');
			else if (!strcmp(k, "on_status")) on_status = (v[0] == '1');
			else if (!strcmp(k, "on_maps")) on_maps = (v[0] == '1');
			else if (!strcmp(k, "on_kill")) on_kill = (v[0] == '1');
			else if (!strcmp(k, "on_attr")) on_attr = (v[0] == '1');
			else if (!strcmp(k, "on_connect")) on_connect = (v[0] == '1');
			else if (!strcmp(k, "on_adb")) on_adb = (v[0] == '1');
			else if (!strcmp(k, "on_hide_proc")) on_hide_proc = (v[0] == '1');
			else if (!strcmp(k, "on_hidepro")) on_hidepro = (v[0] == '1');
			else if (!strcmp(k, "on_ihook")) on_ihook = (v[0] == '1');
			else if (!strcmp(k, "on_shadow")) on_shadow = (v[0] == '1');
			else if (!strcmp(k, "on_syshide")) on_syshide = (v[0] == '1');
			else if (!strcmp(k, "on_comm_hide")) on_comm_hide = (v[0] == '1');
			else if (!strcmp(k, "on_wchan_hide")) on_wchan_hide = (v[0] == '1');
			else if (!strcmp(k, "on_stat_state")) on_stat_state_hide = (v[0] == '1');
			else if (!strcmp(k, "on_open_trace")) {
				on_open_trace = (v[0] == '1');
				if (on_open_trace)
					static_branch_enable(&mymod_open_trace_key);
				else
					static_branch_disable(&mymod_open_trace_key);
			}
			else if (!strcmp(k, "log_hits")) log_hits = (v[0] == '1');
			else if (!strcmp(k, "on_log")) on_log = (v[0] == '1');
			else if (!strcmp(k, "uid_min")) { unsigned int tmp; if (!kstrtouint(v, 10, &tmp)) uid_min = tmp; }
			else if (!strcmp(k, "allow_uid")) {
				/* 逗号分隔，最多 8 个：allow_uid=10376,10474 */
				char *pp = v;
				allow_uid_n = 0;
				while (pp && *pp && allow_uid_n < 8) {
					char *qq;
					unsigned int tt;
					while (*pp == ' ' || *pp == ',') pp++;
					if (!*pp) break;
					tt = (unsigned int)simple_strtoul(pp, &qq, 10);
					if (qq == pp) break;
					allow_uids[allow_uid_n++] = tt;
					pp = qq;
				}
			}
			else if (!strcmp(k, "protect_pid")) { int tmp; if (!kstrtoint(v, 10, &tmp)) protect_pid = tmp; }
			else if (!strcmp(k, "protect_comm"))
				strscpy(protect_comm_buf, v, sizeof(protect_comm_buf));
			else if (!strcmp(k, "hide_ports")) {
				/* 解析成功（至少一个合法端口）才覆盖内置默认，
				 * 免得 config 漏了这一项就一个端口都不藏。 */
				char *tok = v, *comma;
				unsigned short tp[MAX_HIDE_PORTS];
				char th[MAX_HIDE_PORTS][5];
				int n = 0, i;

				while (tok && *tok && n < MAX_HIDE_PORTS) {
					unsigned int np = 0;

					comma = strchr(tok, ',');
					if (comma)
						*comma = 0;
					if (!kstrtouint(tok, 10, &np) && np > 0 && np <= 65535) {
						tp[n] = (unsigned short)np;
						scnprintf(th[n], 5, "%04X", np);
						n++;
					}
					tok = comma ? comma + 1 : NULL;
				}
				if (n > 0) {
					for (i = 0; i < n; i++) {
						hide_ports[i] = tp[i];
						strscpy(hide_hex[i], th[i], 5);
					}
					hide_port_cnt = n;
				}
			}

		}
		line = nl ? nl + 1 : NULL;
	}
}
static ulong shadow_va;          /* 已废弃：改用 prctl(MC_SHADOW, va) */

struct shadow_slot {
	struct mm_struct *mm;
	unsigned long va;       /* 页对齐 */
	void *ghost;            /* 影子副本（内核侧可执行页） */
	pte_t saved_pte;
	bool armed;
	atomic64_t hits;
};
static struct shadow_slot shadow;

/* UXN-DBI 状态：ghost 页 + 重编译结果 */
/* 多页：最多同时保护 16 页（照文章 UXN_HOOK_MAX 的规模）。
 * 每个槽位各自持有一套 ghost 页 + DBI 状态 + 原页缓冲，
 * ih_abort_handler 逐个槽位比对地址，第一个命中的生效。
 * SHADOW_MAX_PAGES 定义在 prctl 常量区（那边先用）。 */
static struct ghost_page shadow_gp[SHADOW_MAX_PAGES];
static struct dbi_page   shadow_dbi[SHADOW_MAX_PAGES];
static u32              *shadow_orig[SHADOW_MAX_PAGES];
static unsigned long     shadow_va_tab[SHADOW_MAX_PAGES];
static atomic64_t        shadow_dbi_hits = ATOMIC64_INIT(0);
static bool              shadow_sym_ready;


/* ── PTE 层：打/清 UXN ── */
static int shadow_set_uxn(struct vm_area_struct *vma, unsigned long va, bool exec)
{
	pte_t *ptep = NULL;
	spinlock_t *ptl;
	pte_t pte;
	int ret;

	ret = follow_pte(vma->vm_mm, va, &ptep, &ptl);
	if (ret) {
		pr_err(DRV ": shadow: follow_pte failed va=0x%lx ret=%d\n", va, ret);
		return ret;
	}
	pte = ptep_get(ptep);
	if (!pte_present(pte)) {
		pr_err(DRV ": shadow: pte not present va=0x%lx pte=0x%llx\n",
		       va, (unsigned long long)pte_val(pte));
		pte_unmap_unlock(ptep, ptl);
		return -EFAULT;
	}
	/* 用 set_pte 而不是 set_pte_at。
	 *
	 * ARM64 的 set_pte_at 是个大宏，里面会调：
	 *   contpte_try_fold  → __contpte_try_fold   （连续 PTE 折叠，优化）
	 *   __sync_icache_dcache                      （icache 同步）
	 *   mte_sync_tags                             （MTE 标签）
	 * 这三个符号 GKI 都没导出（实测 /proc/kallsyms 里 __ksymtab_* 计数为 0），
	 * 模块一引用就 insmod 报 Unknown symbol。之前就是因此把整套影子页停掉。
	 *
	 * 但这里改的只是 PTE 的 UXN 权限位，不碰指令内容：
	 *   - icache 不用同步（没改代码字节）
	 *   - contpte 折叠只是性能优化，跳过不影响正确性
	 *   - MTE 标签跟权限位无关
	 * set_pte（= __set_pte）只写 PTE 值，正好够用。TLB 下面自己 flush。 */
	if (exec)
		set_pte(ptep, __pte(pte_val(pte) & ~PTE_UXN));
	else
		set_pte(ptep, __pte(pte_val(pte) | PTE_UXN));
	pte_unmap_unlock(ptep, ptl);
	/* 不用 flush_tlb_mm：它在这台机器上 ksymtab=0（未导出），
	 * 模块直接调会 insmod 报 Unknown symbol。符号自检只查 kallsyms
	 * （全符号表），拦不住这类问题，所以才漏到这里。
	 *
	 * 内联全刷：我们每次只改一页，理论上 tlbivae1is 更省，但要多拿
	 * 一个 VA 参数和 ASID；全刷一次几十微秒，只在 arm/disarm 各跑一次，
	 * 不在热路径上，直接全刷更省事也更不容易写错。 */
	asm volatile("dsb ishst\n\ttlbi vmalle1is\n\tdsb ish\n\tisb\n" ::: "memory");
	return 0;
}

/* ── abort handler：返回非 0 = 不执行原 do_mem_abort ── */
long ih_abort_handler(unsigned long addr, unsigned int esr, struct pt_regs *uregs)
{
	unsigned int ec;

	/* inline hook 原样保留 x0-x2 再进 handler：do_mem_abort 的第一个参数是
	 * 出错地址（不是 pt_regs 指针），三个参数照原样收下。 */
	if (!on_shadow || !shadow.armed || !uregs)
		return 0;

	ec = (esr >> 26) & 0x3fu;
	if (ec != SHADOW_EC_IABT_LOWER)         /* 只要 EL0 取指异常 */
		return 0;
	/* 用 DBI 的 offset_map 换算，不是简单的线性偏移。
	 *
	 * 原因是重编译会改变指令条数：一条 ADRP 可能展成 4 条 MOVZ/MOVK，
	 * 所以 ghost 里的第 k 条指令，不等于 target 页的第 k 条。
	 * offset_map 记录的就是 target[i] → ghost[offset_map[i]]。
	 *
	 * 跳过去之后执行流会在 ghost 页里正常跑：页内跳转都被改写成指向
	 * ghost 对应位置，跑出页边界的跳转按原目标重算偏移，所以能自然
	 * 回到 libart 等原库继续执行 —— 这正是旧版缺的那一环。 */
	{
		u64 new_pc;
		int i, np;

		/* 逐槽位找：每个槽位管一页，地址落在谁的区间就交给谁。
		 * 16 个槽位线性扫一遍，每槽两次比较（区间判断在
		 * dbi_translate 里），最坏 32 次比较，可忽略。 */
		np = smp_load_acquire(&shadow_npages);
		for (i = 0; i < np; i++) {
			/* 归属校验：槽位属于哪个 mm 必须对上。
			 * 现在的路径下别的进程走不到这里（它那页没打 UXN，
			 * 不会 fault），但槽位一旦被复用或 arm 失败，没有这一句
			 * 就会把 PC 改到别人 mm 里的 ghost 页。 */
			if (current->mm != shadow_gp[i].mm)
				continue;
			if (!dbi_translate(&shadow_dbi[i], addr, &new_pc))
				continue;
			uregs->pc = new_pc;
			atomic64_inc(&shadow.hits);
			atomic64_inc(&shadow_dbi_hits);
			return 1;       /* 吞掉，不跳原函数 */
		}
		return 0;               /* 不是我们保护的页 */
	}
}

/* ── 装配 ── */
static struct ihook ih_abort;

/* 由 prctl(MC_SHADOW, va) 调用：va 是目标进程自己上报的代码页地址。
 *
 * 为什么不能用 insmod 时的 current->mm：那时 current 是 ksud，
 * 它马上退出，那个 mm 立刻失效。影子页必须由**使用者进程自己**发起，
 * 那一刻 current 才是真正要保护的那个进程。 */
/* 释放一个槽位：还原 UXN → 释放 ghost → 释放原页缓冲。
 * 调用方负责把 shadow_npages 减下去。 */
static void shadow_free_slot(int slot)
{
	struct mm_struct *mm = shadow_gp[slot].mm;
	struct vm_area_struct *vma;

	if (mm) {
		mmap_read_lock(mm);
		vma = find_vma(mm, shadow_va_tab[slot]);
		if (vma)
			shadow_set_uxn(vma, shadow_va_tab[slot], true);
		mmap_read_unlock(mm);
	}
	if (shadow_gp[slot].installed)
		ghost_free(&shadow_gp[slot]);
	if (shadow_orig[slot]) {
		kfree(shadow_orig[slot]);
		shadow_orig[slot] = NULL;
	}
	memset(&shadow_dbi[slot], 0, sizeof(shadow_dbi[slot]));
	shadow_va_tab[slot] = 0;
}

/* 区间装页失败时回滚到 start：全有或全无。
 * 部分保护比不保护更危险 —— 调用方会以为整段都护住了，
 * 实际漏掉的页照样被校验。 */
static void shadow_rollback_to(int start)
{
	while (shadow_npages > start)
		shadow_free_slot(--shadow_npages);

	if (!shadow_npages && shadow.armed) {
		ih_remove(&ih_abort);
		shadow.armed = false;
	}
}

static int shadow_arm_page(unsigned long va)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	unsigned long page;
	u64 tpl;
	int ret, slot, attempt;

	if (shadow_npages >= SHADOW_MAX_PAGES)
		return -ENOSPC;
	if (!va || (va & ~PAGE_MASK))
		return -EINVAL;

	page = va & PAGE_MASK;

	/* 已经在保护表里就直接返回，重复 arm 不报错 */
	mm = current->mm;
	if (!mm)
		return -ESRCH;

	/* 去重必须同时比 mm。原来只比 VA，于是另一个进程报同一地址时会
	 * 静默返回 0 —— 调用方以为保护上了，其实一格都没有。 */
	{
		int i;

		for (i = 0; i < shadow_npages; i++)
			if (shadow_va_tab[i] == page && shadow_gp[i].mm == mm)
				return 0;
	}

	slot = shadow_npages;
	pr_err(DRV ": shadow: arm_page va=0x%lx slot=%d npages=%d\n",
	       page, slot, shadow_npages);

	/* ── UXN-DBI 装配 ──
	 *
	 * 和旧版的区别：旧版把整页拷到 module_alloc 出来的页里，执行流
	 * 跑进拷贝页就再也回不来（跑到页尾是未映射内存）。现在改成：
	 *
	 *   1. 从邻近可执行 VMA 抓一页 PTE 当模板（cache/shareability 要一致）
	 *   2. ghost_alloc 在目标进程页表里插 PTE —— 不产生 VMA，maps 零痕迹
	 *   3. 读原页 + DBI 重编译：所有 PC-relative 指令改写成在 ghost 也成立
	 *   4. 原页打 UXN —— 字节一个不动，检测方读到的还是原值
	 *   5. 装 do_mem_abort hook，fault 时按 offset_map 跳到 ghost 对应位置
	 */
	page = va & PAGE_MASK;

	/* apply_to_page_range 没导出（__ksymtab 计数 0），只能动态取。
	 * 物理地址直接用 virt_to_phys 内联，不需要符号。 */
	if (!shadow_sym_ready) {
		void *p1 = (void *)my_lookup_name("apply_to_page_range");

		if (!p1) {
			pr_err(DRV ": shadow: apply_to_page_range unavailable\n");
			return -ENOSYS;
		}
		ghost_set_symbols(p1);
		shadow_sym_ready = true;
	}

	tpl = ghost_pte_template(mm, page);
	if (!tpl) {
		pr_err(DRV ": shadow: no PTE template near 0x%lx\n", page);
		return -EINVAL;
	}

	/* ── 两档分配 ──
	 *
	 * 大多数页的展开率只有 1.0x-1.1x，一律按最坏 6 倍给 32KB 太浪费：
	 * 64 槽会吃掉 2MB 多，而且每页都要一次 order-3（32KB 连续）分配，
	 * 内存一碎片就失败。
	 *
	 * 所以先给 order=1（8KB = 2048 条），dbi_recompile 返回 -ENOSPC
	 * 说明装不下，再释放重来、升到 order=3（32KB = 8192 条容量，
	 * 上限仍按 DBI_GHOST_MAX_INSNS=6144 条，留 2 页余量）。
	 *
	 * 效果：常见页从 44KB 降到 12KB，64 槽总计约 768KB。 */
	for (attempt = 0; attempt < 2; attempt++) {
		int order = (attempt == 0) ? 1 : 3;
		u32 cap   = (attempt == 0) ? DBI_GHOST_SMALL_INSNS
					   : DBI_GHOST_MAX_INSNS;

		ret = ghost_alloc(current, page, 0x20000000UL, tpl, order,
				  &shadow_gp[slot]);
		if (ret) {
			pr_err(DRV ": shadow: ghost_alloc(order=%d) failed %d\n",
			       order, ret);
			return ret;
		}

		shadow_orig[slot] = kzalloc(PAGE_SIZE, GFP_KERNEL);
		if (!shadow_orig[slot]) {
			ghost_free(&shadow_gp[slot]);
			return -ENOMEM;
		}
		if (copy_from_user(shadow_orig[slot], (void __user *)page,
				   PAGE_SIZE)) {
			pr_err(DRV ": shadow: copy_from_user FAILED va=0x%lx slot=%d order=%d\n",
			       page, slot, order);
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
			ghost_free(&shadow_gp[slot]);
			return -EFAULT;
		}

		memset(&shadow_dbi[slot], 0, sizeof(shadow_dbi[slot]));
		shadow_dbi[slot].target_page = page;
		shadow_dbi[slot].ghost_page  = shadow_gp[slot].uva;
		shadow_dbi[slot].orig        = shadow_orig[slot];
		shadow_dbi[slot].ghost       = (u32 *)shadow_gp[slot].kva;
		shadow_dbi[slot].ghost_cap   = cap;

		ret = dbi_recompile(&shadow_dbi[slot]);
		if (ret == -ENOSPC && attempt == 0) {
			/* 小档装不下，整页重来换大档 */
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
			ghost_free(&shadow_gp[slot]);
			memset(&shadow_dbi[slot], 0, sizeof(shadow_dbi[slot]));
			continue;
		}
		if (ret) {
			pr_err(DRV ": shadow: dbi_recompile failed %d (order=%d)\n",
			       ret, order);
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
			ghost_free(&shadow_gp[slot]);
			return ret;
		}
		break;
	}
	dbi_report(&shadow_dbi[slot], "arm");
	/* dbi_recompile 把指令写进 ghost 的 kva 线性映射：先把 D-cache 清到 PoU，
	 * 再让其它 CPU 失效 I-cache，否则可能取到旧页内容直接崩。 */
	flush_icache_range((unsigned long)shadow_gp[slot].kva,
			   (unsigned long)shadow_gp[slot].kva +
			   (unsigned long)shadow_dbi[slot].ghost_count * 4);
	ghost_icache_sync();

	/* 影子页要挂 do_mem_abort 才能处理 UXN 触发的异常，那一步要用
	 * 写代码段的 aarch64_insn_patch_text。它只在 ihook_init 里查过，
	 * 而 ihook_init 被 on_ihook 挡着（on_ihook 永远是 0，inline hook
	 * 从没在真机跑通过）。不补这一步，ih_install 会以 -ENOSYS 返回，
	 * 影子页永远装不上。
	 *
	 * 这里单独查一次：符号在 kallsyms 里（实测 1 条），只是没导出
	 * （__ksymtab 计数 0），所以必须走 my_lookup_name，不能静态引用。 */
	/* 五个符号一起解析，和 ihook_init 走同一条路。
	 *
	 * 【v7.51 修】原来这里只补查了 aarch64_insn_patch_text，看到 ih_patch_arr
	 * 非空就往下走；可 ih_install 第一句是 p_module_alloc(PAGE_SIZE)，
	 * on_ihook=0（默认）时那四个指针从没被赋值 —— 空指针调用，PC 跳到 0。
	 * 影子页正要接 prctl 入口，一接上就是必崩。 */
	if (ih_sym_resolve()) {
		pr_err(DRV ": shadow: kernel symbols unavailable, cannot hook do_mem_abort\n");
		/* 走到这里 ghost_alloc 和 kzalloc 都已经成功：ghost 页带一个
		 * get_task_mm 的引用，不回滚就是持续性泄漏 —— App 反复 prctl
		 * 就能把 mm 引用钉死、进程退不干净。 */
		if (shadow_orig[slot]) {
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
		}
		ghost_free(&shadow_gp[slot]);
		return -ENOSYS;
	}

	/* do_mem_abort 只装一次：所有槽位共用同一个 hook，
	 * 靠 handler 里的地址比对分派到各自的 ghost 页。 */
	if (!shadow.armed) {
		if (ih_install(&ih_abort, &ih_abort_ptr, "do_mem_abort",
			       (void *)ih_abort_thunk)) {
			pr_err(DRV ": shadow: hook do_mem_abort failed\n");
			/* 把刚装好的这一页也撤回 */
			mmap_read_lock(mm);
			vma = find_vma(mm, page);
			if (vma)
				shadow_set_uxn(vma, page, true);
			mmap_read_unlock(mm);
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
			ghost_free(&shadow_gp[slot]);
			return -EIO;
		}
		shadow.armed = true;
	}

	shadow_va_tab[slot] = page;
	/* release：先让槽位内容对所有 CPU 可见，再放大 npages。
	 * abort handler 那边配对 smp_load_acquire。 */
	smp_store_release(&shadow_npages, slot + 1);

	/* ── 最后一步：让原页不可执行 ──
	 *
	 * 【顺序修正 2026-12-15，这是 v7.57 挂死的根因】
	 * 原来的顺序：ghost 建好 → 原页打 UXN → 查符号 → 装 do_mem_abort → 最后登记槽位。
	 * 打 UXN 那一刻这页对用户态就不可执行了，只要 TLB 一刷、又有谁执行到它，
	 * fault 立刻进来 —— 而那时 do_mem_abort 还没被 hook、shadow_va_tab[slot]
	 * 也还没写。原生 do_mem_abort 不认识这种 fault，直接崩，而且崩得连 Oops
	 * 都留不下（console-ramoops 只有「gh-watchdog hypervisor: wdog expired」）。
	 *
	 * 正确顺序：ghost 建好 → 符号就位 → handler 装上 → 槽位登记 → 最后才 UXN。
	 * 这样任何时刻进来的 fault 都有处理者、也找得到对应的 ghost 页。
	 *
	 * 失败回滚：撤掉刚登记的槽位，但 do_mem_abort 的 hook 留着 —— 它是所有
	 * 槽位共享的，别的页可能已经在用。 */
	{
		bool uxn_ok = false;
		int uret = -ENOENT;

		mmap_read_lock(mm);
		vma = find_vma(mm, page);
		if (vma)
			uret = shadow_set_uxn(vma, page, false);
		if (!uret)
			uxn_ok = true;
		mmap_read_unlock(mm);

		if (!uxn_ok) {
			pr_err(DRV ": shadow: uxn FAILED va=0x%lx slot=%d vma=%d ret=%d\n",
			       page, slot, vma ? 1 : 0, uret);
			shadow_va_tab[slot] = 0;
			smp_store_release(&shadow_npages, slot);
			kfree(shadow_orig[slot]);
			shadow_orig[slot] = NULL;
			ghost_free(&shadow_gp[slot]);
			return -EFAULT;
		}
	}
	pr_debug(DRV ": shadow armed slot=%d va=0x%lx ghost=0x%lx total=%d\n",
		 slot, page, shadow_gp[slot].uva, shadow_npages);
	return 0;
}

static void shadow_disarm(void)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;

	int i;

	if (!shadow_npages)
		return;

	/* 逐槽位拆：每页都要先还原 UXN，再走 ghost_free。
	 *
	 * ghost 页的释放必须走 ghost_free：
	 *   1. 它装的是 PTE（不是普通的 __get_free_page 直接映射），
	 *      要先清 PTE 再还物理页
	 *   2. 清完之后必须 IPI 广播 I-cache —— 否则某个 CPU 还缓存着
	 *      ghost 的指令行，页被回收重用后可能取到垃圾指令直接崩
	 * 这条就是文章里「Ghost 物理页 UAF」那个坑的修法，别退化成 free_page。 */
	/* 必须用 shadow_gp[i].mm，不能用 current->mm。
	 *
	 * shadow_disarm 是 mymod_exit 调的，那时的 current 是 rmmod/ksud
	 * 进程，它的 mm 跟被保护的那个 App 根本不是一个。拿 current->mm
	 * 去 find_vma 同一串 VA，找到的可能是完全无关的 VMA —— 然后
	 * shadow_set_uxn 会把别人一页的 UXN 设回去，等于随手改坏一个
	 * 陌生进程的代码页权限。
	 *
	 * shadow_gp[i].mm 是 ghost_alloc 里 get_task_mm 拿的，带引用计数，
	 * 活到 ghost_free 才 mmput，用它才安全。这段逻辑在
	 * shadow_free_slot 里，两边共用。 */
	mutex_lock(&shadow_lock);
	while (shadow_npages > 0) {
		int slot = shadow_npages - 1;

		/* 先把这一页的 UXN 清掉，再移出分派表，最后才释放 ghost；
		 * 全部清完再拆 do_mem_abort hook，避免无处理者的窗口。 */
		if (shadow_gp[slot].mm && shadow_va_tab[slot]) {
			mm = shadow_gp[slot].mm;
			mmap_read_lock(mm);
			vma = find_vma(mm, shadow_va_tab[slot]);
			if (vma)
				shadow_set_uxn(vma, shadow_va_tab[slot], true);
			mmap_read_unlock(mm);
		}
		smp_store_release(&shadow_npages, slot);
		shadow_free_slot(slot);
	}
	shadow.armed = false;
	shadow_npages = 0;
	ih_remove(&ih_abort);
	mutex_unlock(&shadow_lock);
	pr_debug(DRV ": shadow all disarmed hits=%lld\n",
		 (long long)atomic64_read(&shadow.hits));
}

/*
 * ── 还需要补的两块（真要用的时候）──────────────────
 * 1) 汇编跳板 ih_abort_thunk：和 ih_kill_thunk 一模一样，只是 bl 到
 *    ih_abort_handler。注意 do_mem_abort 只有 3 个参数，x0-x7 照样全压。
 * 2) 用户态入口：现在靠 module_param 给 shadow_va，只能保护 insmod
 *    那个进程自己的页。真用要加 ioctl 或 sysfs，让目标进程自己报 VA。
 *
 * ── 真机验证顺序（别跳）────────────────────────────
 * a. on_shadow=0 装模块，确认其它功能正常
 * b. 写个测试程序：mmap 一页代码、调 ioctl 报 VA、自己 exec 进去
 * c. 期望：cat /proc/<pid>/maps 看到的还是原内容；
 *    执行却走影子副本（在影子副本里放个 int3 或改返回值验证）
 * d. 看 dmesg：应出现 "shadow armed" 和 hits 递增
 * e. 卸载：先确认 hits 冻结、再 rmmod，看 "shadow disarmed"
 */
