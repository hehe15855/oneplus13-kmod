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

static bool on_shadow;
module_param(on_shadow, bool, 0644);
static ulong shadow_va;          /* 已废弃：改用 prctl(MC_SHADOW, va) */
module_param(shadow_va, ulong, 0444);

struct shadow_slot {
	struct mm_struct *mm;
	unsigned long va;       /* 页对齐 */
	void *ghost;            /* 影子副本（内核侧可执行页） */
	pte_t saved_pte;
	bool armed;
	atomic64_t hits;
};
static struct shadow_slot shadow;

/* ── PTE 层：打/清 UXN ── */
static int shadow_set_uxn(struct vm_area_struct *vma, bool exec)
{
	pte_t *ptep = NULL;
	spinlock_t *ptl;
	pte_t pte;
	int ret;

	ret = follow_pte(vma, shadow.va, &ptep, &ptl);
	if (ret)
		return ret;
	pte = ptep_get(ptep);
	if (!pte_present(pte)) {
		pte_unmap_unlock(ptep, ptl);
		return -EFAULT;
	}
	if (exec)
		set_pte_at(vma->vm_mm, shadow.va, ptep,
			   __pte(pte_val(pte) & ~PTE_UXN));
	else
		set_pte_at(vma->vm_mm, shadow.va, ptep,
			   __pte(pte_val(pte) | PTE_UXN));
	pte_unmap_unlock(ptep, ptl);
	flush_tlb_mm(vma->vm_mm);
	return 0;
}

/* ── 备好影子副本 ── */
static int shadow_prepare(struct mm_struct *mm, unsigned long va)
{
	struct vm_area_struct *vma;
	void *dst;

	dst = (void *)__get_free_page(GFP_KERNEL);
	if (!dst)
		return -ENOMEM;

	mmap_read_lock(mm);
	vma = find_vma(mm, va);
	if (!vma || !vma->vm_file) {     /* 只支持文件映射的代码页 */
		mmap_read_unlock(mm);
		free_page((unsigned long)dst);
		return -EINVAL;
	}
	if (copy_from_user(dst, (void __user *)va, PAGE_SIZE)) {
		mmap_read_unlock(mm);
		free_page((unsigned long)dst);
		return -EFAULT;
	}
	shadow.mm = mm;
	shadow.va = va & PAGE_MASK;
	shadow.ghost = dst;
	p_set_memory_x((unsigned long)dst, 1);
	flush_icache_range((unsigned long)dst, (unsigned long)dst + PAGE_SIZE);
	mmap_read_unlock(mm);
	return 0;
}

/* ── abort handler：返回非 0 = 不执行原 do_mem_abort ── */
static long ih_abort_handler(const struct pt_regs *regs)
{
	struct pt_regs *r = (struct pt_regs *)regs;
	unsigned long addr;
	unsigned int esr, ec;
	struct pt_regs *uregs;

	if (!on_shadow || !shadow.armed || !r)
		return 0;

	addr  = (unsigned long)r->regs[0];      /* do_mem_abort(addr, esr, regs) */
	esr   = (unsigned int)r->regs[1];
	uregs = (struct pt_regs *)r->regs[2];
	if (!uregs)
		return 0;

	ec = (esr >> 26) & 0x3fu;
	if (ec != SHADOW_EC_IABT_LOWER)         /* 只要 EL0 取指异常 */
		return 0;
	if (addr < shadow.va || addr >= shadow.va + PAGE_SIZE)
		return 0;

	uregs->pc = (unsigned long)shadow.ghost + (addr - shadow.va);
	atomic64_inc(&shadow.hits);
	return 1;                               /* 吞掉，不跳原函数 */
}

/* ── 装配 ── */
static struct ihook ih_abort;

/* 由 prctl(MC_SHADOW, va) 调用：va 是目标进程自己上报的代码页地址。
 *
 * 为什么不能用 insmod 时的 current->mm：那时 current 是 ksud，
 * 它马上退出，那个 mm 立刻失效。影子页必须由**使用者进程自己**发起，
 * 那一刻 current 才是真正要保护的那个进程。 */
static int shadow_arm_at(unsigned long va)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	int ret;

	if (shadow.armed)
		return -EBUSY;
	if (!va || (va & ~PAGE_MASK))
		return -EINVAL;

	mm = current->mm;
	if (!mm)
		return -ESRCH;

	ret = shadow_prepare(mm, va);
	if (ret)
		return ret;

	mmap_read_lock(mm);
	vma = find_vma(mm, shadow.va);
	if (!vma || shadow_set_uxn(vma, false)) {
		mmap_read_unlock(mm);
		return -EFAULT;
	}
	mmap_read_unlock(mm);

	if (ih_install(&ih_abort, &ih_abort_ptr, "do_mem_abort",
		       (void *)ih_abort_thunk)) {
		pr_err(DRV ": shadow: hook do_mem_abort failed
");
		return -EIO;
	}
	shadow.armed = true;
	pr_info(DRV ": shadow armed va=0x%lx ghost=%px
", shadow.va, shadow.ghost);
	return 0;
}

static void shadow_disarm(void)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;

	if (!shadow.armed)
		return;
	ih_remove(&ih_abort);
	if (shadow.ghost) {
		p_set_memory_nx((unsigned long)shadow.ghost, 1);
		free_page((unsigned long)shadow.ghost);
		shadow.ghost = NULL;
	}
	mm = current->mm;
	if (mm) {
		mmap_read_lock(mm);
		vma = find_vma(mm, shadow.va);
		if (vma)
			shadow_set_uxn(vma, true);
		mmap_read_unlock(mm);
	}
	shadow.armed = false;
	pr_info(DRV ": shadow disarmed hits=%lld\n",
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
