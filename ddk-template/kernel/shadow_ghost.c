/* SPDX-License-Identifier: GPL-2.0 */
/*
 * shadow_ghost.c —— VMA-less 可执行影子页
 *
 * 符号策略：apply_to_page_range / virt_to_phys 在 GKI 上没导出（ksymtab
 * 计数为 0），必须 my_lookup_name 动态取；__get_free_pages / free_pages /
 * smp_call_function / find_vma 是导出的，直接用。
 *
 * 释放顺序（这是文章里第二个坑的正解）：
 *   1. 清 PTE
 *   2. dsb/tlbi/dsb/ic ialluis/isb
 *   3. smp_call_function 让每个 CPU 都过一遍异常入口 + I-cache 失效
 *   4. 才 free_pages
 * 少第 3 步，某个 CPU 可能还缓存着 ghost 的指令行，页被回收重用后
 * 从 I-cache miss 取到垃圾指令 → 用户态 UDF 或内核 panic。
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/gfp.h>
#include <linux/smp.h>
#include <linux/string.h>
#include "shadow_ghost.h"

typedef int  (*apply_to_page_range_fn)(struct mm_struct *mm, unsigned long addr,
				       unsigned long size,
				       int (*fn)(pte_t *, unsigned long, void *),
				       void *data);
typedef unsigned long (*virt_to_phys_fn)(const volatile void *x);

static apply_to_page_range_fn p_apply_range;
static virt_to_phys_fn       p_virt_to_phys;

void ghost_set_symbols(void *apply_range, void *virt_to_phys)
{
	p_apply_range  = (apply_to_page_range_fn)apply_range;
	p_virt_to_phys = (virt_to_phys_fn)virt_to_phys;
}

/* ── PTE 读写回调 ─────────────────────────────────────── */

struct pte_op {
	u64 want;      /* 要写的 PTE（write 模式） */
	u64 got;       /* 读到的 PTE（read 模式） */
	int mode;      /* 0=read 1=write 2=clear */
	int done;
};

static int pte_cb(pte_t *ptep, unsigned long addr, void *data)
{
	struct pte_op *op = (struct pte_op *)data;
	u64 *p = (u64 *)ptep;

	switch (op->mode) {
	case 0:
		op->got = *p;
		op->done = 1;
		return 0;
	case 1:
		if (*p != 0 && (*p & GPTE_VALID))
			return -EEXIST;      /* 已经被占用，不能抢 */
		*p = op->want;
		op->done = 1;
		return 0;
	case 2:
		*p = 0;
		op->done = 1;
		return 0;
	default:
		return -EINVAL;
	}
}

u64 ghost_pte_template(struct mm_struct *mm, unsigned long near)
{
	struct pte_op op = { .mode = 0 };
	struct vm_area_struct *vma;
	unsigned long addr;

	if (!mm || !p_apply_range)
		return 0;

	/* 从 near 附近找一个可执行的 VMA，取它中间一页的 PTE。
	 *
	 * vma 必须先初始化成 NULL：如果 near 低于 0x10000，for 循环
	 * 一次都不跑，vma 是栈上的垃圾值，后面 if (!vma) 判不出来。
	 * 另外循环自然结束时 vma 是最后一次迭代的值，可能非空但不是
	 * 我们要的 exec VMA —— 所以用 found 标记，别只看 !vma。 */
	{
		bool found = false;

		mmap_read_lock(mm);
		for (addr = near & PAGE_MASK; addr > 0x10000; addr -= PAGE_SIZE) {
			vma = find_vma(mm, addr);
			if (vma && (vma->vm_flags & VM_EXEC) && vma->vm_file) {
				found = true;
				break;
			}
		}
		mmap_read_unlock(mm);
		if (!found)
			return 0;
	}

	/* 只读它的 PTE 值，不改 */
	if (p_apply_range(mm, addr & PAGE_MASK, PAGE_SIZE, pte_cb, &op))
		return 0;
	return op.done ? op.got : 0;
}

/* ── 找空洞 VA ────────────────────────────────────────── */

/*
 * 在 near 附近找一个能容纳 2^order 页的连续空洞。
 *
 * 坑：只检查"有一页空隙"是不够的。aweme 那种密集进程里，单页空隙
 * 很多，但装第 2 页 PTE 时就撞到相邻 VMA（-EEXIST），只能回滚。
 * 必须一次就找够连续 need 字节的洞。
 */
static unsigned long find_hole(struct mm_struct *mm, unsigned long near,
			       unsigned long range, unsigned long need)
{
	struct vm_area_struct *vma;
	unsigned long addr = near & PAGE_MASK;
	unsigned long lo, hi;

	mmap_read_lock(mm);

	/* 从 near 往上找。
	 *
	 * find_vma 返回的是"起始地址 >= addr 的第一个 VMA"，找不到**不等于**
	 * 这里是空洞 —— 也可能是整个地址空间的高位（stack 之上、vvar/vdso
	 * 附近）。原来 if (!vma) break 之后直接 return addr，会在从未映射的
	 * 区域硬插一个可执行可写页，把目标进程内存布局打乱。
	 *
	 * 正确做法：找到空洞必须满足两件事：
	 *   1. 当前 addr 落在某个 VMA 的 vm_end 之后（prev 已越过）
	 *   2. 到下一个 VMA 的 vm_start 之间的空隙 >= need
	 * 上方没有 VMA 时，用 mm->mmap_base 作为上界，不允许越过它。 */
	for (; addr + need < near + range; ) {
		vma = find_vma(mm, addr);
		if (!vma) {
			/* 上方再没有任何 VMA：只有在 mmap_base 之下的空洞才可用 */
			if (addr >= mm->mmap_base)
				break;                  /* 越过 mmap_base，不可用 */
			if (mm->mmap_base - addr >= need) {
				mmap_read_unlock(mm);
				return addr;
			}
			break;
		}
		if (addr < vma->vm_start) {
			/* 空洞：addr .. vma->vm_start */
			if (vma->vm_start - addr >= need) {
				mmap_read_unlock(mm);
				return addr;
			}
		}
		/* addr 落在 VMA 内或空洞不够：跳到该 VMA 末尾继续 */
		if (vma->vm_end <= addr) {
			/* 防御：vm_end 不前进会死循环 */
			addr += PAGE_SIZE;
			continue;
		}
		addr = vma->vm_end;
	}

	/* 往下找：同样不能只看 !vma。
	 *
	 * 下界写清楚：不能低到 near - range（防下溢），也不能低于 0x10000
	 * （保留低地址区）。原来条件是 addr + range > near，range 传
	 * 0x20000000 时几乎恒真，实际只靠 addr > 0x10000 停 —— 读起来像
	 * 有范围控制其实没有，这里改成显式比较。 */
	{
		unsigned long floor = (near > range) ? (near - range) : 0x10000UL;

		if (floor < 0x10000UL)
			floor = 0x10000UL;

	for (addr = (near & PAGE_MASK); addr > floor; ) {
		vma = find_vma(mm, addr);
		if (!vma) {
			/* addr 下方没有任何 VMA：空洞是 [0x10000, addr) */
			if (addr - 0x10000 >= need) {
				mmap_read_unlock(mm);
				return addr - need;
			}
			break;
		}
		if (vma->vm_start < addr && addr < vma->vm_end) {
			addr = vma->vm_start;
			continue;
		}
		lo = vma->vm_end;
		hi = addr;
		if (hi > lo && hi - lo >= need) {
			mmap_read_unlock(mm);
			return lo;
		}
		if (vma->vm_start >= addr) {
			if (addr <= PAGE_SIZE)
				break;
			addr -= PAGE_SIZE;
			continue;
		}
		addr = vma->vm_start;
	}
	}

	mmap_read_unlock(mm);
	return 0;
}

/* ── 分配 ─────────────────────────────────────────────── */

int ghost_alloc(struct task_struct *task, unsigned long near,
		unsigned long range, u64 pte_template, int order,
		struct ghost_page *out)
{
	unsigned long kva, uva, pa;
	int npages = 1 << order;
	int i, ret = 0;

	if (!task || !out || !p_apply_range || !p_virt_to_phys)
		return -EINVAL;
	if (order < 0 || order > 4)
		return -EINVAL;

	memset(out, 0, sizeof(*out));

	/* 1. 物理页（连续） */
	kva = __get_free_pages(GFP_KERNEL | __GFP_ZERO, order);
	if (!kva)
		return -ENOMEM;
	pa = p_virt_to_phys((void *)kva);

	/* 2. 目标进程 mm */
	out->task = task;
	out->mm = get_task_mm(task);
	if (!out->mm) {
		free_pages(kva, order);
		return -ESRCH;
	}

	/* 3. 找空洞 */
	uva = find_hole(out->mm, near, range, (unsigned long)npages * PAGE_SIZE);
	if (!uva) {
		mmput(out->mm);
		free_pages(kva, order);
		return -ENOSPC;
	}

	/* 4. 逐页插 PTE */
	for (i = 0; i < npages; i++) {
		struct pte_op op = { .mode = 1 };
		u64 page_pa = pa + (u64)i * PAGE_SIZE;

		op.want = (pte_template & ~GPTE_PFN_MASK) | (page_pa & GPTE_PFN_MASK);
		op.want |= GPTE_VALID | GPTE_TYPE_PAGE | GPTE_AF;
		op.want |= GPTE_SH_INNER;
		op.want |= GPTE_AP1;              /* 用户可访问 */
		op.want &= ~GPTE_AP2;             /* 可写（我们往里写 shellcode） */
		op.want &= ~GPTE_UXN;             /* 可执行 */
		op.want &= ~GPTE_PXN;             /* 内核也能读 */
		op.want &= ~GPTE_GP;              /* 清 BTI guarded，否则 br 进来会异常 */

		ret = p_apply_range(out->mm, uva + (unsigned long)i * PAGE_SIZE,
				    PAGE_SIZE, pte_cb, &op);
		if (ret || !op.done) {
			/* 回滚已装的前 i 页 */
			int j;

			for (j = 0; j < i; j++) {
				struct pte_op c = { .mode = 2 };

				p_apply_range(out->mm,
					      uva + (unsigned long)j * PAGE_SIZE,
					      PAGE_SIZE, pte_cb, &c);
			}
			mmput(out->mm);
			free_pages(kva, order);
			return -EFAULT;
		}
		if (i == 0)
			out->pte_used = op.want;
	}

	/* 5. TLB 同步 */
	asm volatile("dsb ishst\n\ttlbi vmalle1is\n\tdsb ish\n\tisb\n" ::: "memory");

	out->uva = uva;
	out->kva = kva;
	out->pa  = pa;
	out->order = order;
	out->installed = 1;
	return 0;
}

/* ── 释放 ─────────────────────────────────────────────── */

static void ghost_icache_ipi(void *arg)
{
	(void)arg;
	/* 过一遍异常入口，让流水线彻底清空，再刷 I-cache */
	asm volatile(
		"dsb ish\n\t"
		"ic ialluis\n\t"
		"dsb ish\n\t"
		"isb\n"
		::: "memory");
}

void ghost_free(struct ghost_page *gp)
{
	int npages, i;

	if (!gp || !gp->installed)
		return;
	npages = 1 << gp->order;

	/* 1. 清 PTE */
	if (p_apply_range) {
		for (i = 0; i < npages; i++) {
			struct pte_op op = { .mode = 2 };

			p_apply_range(gp->mm, gp->uva + (unsigned long)i * PAGE_SIZE,
				      PAGE_SIZE, pte_cb, &op);
		}
	}

	/* 2. 本 CPU 的 TLB + I-cache */
	asm volatile("dsb ishst\n\ttlbi vmalle1is\n\tdsb ish\n"
		     "\tic ialluis\n\tdsb ish\n\tisb\n" ::: "memory");

	/* 3. 其它 CPU：IPI 同步等待（on_each_cpu 在这台机器上取不到，
	 *    smp_call_function 等价且已导出；wait=1 表示等所有 CPU 完成） */
	smp_call_function(ghost_icache_ipi, NULL, 1);

	/* 4. 现在没有任何 CPU 能从这些物理页执行了，可以还回去 */
	if (gp->kva)
		free_pages(gp->kva, gp->order);

	gp->installed = 0;
	gp->kva = 0;
	if (gp->mm) {
		mmput(gp->mm);
		gp->mm = NULL;
	}
}
