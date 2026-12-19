/* SPDX-License-Identifier: GPL-2.0 */
/*
 * shadow_ghost.h —— VMA-less 的可执行影子页
 *
 * 为什么不用 module_alloc / vmalloc：
 *   - 那样得到的是内核地址，用户态执行不到
 *   - 如果 mmap 到目标进程，会多出一个 VMA，/proc/pid/maps 里看得见
 *
 * 做法：直接拿物理页，再用 apply_to_page_range 在目标进程页表里
 * 找一块空洞 VA 插 PTE。全程不经过 VMA 子系统，maps 里零痕迹。
 *
 * PTE 模板从邻居 VMA（比如 libxxx r-xp 的一页）继承：PTE 里的
 * MAIR index / NS / SH 这些属性来自 CPU 内存模型，瞎填会得到
 * uncached 或 shareability 错误的页，跑起来就崩。
 */
#ifndef _SHADOW_GHOST_H
#define _SHADOW_GHOST_H

#include <linux/types.h>
#include <linux/mm_types.h>

/* ARM64 PTE 位 */
#define GPTE_VALID      (1ULL << 0)
#define GPTE_TYPE_PAGE  (1ULL << 1)
#define GPTE_AF         (1ULL << 10)
#define GPTE_SH_INNER   (3ULL << 8)
#define GPTE_UXN        (1ULL << 54)
#define GPTE_PXN        (1ULL << 53)
#define GPTE_GP         (1ULL << 50)   /* BTI guarded page */
#define GPTE_AP2        (1ULL << 7)    /* RO */
#define GPTE_CONT       (1ULL << 52)   /* contiguous hint: 单页 ghost 不能继承 */
#define GPTE_AP1        (1ULL << 6)    /* user accessible */
#define GPTE_PFN_MASK   0x0000FFFFFFFFF000ULL

struct ghost_page {
	struct task_struct *task;
	struct mm_struct   *mm;
	unsigned long       uva;        /* 目标进程里的 VA */
	unsigned long       kva;        /* 内核侧可写映射（linear map） */
	unsigned long       pa;         /* 物理地址 */
	u64                 pte_used;   /* 装进去的 PTE 值 */
	int                 order;
	int                 installed;
};

/* 注入两个动态符号：apply_to_page_range / virt_to_phys。
 * 这两个 GKI 都没导出，必须 my_lookup_name 取到后传进来。 */
void ghost_set_symbols(void *apply_range, void *virt_to_phys);

/* 分配并装上 ghost 页。near 是"想靠近哪个地址"，range 是搜索范围。 */
int  ghost_alloc(struct task_struct *task, unsigned long near,
		 unsigned long range, u64 pte_template, int order,
		 struct ghost_page *out);
/* 拆掉 PTE 并释放物理页（带 IPI + I-cache 广播） */
void ghost_free(struct ghost_page *gp);
/* 写完 ghost 指令后：清 D-cache 到 PoU 并让其它 CPU 失效 I-cache */
void ghost_icache_sync(void);
/* 读邻近 VMA 的一页 PTE 作为模板。找不到返回 0。 */
u64  ghost_pte_template(struct mm_struct *mm, unsigned long near);

#endif
