/* SPDX-License-Identifier: GPL-2.0 */
/*
 * shadow_dbi.h —— UXN-DBI 的指令重编译层
 *
 * 背景：UXN（PTE bit 54）是按页生效的。给某一页打了 UXN 之后，页上
 * 所有函数的取指都会触发 instruction abort。如果只把 PC 挪到一份
 * 整页拷贝上，执行流会顺着拷贝页一路跑下去、跑到页尾就是未映射内存。
 *
 * DBI（动态二进制插桩）解决的就是这件事：把整页指令重新"编译"一份，
 * 所有 PC-relative 指令（B/BL/B.cond/CBZ/TBZ/ADR/ADRP/LDR literal）
 * 全部改写成在 ghost 页里也成立的形式，页内跳转直接指向 ghost 对应位置。
 *
 * 设计参考：看雪《一个零字节修改的 ARM64 Android Hook 框架实现》
 *          （aweme 实测 267,735 次 fault / 30 秒 / 0 崩溃）
 *
 * 关键点：
 *   1. offset_map[target_idx] = ghost_idx，页内跳转靠它换算
 *   2. 前向页内跳转先 emit 占位（imm=0），主循环结束后回填
 *   3. 页内跳转一律翻译到 ghost 地址，绝不用 far-jump 展开
 *      —— 否则要用 scratch 寄存器，ART 的 X17 是 IMT key，一碰就崩
 */
#ifndef _SHADOW_DBI_H
#define _SHADOW_DBI_H

#include <linux/types.h>

#define DBI_PAGE_SIZE        4096
#define DBI_TARGET_INSNS     (DBI_PAGE_SIZE / 4)   /* 1024 */
#define DBI_GHOST_SMALL_INSNS 2048                 /* 小档：2 页 = 8KB，够 2x 展开 */
#define DBI_GHOST_MAX_INSNS  6144                  /* 大档：最坏展开 6x，留余量 */
#define DBI_PENDING_MAX      512

/* 前向页内跳转的种类 */
enum dbi_branch_kind {
	DBI_BR_B       = 0,   /* imm26 */
	DBI_BR_BCOND   = 1,   /* imm19 + cond */
	DBI_BR_CBZ     = 2,   /* imm19 */
	DBI_BR_TBZ     = 3,   /* imm14 */
};

struct dbi_pending {
	int      ghost_idx;      /* ghost 中要回填的 word 下标 */
	u32      enc_template;   /* 去掉 imm 的模板 */
	u16      target_tidx;    /* 目标在 target 页内的 word 下标 */
	u8       kind;
};

struct dbi_page {
	u64      target_page;    /* 被保护页的 VA */
	u64      ghost_page;     /* ghost 页的 VA（用户态可见的地址） */
	const u32 *orig;         /* target 页内容（内核可读映射） */
	u32      *ghost;         /* ghost 页内容（内核可写映射） */
	int      ghost_count;    /* 已 emit 的 word 数 */
	int      ghost_cap;

	u16      offset_map[DBI_TARGET_INSNS];
	struct dbi_pending pending[DBI_PENDING_MAX];
	int      n_pending;

	/* 统计 */
	int      fixed;          /* 页外跳转，直接重算偏移成功 */
	int      expanded;       /* 需要展开（ADRP→MOVZ/MOVK） */
	int      passthrough;    /* 原样拷贝 */
	int      failed;         /* 无法处理，填 NOP */
	int      intra_fixed;    /* 页内跳转已翻译 */
};

/* 把一个 index 换成 ghost 里的 word 下标 */
static inline u16 dbi_map(const struct dbi_page *d, u32 tidx)
{
	return (tidx < DBI_TARGET_INSNS) ? d->offset_map[tidx] : 0;
}

/* target VA → ghost VA。命中返回 true。
 *
 * 额外保护：如果这条指令在重编译时失败被填了 NOP，
 * 跳过去会执行 NOP 然后滑到下一条 —— 行为完全错。
 * 编译失败的页不允许 arm（见 dbi_recompile 的返回值），
 * 但这里再挡一层：offset_map 指向的内容是 NOP 时返回 false，
 * 让调用方走原 do_mem_abort（保持原始异常语义，不静默改变行为）。 */
static inline bool dbi_translate(const struct dbi_page *d, u64 target_pc, u64 *out)
{
	u64 off;
	u16 gidx;

	if (!d->ghost_count || target_pc < d->target_page)
		return false;
	off = target_pc - d->target_page;
	if (off >= DBI_PAGE_SIZE)
		return false;
	gidx = d->offset_map[off >> 2];
	/* 目标指令被填 NOP（编译失败占位）→ 不跳转 */
	if (gidx < d->ghost_count && d->ghost &&
	    d->ghost[gidx] == 0xD503201Fu &&
	    d->orig[off >> 2] != 0xD503201Fu)
		return false;
	*out = d->ghost_page + (u64)gidx * 4;
	return true;
}

/* 重编译整页。返回 0 成功，负数为错误码。 */
int  dbi_recompile(struct dbi_page *d);
/* 打印一行统计，供 dmesg 观察 */
void dbi_report(const struct dbi_page *d, const char *tag);

#endif /* _SHADOW_DBI_H */
