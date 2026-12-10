/* SPDX-License-Identifier: GPL-2.0 */
/*
 * shadow_dbi.c —— UXN-DBI 指令重编译
 *
 * 逐条看 target 页，生成一份"在 ghost 位置也能正确执行"的副本。
 *
 * 所有 PC-relative 指令都必须改写：
 *   B / BL / B.cond / CBZ / CBNZ / TBZ / TBNZ  分支
 *   ADR / ADRP                                 取地址
 *   LDR/LDRSW/PRFM/SIMD LDR (literal)          从 PC 附近读数据
 *
 * 页内目标：直接指向 ghost 里对应的位置（靠 offset_map 换算）
 * 页外目标：重算偏移；B.cond 超 ±1MB 时反转条件 + 远跳（见下）
 */

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/types.h>
#include "shadow_dbi.h"

/* ── 小工具 ───────────────────────────────────────────── */

static inline s64 sext(u64 v, int bits)
{
	int shift = 64 - bits;

	return (s64)(v << shift) >> shift;
}

/* 在 ghost 尾部追加一条指令 */
static inline int emit(struct dbi_page *d, u32 insn)
{
	if (d->ghost_count >= d->ghost_cap)
		return -ENOSPC;
	d->ghost[d->ghost_count] = insn;
	d->ghost_count++;
	return 0;
}

/* 当前 ghost 写指针对应的 VA */
static inline u64 ghost_pc(const struct dbi_page *d)
{
	return d->ghost_page + (u64)d->ghost_count * 4;
}

static inline bool intra(const struct dbi_page *d, u64 addr)
{
	return addr >= d->target_page && addr < d->target_page + DBI_PAGE_SIZE;
}

/* ── 分支编码 ─────────────────────────────────────────── */

/* B/BL: imm26，范围 ±128MB，一条指令 */
static int enc_branch_imm26(u32 base, s64 delta, u32 *out)
{
	s64 imm = delta >> 2;

	if (delta & 3)
		return -EINVAL;          /* 未对齐，ARM64 分支不允许 */
	if (imm < -(1LL << 25) || imm >= (1LL << 25))
		return -ERANGE;
	*out = base | ((u32)imm & 0x03FFFFFFu);
	return 0;
}

/* B.cond: imm19，范围 ±1MB */
static int enc_bcond(u32 cond, s64 delta, u32 *out)
{
	s64 imm = delta >> 2;

	if (delta & 3)
		return -EINVAL;
	if (imm < -(1LL << 18) || imm >= (1LL << 18))
		return -ERANGE;
	*out = 0x54000000u | (((u32)imm & 0x7FFFFu) << 5) | (cond & 0xFu);
	return 0;
}

/* CBZ/CBNZ: imm19 */
static int enc_cbz(u32 insn, s64 delta, u32 *out)
{
	s64 imm = delta >> 2;
	u32 tpl;

	if (delta & 3)
		return -EINVAL;
	if (imm < -(1LL << 18) || imm >= (1LL << 18))
		return -ERANGE;
	tpl = insn & ~(0x7FFFFu << 5);        /* 去掉 imm19 */
	*out = tpl | (((u32)imm & 0x7FFFFu) << 5);
	return 0;
}

/* TBZ/TBNZ: imm14，范围 ±32KB */
static int enc_tbz(u32 insn, s64 delta, u32 *out)
{
	s64 imm = delta >> 2;
	u32 tpl;

	if (delta & 3)
		return -EINVAL;
	if (imm < -(1LL << 13) || imm >= (1LL << 13))
		return -ERANGE;
	tpl = insn & ~(0x3FFFu << 5);
	*out = tpl | (((u32)imm & 0x3FFFu) << 5);
	return 0;
}

/* ── 64 位立即数加载（ADRP 用）───────────────────────── */

/*
 * 生成 MOVZ/MOVK 序列把 imm 装进 Xd。
 * 返回指令条数，恒为 1..4（不会返回负数）—— 调用方那两个
 * "if (n < 0) return n" 是防御性写法，实际不会进。
 */
static int emit_mov_imm64(u32 insns[4], u32 rd, u64 imm)
{
	/* 标准写法：找到第一个非零 16 位块用 MOVZ 起头（自带 LSL 移位，
	 * 其它位自动清零），之后所有非零块用 MOVK 填。
	 *
	 * 原实现在"跳过零块但没 started"的分支里会漏发起头指令，
	 * 最后兜底 MOVZ Xd,#0 —— 目标地址直接变 0，ghost 里往空指针读。
	 *
	 * 这里不再跳零块：第一个非零块 MOVZ，其后每块都 MOVK（包括零块，
	 * 零块 MOVK 也是合法的，只是多一条指令，换正确性）。 */
	int n = 0;
	int shift;
	bool started = false;

	for (shift = 0; shift < 64; shift += 16) {
		u16 chunk = (u16)((imm >> shift) & 0xFFFFu);
		u32 hw = (u32)(shift / 16);

		if (!started) {
			if (chunk == 0 && shift < 48)
				continue;            /* 低位的零块可以安全跳过（还没起头） */
			/* MOVZ Xd, #chunk, LSL #(hw*16) */
			insns[n++] = 0xD2800000u | (hw << 21) |
				     ((u32)chunk << 5) | (rd & 0x1Fu);
			started = true;
		} else {
			/* MOVK Xd, #chunk, LSL #(hw*16) */
			insns[n++] = 0xF2800000u | (hw << 21) |
				     ((u32)chunk << 5) | (rd & 0x1Fu);
		}
		if (n >= 4)
			break;
	}

	if (!started) {
		/* imm == 0 */
		insns[n++] = 0xD2800000u | (rd & 0x1Fu);
	}
	return n;
}

/*
 * ADRP：把 PC-relative 的页基址换成绝对地址。
 *
 * 原指令算的是 (orig_pc & ~0xFFF) + (imm21 << 12)，
 * 在 ghost 里执行会算错，所以直接展开成 MOVZ/MOVK 绝对加载。
 */
static int recomp_adrp(struct dbi_page *d, u32 insn, u64 orig_pc)
{
	u32 rd    = insn & 0x1Fu;
	u64 immlo = (insn >> 29) & 0x3u;
	u64 immhi = (insn >> 5) & 0x7FFFFu;
	s64 imm21 = sext((immhi << 2) | immlo, 21);
	u64 target = (orig_pc & ~0xFFFULL) + ((u64)imm21 << 12);
	u32 seq[4];
	int n, i;

	n = emit_mov_imm64(seq, rd, target);
	if (n < 0)
		return n;
	for (i = 0; i < n; i++)
		if (emit(d, seq[i]) < 0)
			return -ENOSPC;
	d->expanded++;
	return 0;
}

/* ADR：范围仅 ±1MB，同样展开成绝对加载 */
static int recomp_adr(struct dbi_page *d, u32 insn, u64 orig_pc)
{
	u32 rd    = insn & 0x1Fu;
	u64 immlo = (insn >> 29) & 0x3u;
	u64 immhi = (insn >> 5) & 0x7FFFFu;
	s64 imm21 = sext((immhi << 2) | immlo, 21);
	u64 target = orig_pc + (u64)imm21;
	u32 seq[4];
	int n, i;

	n = emit_mov_imm64(seq, rd, target);
	if (n < 0)
		return n;
	for (i = 0; i < n; i++)
		if (emit(d, seq[i]) < 0)
			return -ENOSPC;
	d->expanded++;
	return 0;
}

/*
 * LDR (literal)：从 PC+imm19*4 读数据到寄存器。
 * 在 ghost 里这个偏移指向 ghost 附近，不是原数据。
 * 展开成：MOVZ/MOVK Xd, <原地址> ; LDR Xd, [Xd]
 */
static int recomp_ldr_lit(struct dbi_page *d, u32 insn, u64 orig_pc, int pass)
{
	u32 rt = insn & 0x1Fu;
	s64 imm19 = sext((insn >> 5) & 0x7FFFFu, 19);
	u64 target = orig_pc + ((u64)imm19 << 2);
	u32 seq[4];
	int n, i;

	/* target 可以落在任何页（.rodata 常在别的页）—— 没有"必须同页"
	 * 的约束：这里把地址算成绝对值再读，UXN 只拦执行不拦读，读别页
	 * 完全合法。唯一要求是地址算得出来，算不出来就返回失败，不硬编。 */
	if (rt == 31)              /* XZR/WZR 不能当地址寄存器用 */
		return -EINVAL;
	n = emit_mov_imm64(seq, rt, target);
	if (n < 0)
		return n;
	for (i = 0; i < n; i++)
		if (emit(d, seq[i]) < 0)
			return -ENOSPC;

	/* 真正的 load：把原 LDR (literal) 换成 LDR [Xt]
	 * 原 insn 的 opc/size 位保留，改成基址寄存器寻址形式。
	 * LDR (literal) 0x18/0x58/0x98 → LDR (immediate, unsigned offset) */
	{
		u32 newinsn;

		if (pass == 0)        /* LDR Wt */
			newinsn = 0xB9400000u | ((rt & 0x1Fu) << 5) | (rt & 0x1Fu);
		else if (pass == 1)   /* LDR Xt */
			newinsn = 0xF9400000u | ((rt & 0x1Fu) << 5) | (rt & 0x1Fu);
		else                  /* LDRSW Xt */
			newinsn = 0xB9800000u | ((rt & 0x1Fu) << 5) | (rt & 0x1Fu);
		if (emit(d, newinsn) < 0)
			return -ENOSPC;
	}
	d->expanded++;
	return 0;
}

/* ── 页内/页外跳转 ───────────────────────────────────── */

static void queue_pending(struct dbi_page *d, int ghost_idx, u32 tpl,
			  u16 target_tidx, u8 kind)
{
	if (d->n_pending >= DBI_PENDING_MAX)
		return;                  /* 满了就放弃修正，保证不越界 */
	d->pending[d->n_pending].ghost_idx   = ghost_idx;
	d->pending[d->n_pending].enc_template = tpl;
	d->pending[d->n_pending].target_tidx  = target_tidx;
	d->pending[d->n_pending].kind         = kind;
	d->n_pending++;
}

/*
 * 通用页内跳转处理。
 *
 * 后向：offset_map 已填，直接算偏移
 * 前向：先 emit 占位，主循环后回填
 *
 * 这是 X17 clobber 那个坑的正解：页内跳转永远翻译到 ghost 地址，
 * 一条原指令就能表达（ghost 总大小 < 32KB，远在 ±1MB 内），
 * 不需要任何 scratch 寄存器。
 */
static int do_intra_branch(struct dbi_page *d, u32 insn, u64 orig_pc,
			   u64 target, u8 kind)
{
	u32 tidx = (u32)((target - d->target_page) >> 2);
	u32 this_tidx = (u32)((orig_pc - d->target_page) >> 2);

	if (tidx < this_tidx) {
		/* 后向 */
		u64 gtarget = d->ghost_page + (u64)d->offset_map[tidx] * 4;
		s64 delta = (s64)(gtarget - ghost_pc(d));
		u32 enc = 0;
		int rc;

		switch (kind) {
		case DBI_BR_B:
			rc = enc_branch_imm26(insn & 0xFC000000u, delta, &enc);
			break;
		case DBI_BR_BCOND:
			rc = enc_bcond(insn & 0xFu, delta, &enc);
			break;
		case DBI_BR_CBZ:
			rc = enc_cbz(insn, delta, &enc);
			break;
		default:
			rc = enc_tbz(insn, delta, &enc);
			break;
		}
		if (rc == 0) {
			if (emit(d, enc) < 0)
				return -ENOSPC;
			d->intra_fixed++;
			return 0;
		}
		/* 后向却超范围？不可能（页内 < 4KB），落到失败分支 */
	}

	/* 前向：占位 + 回填 */
	{
		u32 tpl;
		int idx = d->ghost_count;

		switch (kind) {
		case DBI_BR_B:     tpl = 0x14000000u; break;
		case DBI_BR_BCOND: tpl = 0x54000000u | (insn & 0xFu); break;
		case DBI_BR_CBZ:   tpl = insn & ~(0x7FFFFu << 5); break;
		default:           tpl = insn & ~(0x3FFFu << 5); break;
		}
		if (emit(d, tpl) < 0)
			return -ENOSPC;
		queue_pending(d, idx, tpl, (u16)tidx, kind);
		d->intra_fixed++;
		return 0;
	}
}

/* 页外跳转：直接重算偏移 */
static int do_inter_branch(struct dbi_page *d, u32 insn, u64 target, u8 kind)
{
	s64 delta = (s64)(target - ghost_pc(d));
	u32 enc = 0;
	int rc;

	switch (kind) {
	case DBI_BR_B:
		rc = enc_branch_imm26(insn & 0xFC000000u, delta, &enc);
		break;
	case DBI_BR_BCOND:
		rc = enc_bcond(insn & 0xFu, delta, &enc);
		break;
	case DBI_BR_CBZ:
		rc = enc_cbz(insn, delta, &enc);
		break;
	default:
		rc = enc_tbz(insn, delta, &enc);
		break;
	}
	if (rc)
		return rc;
	if (emit(d, enc) < 0)
		return -ENOSPC;
	d->fixed++;
	return 0;
}

/* ── 主循环 ───────────────────────────────────────────── */

int dbi_recompile(struct dbi_page *d)
{
	int i;

	if (!d->orig || !d->ghost || d->ghost_cap < 16)
		return -EINVAL;

	d->ghost_count = 0;
	d->n_pending   = 0;
	d->fixed = d->expanded = d->passthrough = d->failed = 0;
	d->intra_fixed = 0;

	for (i = 0; i < DBI_TARGET_INSNS; i++) {
		u32 insn = d->orig[i];
		u64 pc = d->target_page + (u64)i * 4;
		int start = d->ghost_count;
		int rc = 0;

		/* 先记下这条指令在 ghost 的落点（前向跳转要用） */
		d->offset_map[i] = (u16)start;

		if (insn == 0xD503201Fu) {                      /* NOP */
			d->passthrough++;
			rc = emit(d, insn);
		} else if ((insn & 0xFC000000u) == 0x14000000u) { /* B */
			s64 imm = sext(insn & 0x03FFFFFFu, 26);
			u64 tgt = pc + ((u64)imm << 2);

			rc = intra(d, tgt)
				? do_intra_branch(d, insn, pc, tgt, DBI_BR_B)
				: do_inter_branch(d, insn, tgt, DBI_BR_B);
		} else if ((insn & 0xFC000000u) == 0x94000000u) { /* BL */
			s64 imm = sext(insn & 0x03FFFFFFu, 26);
			u64 tgt = pc + ((u64)imm << 2);

			/* BL 要保留返回地址语义，页内目标也翻译到 ghost，
			 * 否则 LR 会指回原页、回来又被 UXN 拦一次（功能仍然对，
			 * 只是多一次 fault）；翻译到 ghost 更稳。 */
			rc = intra(d, tgt)
				? do_intra_branch(d, insn, pc, tgt, DBI_BR_B)
				: do_inter_branch(d, insn, tgt, DBI_BR_B);
			if (rc == 0)
				d->fixed++;   /* BL 计到 fixed（它总会保留） */
		} else if ((insn & 0xFF000010u) == 0x54000000u) { /* B.cond */
			s64 imm = sext((insn >> 5) & 0x7FFFFu, 19);
			u64 tgt = pc + ((u64)imm << 2);

			if (intra(d, tgt)) {
				rc = do_intra_branch(d, insn, pc, tgt, DBI_BR_BCOND);
			} else {
				rc = do_inter_branch(d, insn, tgt, DBI_BR_BCOND);
				if (rc == -ERANGE) {
					/* 页外且超 ±1MB：反转条件跳过，再用
					 * B 远跳（B 有 ±128MB）。
					 * 注意这里绝不碰 X17 —— ART 的 IMT key。 */
					u32 cond = insn & 0xFu;
					int skip_idx = d->ghost_count;
					u32 enc2 = 0;
					s64 skip_delta;

					if (emit(d, 0) < 0) {
						rc = -ENOSPC;
						goto next;
					}
					rc = enc_branch_imm26(0x14000000u,
							(s64)(tgt - ghost_pc(d)), &enc2);
					if (rc) {
						rc = -ERANGE;
						goto next;
					}
					if (emit(d, enc2) < 0) {
						rc = -ENOSPC;
						goto next;
					}
					skip_delta = (s64)((d->ghost_count - skip_idx) * 4);
					if (enc_bcond(cond ^ 1u, skip_delta, &enc2)) {
						rc = -ERANGE;
						goto next;
					}
					d->ghost[skip_idx] = enc2;
					d->expanded++;
					rc = 0;
				}
			}
		} else if ((insn & 0x7E000000u) == 0x34000000u) { /* CBZ/CBNZ */
			s64 imm = sext((insn >> 5) & 0x7FFFFu, 19);
			u64 tgt = pc + ((u64)imm << 2);

			rc = intra(d, tgt)
				? do_intra_branch(d, insn, pc, tgt, DBI_BR_CBZ)
				: do_inter_branch(d, insn, tgt, DBI_BR_CBZ);
		} else if ((insn & 0x7E000000u) == 0x36000000u) { /* TBZ/TBNZ */
			s64 imm = sext((insn >> 5) & 0x3FFFu, 14);
			u64 tgt = pc + ((u64)imm << 2);

			rc = intra(d, tgt)
				? do_intra_branch(d, insn, pc, tgt, DBI_BR_TBZ)
				: do_inter_branch(d, insn, tgt, DBI_BR_TBZ);
		} else if ((insn & 0x9F000000u) == 0x90000000u) { /* ADRP */
			rc = recomp_adrp(d, insn, pc);
		} else if ((insn & 0x9F000000u) == 0x10000000u) { /* ADR */
			rc = recomp_adr(d, insn, pc);
		} else if ((insn & 0xFF000000u) == 0x18000000u) { /* LDR W lit */
			rc = recomp_ldr_lit(d, insn, pc, 0);
		} else if ((insn & 0xFF000000u) == 0x58000000u) { /* LDR X lit */
			rc = recomp_ldr_lit(d, insn, pc, 1);
		} else if ((insn & 0xFF000000u) == 0x98000000u) { /* LDRSW lit */
			rc = recomp_ldr_lit(d, insn, pc, 2);
		} else if ((insn & 0xFF000000u) == 0xD8000000u) { /* PRFM lit */
			d->expanded++;
			/* 预取只是提示，丢掉只影响性能，换 NOP 最安全 */
			rc = emit(d, 0xD503201Fu);
		} else if ((insn & 0xFF000000u) == 0x1C000000u || /* LDR St literal */
			   (insn & 0xFF000000u) == 0x5C000000u || /* LDR Dt literal */
			   (insn & 0xFF000000u) == 0x9C000000u) { /* LDR Qt literal */
			/* SIMD 版 LDR (literal)：opc 与 V 位跟整数版不同，换成
			 * SIMD immediate load 需要精确重编码（0x3D400000 族），
			 * 编错就是读到别的数据、行为静默出错，比不装更危险。
			 *
			 * 所以这里判失败：让 dbi_recompile 汇总成 -ENOSPC，
			 * 调用方不会 arm 这一页。真机上这类指令在 .text 里
			 * 占比很低，牺牲可接受。 */
			rc = -EOPNOTSUPP;
		} else {
			d->passthrough++;
			rc = emit(d, insn);
		}

next:
		if (rc < 0) {
			d->failed++;
			d->ghost_count = start;
			/* 用 NOP 占位，保证 offset_map 与 ghost 对齐 */
			emit(d, 0xD503201Fu);
		}
	}

	/* 回填所有前向页内跳转 */
	for (i = 0; i < d->n_pending; i++) {
		struct dbi_pending *p = &d->pending[i];
		u64 gtgt = d->ghost_page + (u64)d->offset_map[p->target_tidx] * 4;
		u64 gpc  = d->ghost_page + (u64)p->ghost_idx * 4;
		s64 delta = (s64)(gtgt - gpc);
		u32 enc = 0;
		int rc;

		if (p->kind == DBI_BR_B)
			rc = enc_branch_imm26(p->enc_template, delta, &enc);
		else if (p->kind == DBI_BR_BCOND)
			rc = enc_bcond(p->enc_template & 0xFu, delta, &enc);
		else if (p->kind == DBI_BR_CBZ)
			rc = enc_cbz(p->enc_template, delta, &enc);
		else
			rc = enc_tbz(p->enc_template, delta, &enc);
		if (rc == 0)
			d->ghost[p->ghost_idx] = enc;
		else
			d->ghost[p->ghost_idx] = 0xD503201Fu;  /* 回填失败填 NOP */
	}

	/* 有指令没放下（空间不够或编不出来）时返回 -ENOSPC。
	 *
	 * 以前这里无条件 return 0，调用方以为编译成功，实际 ghost 里
	 * 有一段是 NOP 填充 —— 真跑起来到那里就是错的行为或直接崩。
	 * 现在把失败暴露出去，调用方可以换更大档重试；重试还失败就
	 * 干脆别装这一页，比装个半成品安全。 */
	return d->failed ? -ENOSPC : 0;
}

void dbi_report(const struct dbi_page *d, const char *tag)
{
	pr_debug("mymod dbi[%s]: passthrough=%d fixed=%d intra=%d expanded=%d failed=%d ghost=%d/%d pending=%d\n",
		 tag ? tag : "-", d->passthrough, d->fixed, d->intra_fixed,
		 d->expanded, d->failed, d->ghost_count, d->ghost_cap,
		 d->n_pending);
}
