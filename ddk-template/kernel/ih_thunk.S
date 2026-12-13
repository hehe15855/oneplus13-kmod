/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ih_thunk.S —— inline hook 的入口跳板（kill / tkill / tgkill / attr / abort / connect）
 *
 * 补丁把目标函数入口 4 条指令换成:  ldr x16,#8 ; br x16 ; .quad <replace>
 * 于是控制流 br 到这里（不是 bl，没有返回地址）。
 *
 * 【必须保存 x0-x7】进来的那一瞬间原函数参数还在里面，一条都还没执行。
 * handler 是 C 函数，按调用约定会随便用这些 caller-saved 寄存器 —— 不存就毁参数。
 *
 * 2026-12-13 修复：这份文件和 main.c 里的 IH_THUNK 宏是同一功能的两个实现，
 * main.c 那份一直是对的（保存了 x0-x7、返回值走 x9），这份从写下来就漏了。
 * 历史上 patch 从没真正生效（p_patch_text 为 NULL），所以从没暴露；patch 修好
 * 之后第一次真跑，kill 系列立刻带着垃圾参数进内核，系统服务连环崩。
 * 现在两边逐字一致 —— 以后改任何一份，另一份必须同步。
 *
 * handler 约定：
 *   0  = 不拦截，恢复参数后跳回 trampoline 跑完原 4 条指令再回原函数
 *  !=0 = 拦截，把 handler 的返回值当 x0 直接 ret 给调用者
 */
    .text
    .global ih_kill_thunk
    .type   ih_kill_thunk, %function
    .global ih_tkill_thunk
    .type   ih_tkill_thunk, %function
    .global ih_tgkill_thunk
    .type   ih_tgkill_thunk, %function
    .global ih_attr_thunk
    .type   ih_attr_thunk, %function
    .global ih_abort_thunk
    .type   ih_abort_thunk, %function

    .macro IH_THUNK name, handler, tramp_global
\name:
    stp     x0, x1, [sp, #-16]!
    stp     x2, x3, [sp, #-16]!
    stp     x4, x5, [sp, #-16]!
    stp     x6, x7, [sp, #-16]!
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      \handler
    mov     x9, x0                  /* 返回值存 x9（x16 后面要给 br 用） */
    ldp     x29, x30, [sp], #16
    ldp     x6, x7, [sp], #16
    ldp     x4, x5, [sp], #16
    ldp     x2, x3, [sp], #16
    ldp     x0, x1, [sp], #16       /* 参数原样恢复 */
    cbnz    x9, 1f
    adrp    x16, \tramp_global
    ldr     x16, [x16, #:lo12:\tramp_global]
    br      x16
1:  mov     x0, x9                  /* 拦截：handler 的返回值给调用者 */
    ret
    .size \name, .-\name
    .endm

    IH_THUNK ih_kill_thunk,   ih_kill_handler,   ih_kill_ptr
    IH_THUNK ih_tkill_thunk,  ih_tkill_handler,  ih_tkill_ptr
    IH_THUNK ih_tgkill_thunk, ih_tgkill_handler, ih_tgkill_ptr
    IH_THUNK ih_attr_thunk,   ih_attr_handler,   ih_attr_ptr
    IH_THUNK ih_abort_thunk,  ih_abort_handler,  ih_abort_ptr

    .section .rodata, "a"
    .global ih_ops
    .align 3
ih_ops:
    .quad ih_kill_thunk,   ih_tkill_thunk,  ih_tgkill_thunk, ih_attr_thunk
