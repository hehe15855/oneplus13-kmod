/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ih_thunk.S —— inline hook 的入口跳板
 *
 * 补丁把钱 4 条指令换成:  ldr x16,#8 ; br x16 ; .quad <replace>
 * 于是控制流 br 到这里（不是 bl，没有返回地址）。
 * 我们的 handler 返回：
 *   0  = 不拦截，跳回 trampoline 跑完原 4 条指令再回原函数
 *  !=0 = 拦截，直接把 x0 当返回值 ret 给调用者
 */
    .text
    .global ih_kill_thunk
    .type   ih_kill_thunk, %function
    .global ih_tkill_thunk
    .type   ih_tkill_thunk, %function
    .global ih_tgkill_thunk
    .type   ih_tgkill_thunk, %function
    .global ih_attr_thunk
    .type   ih_abort_thunk, %function
    .global ih_abort_thunk
    .type   ih_attr_thunk, %function

    .macro IH_THUNK name, handler, tramp_global
\name:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl  \handler
    ldp x29, x30, [sp], #16
    cbnz x0, 1f
    adrp x16, \tramp_global
    ldr  x16, [x16, #:lo12:\tramp_global]
    br  x16
1:  ret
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
