# ── 硬门：本地禁止编译这个模块 ──
# 本地 make 要整套 GKI 头 + 链接，吃内存很大，实测会把引擎顶重启。
# 只有 GitHub 的 build-ddk.yml 会设 MYMOD_DDK_BUILD=1；本地没有这个变量，
# 直接在这里报错并告诉你怎么做，不用靠谁记得住规则。
ifeq ($(MYMOD_DDK_BUILD),)
$(error 本地禁止编译内核模块（会吃内存重启引擎）。请 git push，让 GitHub 的 build-ddk.yml 去编)
endif

# NOTE: kbuild 会到 M= 目录找名为 Makefile 的文件；Makefile.ddk 只是外层入口
obj-$(CONFIG_MYMOD) += mymod.o
mymod-y := main.o shadow_dbi.o shadow_ghost.o

# 相对路径 include 在 CI 的 kbuild 下不可靠（报过 file not found），
# 显式把本目录加进搜索路径
ccflags-y += -I$(src)

CFLAGS_REMOVE_main.o += -Werror
CFLAGS_main.o += -Wall
CFLAGS_main.o += $(call cc-option, -Wno-declaration-after-statement)
CFLAGS_main.o += $(call cc-option, -Wno-int-to-pointer-cast)
CFLAGS_main.o += $(call cc-option, -Wno-pointer-to-int-cast)
CFLAGS_main.o += $(call cc-option, -Wno-unused-variable)
CFLAGS_main.o += $(call cc-option, -Wno-unused-function)
