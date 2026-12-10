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
