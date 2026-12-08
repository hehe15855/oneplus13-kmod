# NOTE: kbuild 会到 M= 目录找名为 Makefile 的文件；Makefile.ddk 只是外层入口
obj-$(CONFIG_MYMOD) += mymod.o
mymod-y := main.o ih_thunk.o

CFLAGS_REMOVE_main.o += -Werror
CFLAGS_main.o += -Wall
CFLAGS_main.o += $(call cc-option, -Wno-declaration-after-statement)
CFLAGS_main.o += $(call cc-option, -Wno-int-to-pointer-cast)
CFLAGS_main.o += $(call cc-option, -Wno-pointer-to-int-cast)
CFLAGS_main.o += $(call cc-option, -Wno-unused-variable)
CFLAGS_main.o += $(call cc-option, -Wno-unused-function)
