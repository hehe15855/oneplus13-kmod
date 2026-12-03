obj-m := hello.o stealth.o

KDIR ?= $(CURDIR)/../kernel
PWD := $(shell pwd)
KBUILD_MODPOST_WARN ?= 0

all:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=arm64 LLVM=1 KBUILD_MODPOST_WARN=$(KBUILD_MODPOST_WARN) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) ARCH=arm64 LLVM=1 clean

.PHONY: all clean
