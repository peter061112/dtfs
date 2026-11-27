# The caller supplies KDIR pointing to the target Linux 6.8+ kernel headers.
ifneq ($(KERNELRELEASE),)
obj-m += dtfs.o
ccflags-y += -Werror
else
KDIR ?= /lib/modules/$(shell uname -r)/build
.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
