# The caller supplies KDIR pointing to the target Linux 6.8+ kernel headers.
ifneq ($(KERNELRELEASE),)
obj-m += dtfs_srv.o dtfs_srv_b.o dtfs_srv_arbiter.o
dtfs_srv-y := dtfs_srv_core.o dtfs_srv_file.o dtfs_srv_proto.o dtfs_srv_chunk.o dtfs_srv_tree.o dtfs_srv_clone.o dtfs_srv_control.o dtfs_srv_cache.o dtfs_srv_usage.o dtfs_srv_snapshot.o dtfs_srv_export.o dtfs_srv_state.o dtfs_srv_slot.o
dtfs_srv_b-y := $(dtfs_srv-y)
ccflags-y += -Werror
else
KDIR ?= /lib/modules/$(shell uname -r)/build
# The shared wire contract (kernel/dtf1_proto.h) lives one level up; kbuild
# does not propagate an -I from ccflags-y for these out-of-tree headers on
# the stock ubuntu trees, so pass it explicitly:
#   make -C kernel/srv KCFLAGS="-I$PWD/kernel"
.PHONY: all clean
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) KCFLAGS="-I$(CURDIR)/.." modules
clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
endif
