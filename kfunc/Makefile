# SPDX-License-Identifier: GPL-2.0
ROOT  := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
IFACE ?= eth1
PORT  ?= 11211

.PHONY: all kmod bpf clean stats

all: kmod bpf

kmod:
	$(MAKE) -C "$(ROOT)/kmod" all

bpf:
	$(MAKE) -C "$(ROOT)/bpf" all

clean:
	$(MAKE) -C "$(ROOT)/kmod" clean
	$(MAKE) -C "$(ROOT)/bpf" clean
	rm -rf "$(ROOT)/build"

stats:
	@sudo cat /sys/kernel/debug/bmc_kfunc/stats
