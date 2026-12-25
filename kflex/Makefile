# SPDX-License-Identifier: GPL-2.0
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: all clean

all:
	$(MAKE) -C "$(ROOT)/bpf" all

clean:
	$(MAKE) -C "$(ROOT)/bpf" clean
	rm -rf "$(ROOT)/build"
