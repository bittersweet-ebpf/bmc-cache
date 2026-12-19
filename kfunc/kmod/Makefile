# SPDX-License-Identifier: GPL-2.0
# Build against the already-compiled running kernel. Do not compile the kernel.
KDIR           ?= /lib/modules/$(shell uname -r)/build
KMOD_DIR       := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD          := $(abspath $(KMOD_DIR)/../build/kmod)

.PHONY: all clean ensure-vmlinux-btf

all: ensure-vmlinux-btf
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(KMOD_DIR)" MO="$(BUILD)" modules

ensure-vmlinux-btf:
	@set -e; \
	dest="$(KDIR)/vmlinux"; \
	sys=/sys/kernel/btf/vmlinux; \
	dbg="/usr/lib/debug/lib/modules/$(shell uname -r)/vmlinux"; \
	has_btf() { readelf -S "$$1" 2>/dev/null | grep -q ' \.BTF'; }; \
	if [ -f "$$dest" ] && has_btf "$$dest"; then \
		echo "[bmc_kfunc] BTF base: $$dest"; \
	elif [ ! -e "$$dest" ] && [ -f "$$dbg" ] && has_btf "$$dbg"; then \
		cp -a "$$dbg" "$$dest"; \
		echo "[bmc_kfunc] copied $$dbg -> $$dest"; \
	elif [ ! -e "$$dest" ] && [ -f "$$sys" ]; then \
		cp -a "$$sys" "$$dest"; \
		echo "[bmc_kfunc] copied $$sys -> $$dest"; \
	else \
		echo "[bmc_kfunc] ERROR: no .BTF in $$dest and /sys/kernel/btf/vmlinux missing."; \
		exit 1; \
	fi

clean:
	rm -rf "$(BUILD)"
