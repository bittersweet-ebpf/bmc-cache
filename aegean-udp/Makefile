# SPDX-License-Identifier: GPL-2.0
KDIR       ?= /lib/modules/$(shell uname -r)/build
PWD        := $(shell pwd)
BUILD      := $(PWD)/build
AEGEAN_DIR ?= $(abspath $(PWD)/../../../aegean)
AEGEAN_SYM := $(AEGEAN_DIR)/build/core/Module.symvers

PORT ?= 11211

.PHONY: all clean load unload reload stats status

all:
	@if [ ! -f "$(AEGEAN_SYM)" ]; then \
		echo "[ext_bmc] Building aegean.ko first ..."; \
		$(MAKE) -C "$(AEGEAN_DIR)" core; \
	fi
	@mkdir -p "$(BUILD)"
	$(MAKE) -C "$(KDIR)" M="$(PWD)" MO="$(BUILD)" \
		AEGEAN_INC="$(AEGEAN_DIR)/include" \
		KBUILD_EXTRA_SYMBOLS="$(AEGEAN_SYM)" modules

clean:
	rm -rf "$(BUILD)"

load: all
	@if ! lsmod | awk '{print $$1}' | grep -qx aegean; then \
		sudo insmod "$(AEGEAN_DIR)/build/core/aegean.ko"; \
	fi
	@if lsmod | awk '{print $$1}' | grep -qx ext_bmc; then \
		echo "[ext_bmc] already loaded"; \
	else \
		sudo insmod "$(BUILD)/ext_bmc.ko" port="$(PORT)"; \
		echo "[ext_bmc] loaded on port $(PORT)"; \
	fi

unload:
	@if lsmod | awk '{print $$1}' | grep -qx ext_bmc; then \
		sudo rmmod ext_bmc; \
		echo "[ext_bmc] unloaded"; \
	else \
		echo "[ext_bmc] not loaded"; \
	fi

reload: all
	@$(MAKE) unload
	@$(MAKE) load PORT="$(PORT)"

stats:
	@sudo cat /sys/kernel/debug/aegean_bmc/stats

status:
	@sudo cat /sys/kernel/debug/aegean/status
	@echo ""
	@sudo cat /sys/kernel/debug/aegean_bmc/stats 2>/dev/null || echo "[ext_bmc] not loaded"
