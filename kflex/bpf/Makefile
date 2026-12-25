# SPDX-License-Identifier: GPL-2.0
BPF_DIR    := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD      := $(abspath $(BPF_DIR)/../build)
CLANG      ?= clang
CC         ?= gcc
BPFTOOL    ?= bpftool

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 -mcpu=v3 \
              -Wall -Wno-unused-function -Wno-address-of-packed-member \
              -I$(BPF_DIR) $(shell pkg-config --cflags libbpf)
USER_CFLAGS := -O2 -g -Wall -Wextra $(shell pkg-config --cflags libbpf)
USER_LIBS   := $(shell pkg-config --libs libbpf) -lelf -lz

.PHONY: all clean

all: $(BUILD)/bmc_arena.bpf.o $(BUILD)/bmc_arena_user

$(BUILD):
	@mkdir -p "$(BUILD)"

$(BPF_DIR)/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BUILD)/bmc_arena.bpf.o: $(BPF_DIR)/bmc_arena.bpf.c $(BPF_DIR)/bpf_arena.h $(BPF_DIR)/vmlinux.h | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/bmc_arena_user: $(BPF_DIR)/bmc_arena_user.c | $(BUILD)
	$(CC) $(USER_CFLAGS) $< $(USER_LIBS) -o $@

clean:
	rm -rf "$(BUILD)" "$(BPF_DIR)/vmlinux.h"
