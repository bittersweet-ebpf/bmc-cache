# SPDX-License-Identifier: GPL-2.0
# Build against dnf-provided libbpf. Do not compile libbpf from kernel sources.
BPF_DIR       := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
BUILD         := $(abspath $(BPF_DIR)/../build/bpf)
CLANG         ?= clang
CC            ?= gcc

BPF_CFLAGS    := -O2 -g -target bpf -D__TARGET_ARCH_x86 -Wall -Wno-unused-function \
                 $(shell pkg-config --cflags libbpf)
USER_CFLAGS   := -O2 -g -Wall -Wextra $(shell pkg-config --cflags libbpf)
USER_LIBS     := $(shell pkg-config --libs libbpf) -lelf -lz

.PHONY: all clean

all: $(BUILD)/bmc_kfunc.bpf.o $(BUILD)/bmc_kfunc_user

$(BUILD):
	@mkdir -p "$(BUILD)"

$(BUILD)/bmc_kfunc.bpf.o: $(BPF_DIR)/bmc_kfunc.bpf.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(BUILD)/bmc_kfunc_user: $(BPF_DIR)/bmc_kfunc_user.c | $(BUILD)
	$(CC) $(USER_CFLAGS) $< $(USER_LIBS) -o $@

clean:
	rm -rf "$(BUILD)"
