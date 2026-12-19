# Software Name : bmc-cache
# SPDX-FileCopyrightText: Copyright (c) 2021 Orange
# SPDX-License-Identifier: LGPL-2.1-only
#
# Build BMC against dnf-provided clang/libbpf. Do not compile libbpf or the kernel.

CLANG ?= clang
CC    ?= gcc

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86 \
	-Wall -Wno-unused-value -Wno-pointer-sign \
	-Wno-compare-distinct-pointer-types \
	-Wno-address-of-packed-member

CFLAGS  := -O2 -g -Wall -I. $(shell pkg-config --cflags libbpf)
LDFLAGS := $(shell pkg-config --libs libbpf) -lelf -lz

.PHONY: all clean

all: bmc bmc_kern.o

bmc_kern.o: bmc_kern.c bmc_common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

bmc: bmc_user.c bmc_common.h
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

clean:
	rm -f bmc bmc_kern.o bmc_kern.ll
