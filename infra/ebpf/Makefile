# SPDX-License-Identifier: Apache-2.0
# Build rules for Sluice passive Linux eBPF TCX TCP RST observer and loader.

CLANG ?= clang
CC ?= cc
LLVM_STRIP ?= llvm-strip
ARCH_RAW := $(shell uname -m 2>/dev/null || echo x86_64)
MULTIARCH := $(ARCH_RAW)-linux-gnu

BPF_OBJ := sluice_rst_obs.bpf.o
LOADER_BIN := sluice-ebpf

BPF_CFLAGS := \
	-O2 -g -Wall -Wextra -Werror \
	-std=gnu11 \
	-target bpf \
	-D__TARGET_ARCH_$(subst x86_64,x86,$(subst aarch64,arm64,$(ARCH_RAW))) \
	-I/usr/include/$(MULTIARCH) \
	-I.

LOADER_CFLAGS := \
	-O2 -Wall -Wextra -Werror \
	-std=gnu11 \
	-I.

LOADER_LDFLAGS := -lbpf -lelf -lz

.PHONY: all bpf loader check clean

all: bpf loader

bpf: $(BPF_OBJ)

loader: $(LOADER_BIN)

$(BPF_OBJ): sluice_rst_obs.c sluice_rst_common.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	@echo "[ebpf] Built $(BPF_OBJ) (with BTF preserved)"

$(LOADER_BIN): sluice_ebpf.c sluice_rst_common.h
	$(CC) $(LOADER_CFLAGS) $< -o $@ $(LOADER_LDFLAGS)
	@echo "[ebpf] Built $(LOADER_BIN)"

check:
	$(CLANG) $(BPF_CFLAGS) -fsyntax-only sluice_rst_obs.c
	@echo "[ebpf] Syntax check passed for sluice_rst_obs.c"

clean:
	rm -f $(BPF_OBJ) $(LOADER_BIN)
