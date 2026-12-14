# SPDX-License-Identifier: GPL-2.0
# The evolution-style experiment of Documentation/trace/oqueue-evolution.rst:
# a toy workload, candidate policies, guards. The BPF objects are built
# like tools/oqueue/bpf's, against KDIR's vmlinux (CONFIG_OQUEUE_BPF), with
# its vmlinux.h and libbpf headers:
#
#   make -C tools/oqueue/evolution KDIR=<build> LIBBPF_SRC=$PWD/tools/lib/bpf
KDIR ?= $(abspath ../../..)
CLANG ?= clang
BPF := $(abspath ../bpf)
BPF_OUT := $(BPF)/build
LIBBPF_SRC ?= $(KDIR)/tools/lib/bpf
# Guard thresholds, e.g. EVO_GUARD_FLAGS="-DSLO_MEAN_US=300 -DAPP_SLO_US=2000".
EVO_GUARD_FLAGS ?=

BPF_CC = $(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 \
	-Wno-missing-declarations -I$(BPF) -I$(BPF_OUT) -I$(BPF_OUT)/include
DEPS := $(BPF)/common.bpf.h $(BPF_OUT)/vmlinux.h

CANDS := evo_double evo_half evo_tiny evo_huge
OBJS := $(patsubst %,%.bpf.o,$(CANDS)) evo_adapt.bpf.o evo_b_adapt.bpf.o \
	evo_ra_guard.bpf.o evo_slo_guard.bpf.o

all: evo_workload $(OBJS)

$(BPF_OUT)/vmlinux.h:
	$(MAKE) -C $(BPF) KDIR=$(KDIR) LIBBPF_SRC=$(LIBBPF_SRC) \
		$(BPF_OUT)/vmlinux.h $(BPF_OUT)/libbpf/libbpf.a

evo_double.bpf.o: CAND := 0
evo_half.bpf.o: CAND := 1
evo_tiny.bpf.o: CAND := 2
evo_huge.bpf.o: CAND := 3
$(patsubst %,%.bpf.o,$(CANDS)): evo_cand.bpf.c $(DEPS)
	$(BPF_CC) -DCAND=$(CAND) -c $< -o $@

# The same policy under another name, to replace "evo" in place.
evo_b_adapt.bpf.o: evo_adapt.bpf.c $(DEPS)
	$(BPF_CC) -DEVO_POLICY='"evo_b"' -c $< -o $@

evo_slo_guard.bpf.o: evo_slo_guard.bpf.c $(DEPS)
	$(BPF_CC) $(EVO_GUARD_FLAGS) -c $< -o $@

%.bpf.o: %.bpf.c $(DEPS)
	$(BPF_CC) -c $< -o $@

evo_workload: evo_workload.c
	$(CC) -O2 -Wall -Wextra -static -o $@ $<

clean:
	rm -f evo_workload *.bpf.o

.PHONY: all clean
