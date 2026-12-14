# SPDX-License-Identifier: GPL-2.0
# BPF replacements and observers of OQueues, and oqbpf, a static loader for
# them. Needs clang, bpftool, and the kernel tree's vmlinux (built with
# CONFIG_OQUEUE_BPF) for vmlinux.h.
KDIR ?= $(abspath ../../..)
CLANG ?= clang
BPFTOOL ?= bpftool
OUT := $(abspath build)
LIBBPF_SRC := $(KDIR)/tools/lib/bpf
LIBBPF := $(OUT)/libbpf/libbpf.a
INCLUDES := -I$(OUT) -I$(OUT)/include

PROGS := ra_double ra_half ra_pace observe observe_deferred bad_kfunc sample policy_double policy_half guard warmup_half s3fifo ra_max mru lru_junk lfu lfu_ghost sched_policy
PROGS += chaos_guard rw_half rw_double arg_rewriter_guard_ra polrw polwarm
PROGS += pguard polobs bad_revoke exit_guard
PROGS += weak_thread weak_share guard_thread
PROGS += app_trace
# scx_simple's traits as scheduler policies, and an OOM victim policy.
PROGS += sched_vtime sched_idle sched_nopreempt sched_slice oom_protect
# Built from other sources, with -D: s3fifo warming up first, the cases
# of bad_act.bpf.c, detach.bpf.c's detach protocols, LFU without decay,
# and invalid observer configurations, the cases of bad_rw.bpf.c, and
# polrw.bpf.c's arg-rewriter that the guard rejects, pguard.bpf.c's periodic
# guard alone, and as a guard of every policy, exit_guard.bpf.c's guard
# that accepts every call, polobs.bpf.c without its policy map, the eBPF
# replacements of the ZAPOS test replaceables and of folio_mark_accessed,
# programs that call the ZAPOS test kfuncs, and arg-rewriters of the ZAPOS
# test replaceables.
VARIANTS := s3fifo_warmup bad_act0 bad_act1 bad_act2 bad_act3 bad_act4 \
	detach_pend detach_hang detach_now bad_detach lfu_nodecay \
	bad_observer_inline_sleepable bad_observer_mode bad_observer_shape \
	bad_observer_mismatch bad_observer_sleepable_member bad_rw0 polrw_bad \
	pguard_tick pguard_any exit_guard_any polobs_nopolicy zapos_reach0 zapos_reach1 zapos_reach2 zapos_reach3 \
	zapos_reach4 zapos_reach5 zapos_reach6 zapos_reach7 zapos_reach8 \
	zapos_reach9 zapos_reach10 zapos_reach11 zapos_reach12 zapos_reach13 \
	zapos_reach14 zapos_reach15 zapos_reach16 zapos_reach17
# weak_thread.bpf.c's thread that waits, that overruns its budget and that
# sleeps until stopped; weak_share.bpf.c's reader of another object's
# handle, and its replacement that calls a thread's kfunc; guard_thread.bpf.c's
# guard thread that overruns its budget.
VARIANTS += weak_thread_wait weak_thread_hog weak_thread_stop weak_reader \
	weak_bad guard_thread_hog
# Policies misbehaving in each way the guards and the forced reset must
# handle, for zapos-reset.sh, one per case of chaos_pol.bpf.c.
CHAOS := good ra_huge ra_zero slice_huge slice_zero preempt_true \
	preempt_false preempt_bad selcpu_bad selcpu_one lru_bad lru_tail
VARIANTS += $(patsubst %,chaos_%,$(CHAOS))
# The replacements of zapos_kfunc.bpf.c, for zapos-reset.sh's kfunc recovery.
VARIANTS += zapos_kfunc0 zapos_kfunc1 zapos_kfunc2
# app_trace.bpf.c with its compaction gate (app_gate.h).
VARIANTS += app_quiet
OBJS := $(patsubst %,%.bpf.o,$(PROGS) $(VARIANTS))

all: oqbpf $(OBJS)

$(OUT)/libbpf $(OUT)/include:
	mkdir -p $@

$(LIBBPF): | $(OUT)/libbpf $(OUT)/include
	$(MAKE) -C $(LIBBPF_SRC) BUILD_STATIC_ONLY=1 OUTPUT=$(OUT)/libbpf/ \
		DESTDIR=$(OUT) prefix= $(LIBBPF) install_headers

$(OUT)/vmlinux.h: $(KDIR)/vmlinux | $(OUT)/include
	$(BPFTOOL) btf dump file $< format c > $@

%.bpf.o: %.bpf.c common.bpf.h swapcheck.bpf.h folio_raw.bpf.h weak.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wno-missing-declarations $(INCLUDES) -c $< -o $@

BPF_CC = $(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_x86 -Wno-missing-declarations $(INCLUDES)

app_quiet.bpf.o: app_trace.bpf.c app_gate.h common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DAPP_QUIET=1 -c $< -o $@

s3fifo_warmup.bpf.o: s3fifo.bpf.c common.bpf.h folio_raw.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DS3_WARMUP -c $< -o $@

bad_act%.bpf.o: bad_act.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DBAD_CASE=$* -c $< -o $@

bad_rw%.bpf.o: bad_rw.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DBAD_CASE=$* -c $< -o $@

zapos_reach%.bpf.o: zapos_reach.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DZAPOS_CASE=$* -c $< -o $@

zapos_kfunc%.bpf.o: zapos_kfunc.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DZAPOS_CASE=$* -c $< -o $@

detach_pend.bpf.o: DETACH_CASE := 0
detach_hang.bpf.o: DETACH_CASE := 1
detach_now.bpf.o: DETACH_CASE := 2
bad_detach.bpf.o: DETACH_CASE := 3
detach_pend.bpf.o detach_hang.bpf.o detach_now.bpf.o bad_detach.bpf.o: \
		detach.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DDETACH_CASE=$(DETACH_CASE) -c $< -o $@

lfu_nodecay.bpf.o: lfu.bpf.c common.bpf.h folio_raw.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DLFU_NODECAY -c $< -o $@

polrw_bad.bpf.o: polrw.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DPOLRW_BAD -c $< -o $@

pguard_tick.bpf.o: pguard.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DPGUARD_TICK -c $< -o $@

pguard_any.bpf.o: pguard.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DPGUARD_TICK -DPGUARD_ANY -c $< -o $@

exit_guard_any.bpf.o: exit_guard.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DEXIT_GUARD_ANY -c $< -o $@

polobs_nopolicy.bpf.o: polobs.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DPOLOBS_NOPOLICY -c $< -o $@

weak_thread_wait.bpf.o: WK_CASE := WK_WAIT
weak_thread_hog.bpf.o: WK_CASE := WK_HOG
weak_thread_stop.bpf.o: WK_CASE := WK_STOP
weak_thread_wait.bpf.o weak_thread_hog.bpf.o weak_thread_stop.bpf.o: \
		weak_thread.bpf.c common.bpf.h weak.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -D$(WK_CASE) -c $< -o $@

weak_reader.bpf.o: WK_CASE := WK_READER
weak_bad.bpf.o: WK_CASE := WK_BAD
weak_reader.bpf.o weak_bad.bpf.o: weak_share.bpf.c common.bpf.h weak.bpf.h \
		$(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -D$(WK_CASE) -c $< -o $@

guard_thread_hog.bpf.o: guard_thread.bpf.c common.bpf.h weak.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DGT_HOG -c $< -o $@

bad_observer_inline_sleepable.bpf.o: OBSERVER_BAD_CASE := 0
bad_observer_mode.bpf.o: OBSERVER_BAD_CASE := 1
bad_observer_shape.bpf.o: OBSERVER_BAD_CASE := 2
bad_observer_mismatch.bpf.o: OBSERVER_BAD_CASE := 3
bad_observer_sleepable_member.bpf.o: OBSERVER_BAD_CASE := 4
bad_observer_inline_sleepable.bpf.o bad_observer_mode.bpf.o \
bad_observer_shape.bpf.o bad_observer_mismatch.bpf.o \
bad_observer_sleepable_member.bpf.o: \
		bad_observer.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DOBSERVER_BAD_CASE=$(OBSERVER_BAD_CASE) -c $< -o $@

chaos_good.bpf.o: CH_CASE := 0
chaos_ra_huge.bpf.o: CH_CASE := 1
chaos_ra_zero.bpf.o: CH_CASE := 2
chaos_slice_huge.bpf.o: CH_CASE := 3
chaos_slice_zero.bpf.o: CH_CASE := 4
chaos_preempt_true.bpf.o: CH_CASE := 5
chaos_preempt_false.bpf.o: CH_CASE := 6
chaos_preempt_bad.bpf.o: CH_CASE := 7
chaos_selcpu_bad.bpf.o: CH_CASE := 8
chaos_selcpu_one.bpf.o: CH_CASE := 9
chaos_lru_bad.bpf.o: CH_CASE := 10
chaos_lru_tail.bpf.o: CH_CASE := 11
$(patsubst %,chaos_%.bpf.o,$(CHAOS)): chaos_pol.bpf.c common.bpf.h $(OUT)/vmlinux.h $(LIBBPF)
	$(BPF_CC) -DCH_CASE=$(CH_CASE) -c $< -o $@

oqbpf: %: %.c $(LIBBPF)
	$(CC) -O2 -Wall $(INCLUDES) -o $@ $< $(LIBBPF) -static -lelf -lz -lzstd

clean:
	rm -rf $(OUT) oqbpf *.bpf.o

.PHONY: all clean
