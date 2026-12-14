// SPDX-License-Identifier: GPL-2.0
/*
 * eBPF replacements of the CONFIG_ZAPOS_TEST replaceables (kernel/zapos/
 * test_replaceable.c), one per ZAPOS_CASE (zapos_reach<N>.bpf.o), for
 * tools/oqueue/vm-test/zapos-reach.sh. The reachability check refuses the
 * first two at attach time and lets the others attach:
 *   0	zapos_test_direct, which writes the protected set zapos_test_prot
 *   1	zapos_test_indirect, which calls a function that calls its writer
 *   2	zapos_test_free, which writes no set
 *   3	zapos_test_act, a replaceable of actions: the kernel applies the
 *	action returned
 * The struct_ops types are declared here (libbpf matches them by name
 * without the ___zapos suffix), so that this builds against a vmlinux
 * without CONFIG_ZAPOS_TEST.
 *
 * Case 4, for tools/oqueue/vm-test/bpf.sh, is a real one the check refuses:
 * a replacement of folio_mark_accessed, which writes the per-CPU folio batches
 * (mm_cpu_fbatches). Policies observe it instead (s3fifo.bpf.c).
 *
 * Cases 5-8 call the test kfuncs, which write zapos_test_prot: a program of
 * any type that calls bpf_zapos_test_store() is refused when its map is
 * attached; one that calls bpf_zapos_test_store_trusted(), a trusted side
 * action (KF_ZAPOS_TRUSTED), attaches:
 *   5	a replacement of zapos_test_free that calls bpf_zapos_test_store()
 *   6	the same, calling bpf_zapos_test_store_trusted()
 *   7	a policy's guard whose tick() calls bpf_zapos_test_store()
 *   8	an observer that calls bpf_zapos_test_store()
 * and case 9 is a guard of zapos_test_direct that calls its default, which
 * it may, but which writes zapos_test_prot: refused too.
 *
 * Cases 10 and 11 replace zapos_test_unresolved and zapos_test_reviewed,
 * which call through a function pointer: the first site is not reviewed in
 * scripts/zapos/indirect.txt, so the check fails closed and refuses it; the
 * second is reviewed ("-"), and attaches.
 *
 * Cases 12-17, the order rule: no policy may influence the order of the
 * SEMANTICORDER cache zapos_test_fifo:
 *   12	a replacement of zapos_test_fifo_add, which writes it: refused
 *   13	a replacement of zapos_test_act_fifo, a replaceable of actions whose
 *	applier writes it: refused
 *   14	an arg-rewriter of zapos_test_fifo_add: refused
 *   15	an arg-rewriter of zapos_test_direct, which writes a protected FREE
 *	set: attaches
 *   16	an arg-rewriter of zapos_test_sort, which writes the DERIVED set
 *	zapos_test_sorted: attaches (the reset after it re-sorts the set)
 *   17	an arg-rewriter of zapos_test_unresolved: refused (fails closed)
 */
#include "common.bpf.h"

#ifndef ZAPOS_CASE
#define ZAPOS_CASE 0
#endif

u64 calls;

#if ZAPOS_CASE >= 14 && ZAPOS_CASE <= 17
#if ZAPOS_CASE == 14
#define ZAPOS_RW_OPS	oqueue_arg_rewriter_zapos_test_fifo_add___zapos
#elif ZAPOS_CASE == 15
#define ZAPOS_RW_OPS	oqueue_arg_rewriter_zapos_test_direct___zapos
#elif ZAPOS_CASE == 16
#define ZAPOS_RW_OPS	oqueue_arg_rewriter_zapos_test_sort___zapos
#else
#define ZAPOS_RW_OPS	oqueue_arg_rewriter_zapos_test_unresolved___zapos
#endif

struct ZAPOS_RW_OPS {
	void (*rewrite)(void *args);
};

SEC("struct_ops/zapos_rw")
void BPF_PROG(zapos_rw, void *args)
{
	__sync_fetch_and_add(&calls, 1);
}

SEC(".struct_ops.link")
struct ZAPOS_RW_OPS zapos_reach_ops = {
	.rewrite = (void *)zapos_rw,
};
#elif ZAPOS_CASE == 9
struct oqueue_guard_zapos_test_direct___zapos {
	bool (*check)(int decision, int x);
};

extern int oqueue_replaceable_zapos_test_direct(int x) __ksym;

SEC("struct_ops/zapos_chk")
bool BPF_PROG(zapos_chk, int decision, int x)
{
	return oqueue_replaceable_zapos_test_direct(x) == decision;
}

SEC(".struct_ops.link")
struct oqueue_guard_zapos_test_direct___zapos zapos_reach_ops = {
	.check = (void *)zapos_chk,
};
#elif ZAPOS_CASE >= 5 && ZAPOS_CASE <= 8
extern void bpf_zapos_test_store(int x) __ksym;
extern void bpf_zapos_test_store_trusted(int x) __ksym;

#if ZAPOS_CASE <= 6
struct oqueue_replacement_zapos_test_free___zapos {
	int (*replace)(int x);
};

SEC("struct_ops/zapos_store")
int BPF_PROG(zapos_store, int x)
{
#if ZAPOS_CASE == 5
	bpf_zapos_test_store(x);
#else
	bpf_zapos_test_store_trusted(x);
#endif
	return x;
}

SEC(".struct_ops.link")
struct oqueue_replacement_zapos_test_free___zapos zapos_reach_ops = {
	.replace = (void *)zapos_store,
};
#elif ZAPOS_CASE == 7
SEC("struct_ops.s/zapos_tick")
void BPF_PROG(zapos_tick)
{
	bpf_zapos_test_store(1);
}

SEC(".struct_ops.link")
struct oqueue_bpf_guard zapos_reach_ops = {
	.policy = "zapos_kguard",
	.tick = (void *)zapos_tick,
	.period_ms = 100,
};
#else
SEC("struct_ops/zapos_obs")
void BPF_PROG(zapos_obs, const struct oqueue_fn_entry *e)
{
	bpf_zapos_test_store(1);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer zapos_reach_ops = {
	.entry = (void *)zapos_obs,
	.path = "fn.oqueue_replaceable_zapos_test_free.entry",
};
#endif
#elif ZAPOS_CASE == 4
SEC("struct_ops/zapos_accessed")
void BPF_PROG(zapos_accessed, struct folio *folio)
{
	__sync_fetch_and_add(&calls, 1);
}

SEC(".struct_ops.link")
struct oqueue_replacement_folio_mark_accessed zapos_reach_ops = {
	.replace = (void *)zapos_accessed,
};
#else
#if ZAPOS_CASE == 0
#define ZAPOS_OPS	oqueue_replacement_zapos_test_direct___zapos
#elif ZAPOS_CASE == 1
#define ZAPOS_OPS	oqueue_replacement_zapos_test_indirect___zapos
#elif ZAPOS_CASE == 2
#define ZAPOS_OPS	oqueue_replacement_zapos_test_free___zapos
#elif ZAPOS_CASE == 10
#define ZAPOS_OPS	oqueue_replacement_zapos_test_unresolved___zapos
#elif ZAPOS_CASE == 11
#define ZAPOS_OPS	oqueue_replacement_zapos_test_reviewed___zapos
#elif ZAPOS_CASE == 12
#define ZAPOS_OPS	oqueue_replacement_zapos_test_fifo_add___zapos
#elif ZAPOS_CASE == 13
#define ZAPOS_OPS	oqueue_replacement_zapos_test_act_fifo___zapos
#else
#define ZAPOS_OPS	oqueue_replacement_zapos_test_act___zapos
#endif

struct ZAPOS_OPS {
	int (*replace)(int x);
};

SEC("struct_ops/zapos_replace")
int BPF_PROG(zapos_replace, int x)
{
	__sync_fetch_and_add(&calls, 1);
#if ZAPOS_CASE == 3 || ZAPOS_CASE == 13
	return 1;	/* OQUEUE_ACT_ZAPOS_TEST_NEGATE, _FIFO_NEGATE */
#else
	return x;
#endif
}

SEC(".struct_ops.link")
struct ZAPOS_OPS zapos_reach_ops = {
	.replace = (void *)zapos_replace,
};
#endif
