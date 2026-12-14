// SPDX-License-Identifier: GPL-2.0
/*
 * eBPF replacements of lru_candidates for tools/oqueue/vm-test/zapos-reset.sh,
 * one per ZAPOS_CASE (zapos_kfunc<N>.bpf.o): what the reset after a
 * throw-out recovers includes what the kfuncs a policy calls could have
 * written. lru_candidates' default writes no set, so the reset after its
 * replacement recovers the LRU (mm_lru) only if the replacement calls
 * bpf_oqueue_lru_isolate(), whose region writes it.
 *   0	policy "zapos_kfunc", calls bpf_oqueue_lru_isolate()
 *   1	policy "zapos_kfunc", calls no kfunc
 *   2	no policy, calls bpf_oqueue_lru_isolate()
 * The proposals (pfn 0) are refused: the kernel's own scan reclaims.
 */
#include "common.bpf.h"

#ifndef ZAPOS_CASE
#define ZAPOS_CASE 0
#endif

extern s64 bpf_oqueue_lru_isolate(struct lru_candidates *c, u64 pfn) __ksym;

u64 calls;

SEC("struct_ops/zapos_kfunc_candidates")
void BPF_PROG(zapos_kfunc_candidates, struct lru_candidates *c)
{
	__sync_fetch_and_add(&calls, 1);
#if ZAPOS_CASE != 1
	bpf_oqueue_lru_isolate(c, 0);
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_lru_candidates zapos_kfunc_ops = {
	.replace = (void *)zapos_kfunc_candidates,
#if ZAPOS_CASE != 2
	.policy = "zapos_kfunc",
#endif
};

#if ZAPOS_CASE != 2
SEC(".struct_ops.link")
struct oqueue_bpf_policy zapos_kfunc_policy = {
	.name = "zapos_kfunc",
};
#endif
