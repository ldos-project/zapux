// SPDX-License-Identifier: GPL-2.0
/*
 * Candidate readahead policies for evolve.sh, one per CAND, all of the
 * policy EVO_POLICY ("evo" unless the Makefile says otherwise), so that the
 * guards of that policy name (evo_slo_guard.bpf.c) watch every candidate.
 *
 *   CAND=0 evo_double  twice Linux's window, never past the kernel's bound
 *   CAND=1 evo_half    half Linux's window
 *   CAND=2 evo_tiny    a one-page window: legal, but the workload's
 *                      latency SLO guard revokes it
 *   CAND=3 evo_huge    64 times Linux's window: out of bounds, the
 *                      decision guard (evo_ra_guard.bpf.c) rejects it
 *
 * Each replaces ra_window(ractl, req_count, proposed, max_pages, async),
 * whose default returns @proposed, Linux's window in pages; the kernel
 * clamps the result to [1, max(proposed, max_pages)].
 */
#include "common.bpf.h"

#ifndef EVO_POLICY
#define EVO_POLICY "evo"
#endif

u64 ra_calls;

SEC("struct_ops/evo_ra")
unsigned long BPF_PROG(evo_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	unsigned long bound = proposed > max_pages ? proposed : max_pages;

	__sync_fetch_and_add(&ra_calls, 1);
#if CAND == 0
	return proposed * 2 < bound ? proposed * 2 : bound;
#elif CAND == 1
	return proposed / 2 ?: 1;
#elif CAND == 2
	return 1;
#elif CAND == 3
	return proposed * 64;
#else
#error "unknown CAND"
#endif
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window evo_ra_ops = {
	.replace = (void *)evo_ra,
	.policy = EVO_POLICY,
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy evo_policy = {
	.name = EVO_POLICY,
};
