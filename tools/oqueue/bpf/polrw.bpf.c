// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "polrw", whose only member is an arg-rewriter of ra_window that
 * halves the window Linux proposes: it is attached when the policy is
 * active, and detached with it. With -DPOLRW_BAD the arg-rewriter doubles the
 * window instead, which arg_rewriter_guard_ra.bpf.o rejects: that revokes the
 * policy.
 */
#include "common.bpf.h"

u64 rw_calls;

SEC("struct_ops/polrw")
void BPF_PROG(polrw, struct oqueue_rw_ra_window *args)
{
	__sync_fetch_and_add(&rw_calls, 1);
#ifdef POLRW_BAD
	args->proposed = args->proposed * 2;
#else
	args->proposed = args->proposed / 2 ?: 1;
#endif
}

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_ra_window polrw_ops = {
	.rewrite = (void *)polrw,
	.policy = "polrw",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy polrw_policy = {
	.name = "polrw",
};
