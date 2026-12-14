// SPDX-License-Identifier: GPL-2.0
/*
 * An arg-rewriter of ra_window that doubles the window Linux proposes: with
 * arg_rewriter_guard_ra.bpf.o attached it is rejected and revoked.
 */
#include "common.bpf.h"

u64 rw_calls;

SEC("struct_ops/rw_double")
void BPF_PROG(rw_double, struct oqueue_rw_ra_window *args)
{
	__sync_fetch_and_add(&rw_calls, 1);
	args->proposed = args->proposed * 2;
}

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_ra_window rw_double_ops = {
	.rewrite = (void *)rw_double,
};
