// SPDX-License-Identifier: GPL-2.0
/* An arg-rewriter of ra_window that halves the window Linux proposes. */
#include "common.bpf.h"

u64 rw_calls;

SEC("struct_ops/rw_half")
void BPF_PROG(rw_half, struct oqueue_rw_ra_window *args)
{
	__sync_fetch_and_add(&rw_calls, 1);
	args->proposed = args->proposed / 2 ?: 1;
}

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_ra_window rw_half_ops = {
	.rewrite = (void *)rw_half,
};
