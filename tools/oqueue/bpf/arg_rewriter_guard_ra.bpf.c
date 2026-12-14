// SPDX-License-Identifier: GPL-2.0
/*
 * The guard of ra_window's arg-rewriters: no arg-rewriter may make the window larger
 * than Linux proposed, or smaller than one page, or change the other
 * arguments.
 */
#include "common.bpf.h"

u64 checked, rejected;

SEC("struct_ops/window_bounds")
bool BPF_PROG(window_bounds, const struct oqueue_rw_ra_window *orig,
	      const struct oqueue_rw_ra_window *proposed)
{
	__sync_fetch_and_add(&checked, 1);
	if (proposed->proposed >= 1 && proposed->proposed <= orig->proposed &&
	    proposed->req_count == orig->req_count &&
	    proposed->max_pages == orig->max_pages &&
	    proposed->async == orig->async)
		return true;
	__sync_fetch_and_add(&rejected, 1);
	return false;
}

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_guard_ra_window window_bounds_ops = {
	.check = (void *)window_bounds,
};
