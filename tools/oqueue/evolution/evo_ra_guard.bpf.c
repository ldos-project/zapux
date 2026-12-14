// SPDX-License-Identifier: GPL-2.0
/*
 * Decision guard of ra_window, installed once for the whole experiment:
 * whatever policy decides, a window must be at least one page and no larger
 * than the larger of Linux's window and the device's maximum (max_pages),
 * the bound the kernel would clamp it to anyway. A candidate that asks for
 * more is buggy: the call that broke the bound gets Linux's window, the
 * rejection is counted in ra_window's metadata.yaml, and the whole policy
 * is revoked from a workqueue.
 */
#include "common.bpf.h"

u64 checked, rejected, last_rejected;

SEC("struct_ops/ra_bound")
bool BPF_PROG(ra_bound, unsigned long decision,
	      struct readahead_control *ractl, unsigned long req_count,
	      unsigned long proposed, unsigned long max_pages, bool async)
{
	unsigned long bound = proposed > max_pages ? proposed : max_pages;

	__sync_fetch_and_add(&checked, 1);
	if (decision >= 1 && decision <= bound)
		return true;
	__sync_fetch_and_add(&rejected, 1);
	last_rejected = decision;
	return false;
}

SEC(".struct_ops.link")
struct oqueue_guard_ra_window ra_bound_ops = {
	.check = (void *)ra_bound,
};
