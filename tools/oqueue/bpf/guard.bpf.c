// SPDX-License-Identifier: GPL-2.0
/*
 * A guard of ra_window: no replacement may make the window larger than
 * Linux's own, which it gets from the default, a kfunc for guards too.
 */
#include "common.bpf.h"

extern unsigned long
oqueue_replaceable_ra_window(struct readahead_control *ractl,
			    unsigned long req_count, unsigned long proposed,
			    unsigned long max_pages, bool async) __ksym;

u64 checked, rejected;

SEC("struct_ops/no_larger")
bool BPF_PROG(no_larger, unsigned long decision,
	      struct readahead_control *ractl, unsigned long req_count,
	      unsigned long proposed, unsigned long max_pages, bool async)
{
	unsigned long linux = oqueue_replaceable_ra_window(ractl, req_count,
							  proposed, max_pages,
							  async);

	__sync_fetch_and_add(&checked, 1);
	if (decision <= linux)
		return true;
	__sync_fetch_and_add(&rejected, 1);
	return false;
}

SEC(".struct_ops.link")
struct oqueue_guard_ra_window no_larger_ops = {
	.check = (void *)no_larger,
};
