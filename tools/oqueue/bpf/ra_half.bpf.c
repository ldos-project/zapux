// SPDX-License-Identifier: GPL-2.0
/* A ra_window replacement that halves Linux's window; oqbpf -s switches to it. */
#include "common.bpf.h"

u64 ra_calls;

SEC("struct_ops/ra_half")
unsigned long BPF_PROG(ra_half, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	return proposed / 2 ?: 1;
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window ra_half_ops = {
	.replace = (void *)ra_half,
};
