// SPDX-License-Identifier: GPL-2.0
/*
 * Replacements of two replaceables:
 *  - ra_window: twice the window Linux proposes, read through ractl's
 *    file_ra_state, which the program can dereference.
 *  - get_init_ra_size: falls through to Linux's default, the
 *    kfunc oqueue_replaceable_get_init_ra_size(), and counts what it says.
 */
#include "common.bpf.h"

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

u64 ra_calls, ra_last_proposed, ra_last_ra_size;
u64 init_calls, init_sum;

SEC("struct_ops/ra_double")
unsigned long BPF_PROG(ra_double, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	ra_last_proposed = proposed;
	ra_last_ra_size = ractl->ra->size;
	return proposed * 2;
}

SEC("struct_ops/init_default")
unsigned long BPF_PROG(init_default, unsigned long size, unsigned long max)
{
	unsigned long r = oqueue_replaceable_get_init_ra_size(size, max);

	__sync_fetch_and_add(&init_calls, 1);
	__sync_fetch_and_add(&init_sum, r);
	return r;
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window ra_double_ops = {
	.replace = (void *)ra_double,
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_init_ra_size init_default_ops = {
	.replace = (void *)init_default,
};
