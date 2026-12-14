// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "half", that replaces "double": it shares ra_window and
 * get_init_ra_size with it, and takes get_next_ra_size.
 */
#include "common.bpf.h"
#include "swapcheck.bpf.h"

extern unsigned long
oqueue_replaceable_get_next_ra_size(struct file_ra_state *ra,
				   unsigned long max) __ksym;

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

u64 ra_calls, init_calls, next_calls;

SEC("struct_ops/half_ra")
unsigned long BPF_PROG(half_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	swap_new_ran();
	return proposed / 2 ?: 1;
}

SEC("struct_ops/half_init")
unsigned long BPF_PROG(half_init, unsigned long size, unsigned long max)
{
	__sync_fetch_and_add(&init_calls, 1);
	swap_new_ran();
	return oqueue_replaceable_get_init_ra_size(size, max);
}

SEC("struct_ops/half_next")
unsigned long BPF_PROG(half_next, struct file_ra_state *ra, unsigned long max)
{
	__sync_fetch_and_add(&next_calls, 1);
	swap_new_ran();
	return oqueue_replaceable_get_next_ra_size(ra, max);
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window half_ra_ops = {
	.replace = (void *)half_ra,
	.policy = "half",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_init_ra_size half_init_ops = {
	.replace = (void *)half_init,
	.policy = "half",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_next_ra_size half_next_ops = {
	.replace = (void *)half_next,
	.policy = "half",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy half_policy = {
	.name = "half",
};
