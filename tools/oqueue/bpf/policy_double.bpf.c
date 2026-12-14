// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "double", over two replaceables: ra_window doubles Linux's
 * window, and get_init_ra_size falls through to its default. Its replacement
 * maps name it, and its policy map activates them together.
 */
#include "common.bpf.h"
#include "swapcheck.bpf.h"

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

/* Calls after this task ran the policy that replaced this one. */
u64 ra_calls, init_calls, after_new;

SEC("struct_ops/double_ra")
unsigned long BPF_PROG(double_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	if (swap_after_new())
		__sync_fetch_and_add(&after_new, 1);
	return proposed * 2;
}

SEC("struct_ops/double_init")
unsigned long BPF_PROG(double_init, unsigned long size, unsigned long max)
{
	__sync_fetch_and_add(&init_calls, 1);
	if (swap_after_new())
		__sync_fetch_and_add(&after_new, 1);
	return oqueue_replaceable_get_init_ra_size(size, max);
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window double_ra_ops = {
	.replace = (void *)double_ra,
	.policy = "double",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_init_ra_size double_init_ops = {
	.replace = (void *)double_init,
	.policy = "double",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy double_policy = {
	.name = "double",
};
