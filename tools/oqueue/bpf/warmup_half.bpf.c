// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "whalf", that warms up before it takes over: half's
 * replacements, which the kernel does not call while it warms up, and
 * observers of the exit OQueues of ra_window and get_init_ra_size, which
 * see the decisions of whatever decides until then, the defaults or
 * "double". After CUTOVER_AFTER ra_window decisions, its observer proposes
 * to take over; the kernel waits for every CPU to leave the old side's
 * calls, and commits.
 */
#include "common.bpf.h"
#include "swapcheck.bpf.h"

#define CUTOVER_AFTER	100

extern unsigned long
oqueue_replaceable_get_next_ra_size(struct file_ra_state *ra,
				   unsigned long max) __ksym;

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

u64 ra_calls, init_calls, next_calls;
/* Decisions observed, by whoever made them. */
u64 ra_heard, init_heard;
/* bpf_oqueue_propose_ready()'s returns: queued, -EALREADY, other. */
u64 proposed, already, propose_errs;

SEC("struct_ops/whalf_ra")
unsigned long BPF_PROG(whalf_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed_,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	swap_new_ran();
	return proposed_ / 2 ?: 1;
}

SEC("struct_ops/whalf_init")
unsigned long BPF_PROG(whalf_init, unsigned long size, unsigned long max)
{
	__sync_fetch_and_add(&init_calls, 1);
	swap_new_ran();
	return oqueue_replaceable_get_init_ra_size(size, max);
}

SEC("struct_ops/whalf_next")
unsigned long BPF_PROG(whalf_next, struct file_ra_state *ra, unsigned long max)
{
	__sync_fetch_and_add(&next_calls, 1);
	swap_new_ran();
	return oqueue_replaceable_get_next_ra_size(ra, max);
}

SEC("struct_ops/whalf_ra_seen")
void BPF_PROG(whalf_ra_seen, const struct oqueue_fn_exit *e)
{
	int err;

	if (__sync_fetch_and_add(&ra_heard, 1) + 1 < CUTOVER_AFTER || ra_calls)
		return;
	err = bpf_oqueue_propose_ready("ra_window");
	if (err == 1 /* OQUEUE_COMMIT_QUEUED */)
		__sync_fetch_and_add(&proposed, 1);
	else if (err == -114 /* EALREADY */)
		__sync_fetch_and_add(&already, 1);
	else if (err != -22 /* EINVAL: committed meanwhile */)
		__sync_fetch_and_add(&propose_errs, 1);
}

SEC("struct_ops/whalf_init_seen")
void BPF_PROG(whalf_init_seen, const struct oqueue_fn_exit *e)
{
	__sync_fetch_and_add(&init_heard, 1);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer whalf_ra_obs = {
	.exit = (void *)whalf_ra_seen,
	.path = "fn.oqueue_replaceable_ra_window.exit",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer whalf_init_obs = {
	.exit = (void *)whalf_init_seen,
	.path = "fn.oqueue_replaceable_get_init_ra_size.exit",
};

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window whalf_ra_ops = {
	.replace = (void *)whalf_ra,
	.policy = "whalf",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_init_ra_size whalf_init_ops = {
	.replace = (void *)whalf_init,
	.policy = "whalf",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_next_ra_size whalf_next_ops = {
	.replace = (void *)whalf_next,
	.policy = "whalf",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy whalf_policy = {
	.name = "whalf",
	.warmup = true,
};
