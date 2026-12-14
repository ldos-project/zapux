// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "polwarm", that warms up to take over from "polrw", and whose
 * only member is an arg-rewriter of ra_window, like polrw's, but one that
 * quarters the window Linux proposes. While it warms up, its arg-rewriter is
 * not called; an observer of ra_window's entry OQueue sees the calls, and
 * after 100 of them proposes that the policy take over (the kernel then
 * commits it once every CPU has left polrw's calls).
 */
#include "common.bpf.h"

extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

u64 pw_rw_calls, heard, proposed_ok, propose_errs;

SEC("struct_ops/polwarm")
void BPF_PROG(polwarm, struct oqueue_rw_ra_window *args)
{
	__sync_fetch_and_add(&pw_rw_calls, 1);
	args->proposed = args->proposed / 4 ?: 1;
}

SEC("struct_ops/polwarm_seen")
void BPF_PROG(polwarm_seen, const struct oqueue_fn_entry *e)
{
	int err;

	if (__sync_fetch_and_add(&heard, 1) + 1 < 100 || pw_rw_calls)
		return;
	err = bpf_oqueue_propose_ready("ra_window");
	if (err == 1)
		__sync_fetch_and_add(&proposed_ok, 1);
	else if (err != -114 && err != -22)	/* -EALREADY, -EINVAL */
		__sync_fetch_and_add(&propose_errs, 1);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer polwarm_obs = {
	.entry = (void *)polwarm_seen,
	.path = "fn.oqueue_replaceable_ra_window.entry",
};

SEC(".struct_ops.link")
struct oqueue_arg_rewriter_ra_window polwarm_ops = {
	.rewrite = (void *)polwarm,
	.policy = "polwarm",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy polwarm_policy = {
	.name = "polwarm",
	.warmup = true,
};
