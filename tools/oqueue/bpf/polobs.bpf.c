// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "polobs", of a replacement of ra_window and an observer of
 * sched_wakeup that names it: the observer is a member of the policy,
 * attached when the policy starts warming up (before it decides) and
 * detached with it. The policy map warms up to take over from the
 * defaults and never proposes, so every wakeup the observer counts was seen while
 * the policy only observed.
 *
 * With -DPOLOBS_NOPOLICY, no policy map: the policy never warms up or
 * activates, and the observer is never attached.
 */
#include "common.bpf.h"

u64 wakeups, ra_calls;

SEC("struct_ops/po_wakeup")
void BPF_PROG(po_wakeup, const struct oqueue_fn_entry *e)
{
	__sync_fetch_and_add(&wakeups, 1);
}

SEC("struct_ops/po_ra")
unsigned long BPF_PROG(po_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	return proposed;
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer po_wakeup_obs = {
	.entry = (void *)po_wakeup,
	.path = "fn.oqueue_tp_sched_wakeup.entry",
	.policy = "polobs",
};

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window po_ra_ops = {
	.replace = (void *)po_ra,
	.policy = "polobs",
};

#ifndef POLOBS_NOPOLICY
SEC(".struct_ops.link")
struct oqueue_bpf_policy polobs_policy = {
	.name = "polobs",
	.warmup = true,
};
#endif
