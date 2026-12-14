// SPDX-License-Identifier: GPL-2.0
/*
 * A policy, "detach", with a detach protocol (struct oqueue_bpf_policy's
 * detach): its ra_window replacement doubles Linux's window. A policy asked
 * to detach must acknowledge within 100 ms, or it is revoked. Built four
 * ways, with -DDETACH_CASE=:
 *
 *   0 detach_pend.bpf.o	detach() returns OQUEUE_DETACH_PENDING; the
 *				replacement goes on deciding, for DRAIN_CALLS
 *				calls, then calls bpf_oqueue_detach_done().
 *   1 detach_hang.bpf.o	PENDING, and never done: revoked after 100 ms.
 *   2 detach_now.bpf.o	detach() returns 0: deactivated at once.
 *   3 bad_detach.bpf.o	an observer calls bpf_oqueue_detach_done(),
 *				which only replace() programs may: refused.
 */
#include "common.bpf.h"

#define OQUEUE_DETACH_PENDING	1
#define DRAIN_CALLS		5

extern void bpf_oqueue_detach_done(struct bpf_prog_aux *aux) __ksym;

/* detach()'s calls by reason, and what the replacement did while draining. */
u64 nr_request, nr_forced, ra_calls, drain_calls, done_calls;
u32 draining;

SEC("struct_ops/detach_ra")
unsigned long BPF_PROG(detach_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed,
		       unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&ra_calls, 1);
	if (draining &&
	    __sync_fetch_and_add(&drain_calls, 1) + 1 >= DRAIN_CALLS &&
	    DETACH_CASE == 0) {
		__sync_fetch_and_add(&done_calls, 1);
		bpf_oqueue_detach_done(NULL);
	}
	return proposed * 2;
}

#if DETACH_CASE == 3
SEC("struct_ops/detach_ra_seen")
void BPF_PROG(detach_ra_seen, const struct oqueue_fn_exit *e)
{
	bpf_oqueue_detach_done(NULL);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer detach_ra_obs = {
	.exit = (void *)detach_ra_seen,
	.path = "fn.oqueue_replaceable_ra_window.exit",
};
#endif

SEC("struct_ops/detach_policy")
int BPF_PROG(detach_policy, u32 why)
{
	if (why == OQUEUE_DETACH_FORCED) {
		__sync_fetch_and_add(&nr_forced, 1);
		return 0;
	}
	__sync_fetch_and_add(&nr_request, 1);
	if (DETACH_CASE == 2)
		return 0;
	draining = 1;
	return OQUEUE_DETACH_PENDING;
}

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window detach_ra_ops = {
	.replace = (void *)detach_ra,
	.policy = "detach",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy detach_policy_ops = {
	.name = "detach",
	.detach = (void *)detach_policy,
};
