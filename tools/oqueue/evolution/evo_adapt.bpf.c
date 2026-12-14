// SPDX-License-Identifier: GPL-2.0
/*
 * evo_adapt: a readahead policy that watches before it decides.
 *
 * An inline observer of ra_window's entry OQueue,
 * fn.oqueue_replaceable_ra_window.entry, is a member of the policy: it is
 * attached when the policy starts to WARMUP, sees every readahead decision
 * whoever makes it (Linux's default, or the policy being replaced), and
 * keeps an EWMA of how many of them are asynchronous, i.e. a sequential
 * reader hit the readahead marker. Once it has seen WARM_CALLS decisions it
 * proposes to take over (bpf_oqueue_propose_ready()); the kernel commits
 * at the next epoch and the replacements start deciding with a warm score.
 *
 * While the score says "sequential", ra_window and get_next_ra_size jump to
 * the full window at once instead of ramping up; otherwise ra_window halves
 * Linux's window (never below the request), since readahead past a short
 * run is wasted, and get_next_ra_size keeps Linux's ramp.
 *
 * The policy is EVO_POLICY, so the guards of that name watch it too.
 */
#include "common.bpf.h"

#ifndef EVO_POLICY
#define EVO_POLICY "evo"
#endif

#define WARM_CALLS	64
/* Score of a reader whose every decision is asynchronous. */
#define SCORE_ALL	256
#define SCORE_SEQ	192

extern unsigned long
oqueue_replaceable_get_next_ra_size(struct file_ra_state *ra,
				   unsigned long max) __ksym;
extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

u64 seen, score, proposed, propose_errs;
u64 seq_decisions, run_decisions, next_calls;

/* ra_window(ractl, req_count, proposed, max_pages, async) */
SEC("struct_ops/adapt_seen")
void BPF_PROG(adapt_seen, const struct oqueue_fn_entry *e)
{
	u64 s = score;
	int err;

	/* Racy across CPUs, which only makes the score noisier. */
	score = s - s / 8 + (e->args[4] ? SCORE_ALL / 8 : 0);
	if (__sync_fetch_and_add(&seen, 1) + 1 != WARM_CALLS)
		return;
	err = bpf_oqueue_propose_ready("ra_window");
	if (err == 1 /* OQUEUE_COMMIT_QUEUED */)
		proposed++;
	else
		propose_errs++;
}

static __always_inline bool sequential(void)
{
	return score >= SCORE_SEQ;
}

SEC("struct_ops/adapt_ra")
unsigned long BPF_PROG(adapt_ra, struct readahead_control *ractl,
		       unsigned long req_count, unsigned long proposed_,
		       unsigned long max_pages, bool async)
{
	unsigned long bound = proposed_ > max_pages ? proposed_ : max_pages;
	unsigned long half = proposed_ / 2;

	if (sequential()) {
		__sync_fetch_and_add(&seq_decisions, 1);
		return bound;
	}
	__sync_fetch_and_add(&run_decisions, 1);
	if (half < req_count)
		half = req_count;
	return half ?: 1;
}

SEC("struct_ops/adapt_next")
unsigned long BPF_PROG(adapt_next, struct file_ra_state *ra, unsigned long max)
{
	__sync_fetch_and_add(&next_calls, 1);
	if (sequential())
		return max;
	return oqueue_replaceable_get_next_ra_size(ra, max);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer adapt_obs = {
	.entry = (void *)adapt_seen,
	.path = "fn.oqueue_replaceable_ra_window.entry",
	.mode = OQUEUE_OBSERVER_INLINE,
	.policy = EVO_POLICY,
};

SEC(".struct_ops.link")
struct oqueue_replacement_ra_window adapt_ra_ops = {
	.replace = (void *)adapt_ra,
	.policy = EVO_POLICY,
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_next_ra_size adapt_next_ops = {
	.replace = (void *)adapt_next,
	.policy = EVO_POLICY,
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy adapt_policy = {
	.name = EVO_POLICY,
	.warmup = true,
};
