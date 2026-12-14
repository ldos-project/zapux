// SPDX-License-Identifier: GPL-2.0
/*
 * An exit guard of lru_candidates, a void replaceable whose replacement
 * answers through its argument: it proposes folios to isolate, and the
 * kernel counts in *c the pages of the request's budget its proposals used
 * (nr_scanned: one for each proposal, and all of a folio's pages for one it
 * isolated) and the pages it isolated (nr_taken). The guard runs once the
 * replacement has returned, with the call's argument, and so sees what the
 * call wrote: a replacement that had more than MAX_REFUSED proposals of
 * one request refused, the difference of the two, is revoked. The call
 * itself is not undone; Linux's own scan fills what is left of the budget.
 *
 * With -DEXIT_GUARD_ANY, a guard that accepts every call and counts them:
 * the first guard of two, or the guard another replaces without a gap.
 */
#include "common.bpf.h"

#define MAX_REFUSED	2

u64 checked, rejected, refused;

SEC("struct_ops/candidates_check")
bool BPF_PROG(candidates_check, struct lru_candidates *c)
{
	unsigned long used = c->nr_scanned, taken = c->nr_taken;

	__sync_fetch_and_add(&checked, 1);
	__sync_fetch_and_add(&refused, used - taken);
#ifdef EXIT_GUARD_ANY
	return true;
#else
	if (used - taken <= MAX_REFUSED)
		return true;
	__sync_fetch_and_add(&rejected, 1);
	return false;
#endif
}

SEC(".struct_ops.link")
struct oqueue_guard_lru_candidates candidates_guard = {
	.check = (void *)candidates_check,
};
