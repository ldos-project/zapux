// SPDX-License-Identifier: GPL-2.0
/*
 * The kernel's check on reclaim candidates, "lru_junk": a policy whose
 * lru_candidates replacement proposes pfns that are mostly not candidates:
 * pfn 0, pfns past the end of memory, the pages after folios its observer
 * of folio_mark_accessed() saw accessed (tails of large folios, or other
 * folios), and those folios
 * themselves (which may be on the active list, an anon list, or the list
 * being scanned). It counts what bpf_oqueue_lru_isolate() answers; the
 * kernel must refuse everything but real candidates, and isolate those
 * correctly. Proposals use up the budget, so Linux's own scan makes up
 * less, and reclaim still frees memory.
 */
#include "common.bpf.h"
#include "folio_raw.bpf.h"

#define ENOENT		2
#define ESRCH		3
#define EPERM		1
#define EBUSY		16
#define ERANGE		34
#define ENOSPC		28
#define EAGAIN		11

u64 nr_requests, nr_ok, nr_ok_pages, nr_enoent, nr_esrch, nr_erange,
    nr_eperm, nr_ebusy, nr_enospc, nr_eagain, nr_other, nr_seen;

/* The last folios seen accessed. */
#define RING	16
u64 seen[RING];

extern s64 bpf_oqueue_lru_isolate(struct lru_candidates *c, u64 pfn) __ksym;

/* An observer of folio_mark_accessed() (folio_raw.bpf.h). */
SEC("struct_ops/junk_accessed")
void BPF_PROG(junk_accessed, const struct oqueue_fn_entry *e)
{
	u64 pfn = raw_folio_pfn(e->args[0]), i;

	if (pfn == NO_PFN || !pfn)
		return;
	i = __sync_fetch_and_add(&nr_seen, 1);
	seen[i % RING] = pfn;
}

static void tally(s64 r)
{
	if (r > 0) {
		__sync_fetch_and_add(&nr_ok, 1);
		__sync_fetch_and_add(&nr_ok_pages, r);
	} else if (r == -ENOENT) {
		__sync_fetch_and_add(&nr_enoent, 1);
	} else if (r == -ESRCH) {
		__sync_fetch_and_add(&nr_esrch, 1);
	} else if (r == -ERANGE) {
		__sync_fetch_and_add(&nr_erange, 1);
	} else if (r == -EPERM) {
		__sync_fetch_and_add(&nr_eperm, 1);
	} else if (r == -EBUSY) {
		__sync_fetch_and_add(&nr_ebusy, 1);
	} else if (r == -ENOSPC) {
		__sync_fetch_and_add(&nr_enospc, 1);
	} else if (r == -EAGAIN) {
		/* A candidate not ready for reclaim yet (lru_candidate_isolate()). */
		__sync_fetch_and_add(&nr_eagain, 1);
	} else {
		__sync_fetch_and_add(&nr_other, 1);
	}
}

static void propose(struct lru_candidates *c)
{
	u64 n = __sync_fetch_and_add(&nr_requests, 1);
	u64 pfn = seen[n % RING];

	tally(bpf_oqueue_lru_isolate(c, 0));
	tally(bpf_oqueue_lru_isolate(c, ~0ULL));
	tally(bpf_oqueue_lru_isolate(c, 1ULL << 40));
	if (pfn) {
		tally(bpf_oqueue_lru_isolate(c, pfn + 1));
		tally(bpf_oqueue_lru_isolate(c, pfn));
		/* Again: now isolated, or still refused. */
		tally(bpf_oqueue_lru_isolate(c, pfn));
	}
}

SEC("struct_ops/junk_candidates")
void BPF_PROG(junk_candidates, struct lru_candidates *c)
{
	propose(c);
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer junk_accessed_obs = {
	.entry = (void *)junk_accessed,
	.path = "fn.oqueue_replaceable_folio_mark_accessed.entry",
	.policy = "lru_junk",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lru_candidates junk_candidates_ops = {
	.replace = (void *)junk_candidates,
	.policy = "lru_junk",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy junk_policy = {
	.name = "lru_junk",
};
