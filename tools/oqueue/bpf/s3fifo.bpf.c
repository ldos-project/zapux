// SPDX-License-Identifier: GPL-2.0
/*
 * S3-FIFO page reclaim as a BPF policy, "s3fifo": a port of
 * samples/oqueue/oqueue_lru_s3fifo.c, which has the algorithm and how it
 * maps onto Linux's lists. S is the inactive list, M the active list, G
 * Linux's workingset shadow entries, and each folio's state is a u64 per
 * pfn in an array map (BPF's compare-and-exchange is 64-bit):
 *   bits 0-1  access counter
 *   bit 2     in M: the folio was last added to the active list
 *   bit 3     valid; an invalid entry is derived from the folio's flags
 *   bit 4     promoted: the verdict activated it, so it enters M
 *   bit 5     Linux's access: folio_mark_accessed() is activating it
 *
 * The module's phases are the policy's: off is not attached; warmup is
 * the policy's WARMUP, where its observers of the replaceables' entry
 * OQueues count accesses and track M while Linux decides; own is active.
 * Built with -DS3_WARMUP (s3fifo_warmup.bpf.o), the policy warms up to
 * take over from the defaults and proposes to take over after
 * CUTOVER_AFTER verdicts it observed, so it starts warm; otherwise it owns
 * reclaim from the start, cold.
 *
 * The C module changes kernel state itself. This one cannot, so:
 *  - lruvec_add_folio[_tail], replaceables of actions, return where the
 *    kernel adds the folio: a folio leaving M goes to S's tail;
 *  - lru_add returns its only action, the default, after
 *    bpf_oqueue_folio_test_clear_referenced();
 *  - folio_mark_accessed() is observed, not replaced: the reachability
 *    rule refuses a replacement of it, since it writes the per-CPU folio
 *    batches. Its observer, a member of the policy, counts the access;
 *    Linux's default still runs, setting PG_referenced and, on a second
 *    access, queueing the folio for activation. S3-FIFO promotes lazily,
 *    at reclaim, so the observer marks such a folio (bit 5, from the flags
 *    the default is about to test), and lruvec_add_folio puts it back on
 *    the inactive list (OQUEUE_ACT_LRU_HEAD_INACTIVE): it stays in S, at
 *    S's head rather than where it was, since the activation moved it.
 *    A folio the verdict activated (bit 4), or a ghost hit (a refault
 *    Linux activates), enters M.
 */
#include "common.bpf.h"
#include "folio_raw.bpf.h"

/* Actions of lruvec_add_folio[_tail], from <linux/mm_inline.h>. */
#define ACT_DEFAULT		0
#define ACT_LRU_HEAD		1
#define ACT_LRU_TAIL		2
#define ACT_LRU_HEAD_INACTIVE	3
#define ACT_LRU_TAIL_INACTIVE	4

/* LRU_ACTIVE in <linux/mmzone.h>, a macro. */
#define LRU_ACTIVE	1

#define M_FREQ		0x3
#define M_MAIN		0x4
#define M_VALID		0x8
#define M_PROMO		0x10
#define M_ACT		0x20

/* Pfns with state: 8 GiB of pfn space. A 4 GiB guest already has pfns past
 * 1 << 20 (its RAM above 3 GiB is remapped above the PCI hole), and page
 * cache comes first from the highest zone, so a smaller index is silently
 * inert there. */
#define META_PFNS	(1 << 21)
/* Pages of a folio whose state lru_add resets: a PMD-sized folio. */
#define MAX_RESET	512
#define CUTOVER_AFTER	1000

/* Size of S, in percent of each LRU type, and accesses that promote. */
const volatile unsigned int s_pct = 10;
const volatile unsigned int promote = 2;

u64 nr_promote, nr_evict, nr_second_chance, nr_demote, nr_accessed,
    nr_reset, nr_heard, nr_proposed, nr_stay_s;
/* Set once a replacement decides: the warmup observers then stop. */
u32 owning;

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, META_PFNS);
	__type(key, u32);
	__type(value, u64);
} meta SEC(".maps");

extern u64 bpf_oqueue_folio_pfn(struct folio *folio) __ksym;
extern u64 bpf_oqueue_folio_nr_pages(struct folio *folio) __ksym;
extern u64 bpf_oqueue_lruvec_size(struct lruvec *lruvec, u32 lru) __ksym;
extern bool bpf_oqueue_folio_test_clear_referenced(struct folio *folio) __ksym;
#ifdef S3_WARMUP
extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;
#endif

static bool flag(struct folio *folio, int bit)
{
	return folio->flags.f & (1UL << bit);
}

/* An invalid entry's state, from the folio's flags. */
static u32 derive(unsigned long fl)
{
	return M_VALID | (fl & (1UL << PG_referenced) ? 1 : 0) |
	       (fl & (1UL << PG_active) ? M_MAIN : 0);
}

static u64 *meta_of(struct folio *folio)
{
	u32 pfn = bpf_oqueue_folio_pfn(folio);

	return bpf_map_lookup_elem(&meta, &pfn);
}

/* The state at @p, NULL for none, of a folio with flags @fl. */
static u32 meta_at(u64 *p, unsigned long fl)
{
	u32 m = p ? *(volatile u64 *)p : 0;

	return m & M_VALID ? m : derive(fl);
}

static u32 meta_get(struct folio *folio)
{
	return meta_at(meta_of(folio), folio->flags.f);
}

/*
 * Clear @clr, set @set, and add @inc to the counter, saturating at 0 and
 * 3. A few tries at the compare-and-exchange: a lost race loses a count,
 * as it would lose an access bit.
 */
static u32 meta_update_at(u64 *p, unsigned long fl, u32 clr, u32 set, int inc)
{
	u64 old, new, m;
	int f, i;

	if (!p)
		return derive(fl);
	for (i = 0; i < 4; i++) {
		old = *(volatile u64 *)p;
		m = old & M_VALID ? old : derive(fl);
		f = (int)(m & M_FREQ) + inc;
		f = f < 0 ? 0 : f > 3 ? 3 : f;
		new = ((m & ~clr & ~M_FREQ) | set | f) | M_VALID;
		if (__sync_val_compare_and_swap(p, old, new) == old)
			break;
	}
	return new;
}

static u32 meta_update(struct folio *folio, u32 clr, u32 set, int inc)
{
	return meta_update_at(meta_of(folio), folio->flags.f, clr, set, inc);
}

/* Forget everything about a folio's pfns. */
static void meta_reset(struct folio *folio)
{
	u32 pfn = bpf_oqueue_folio_pfn(folio);
	u64 n = bpf_oqueue_folio_nr_pages(folio);
	u32 i, k;
	u64 *p;

	for (i = 0; i < MAX_RESET && i < n; i++) {
		k = pfn + i;
		p = bpf_map_lookup_elem(&meta, &k);
		if (!p)
			break;
		*(volatile u64 *)p = 0;
	}
	__sync_fetch_and_add(&nr_reset, 1);
}

/* Its state's entry, from the folio's address: what the observers get. */
static u64 *raw_meta(u64 ptr)
{
	u64 pfn = raw_folio_pfn(ptr);
	u32 k = pfn;

	return pfn != NO_PFN && k == pfn ? bpf_map_lookup_elem(&meta, &k) : NULL;
}

/* ---- Accesses: observed, in both phases ---- */

SEC("struct_ops/s3_accessed")
void BPF_PROG(s3_accessed, const struct oqueue_fn_entry *e)
{
	unsigned long fl;
	u32 set = 0;

	/* The default ignores a dropbehind folio. */
	if (!raw_folio_flags(e->args[0], &fl) || (fl & (1UL << PG_dropbehind)))
		return;
	/*
	 * The observer runs first: the default activates a referenced folio
	 * that is neither active nor unevictable. That activation is
	 * Linux's, not S3-FIFO's (which promotes lazily, at reclaim).
	 */
	if ((fl & (1UL << PG_referenced)) &&
	    !(fl & ((1UL << PG_active) | (1UL << PG_unevictable))))
		set = M_ACT;
	meta_update_at(raw_meta(e->args[0]), fl, 0, set, 1);
	__sync_fetch_and_add(&nr_accessed, 1);
}

/* ---- Own: S3-FIFO decides ---- */

SEC("struct_ops/s3_lru_add")
int BPF_PROG(s3_lru_add, struct lruvec *lruvec, struct folio *folio)
{
	u64 *p = meta_of(folio);
	u64 old = p ? *(volatile u64 *)p : 0;

	owning = 1;
	/* Stale state of a freed folio must not carry over. */
	meta_reset(folio);
	/* An access made before the folio reached the LRU. */
	if (bpf_oqueue_folio_test_clear_referenced(folio))
		meta_update(folio, 0, 0, 1);
	/*
	 * Accessed twice before it reached the LRU: the default activated it
	 * in its folio batch, and cleared PG_referenced.
	 */
	if ((old & M_VALID) && (old & M_ACT) && flag(folio, PG_active))
		meta_update(folio, 0, M_ACT, 1);
	return ACT_DEFAULT;
}

static int s3_add(struct folio *folio, bool tail)
{
	u32 m;

	owning = 1;
	if (flag(folio, PG_unevictable))
		goto out;
	m = meta_get(folio);
	if (flag(folio, PG_active)) {
		if (m & M_MAIN)
			goto out;
		if ((m & M_ACT) && !(m & M_PROMO)) {
			/* Linux activated it on an access: it stays in S. */
			meta_update(folio, M_ACT, 0, 0);
			__sync_fetch_and_add(&nr_stay_s, 1);
			return tail ? ACT_LRU_TAIL_INACTIVE : ACT_LRU_HEAD_INACTIVE;
		}
		/* Entering M, from S or as a ghost hit, starts uncounted. */
		meta_update(folio, M_FREQ | M_PROMO | M_ACT, M_MAIN, 0);
	} else if (m & M_MAIN) {
		/* Leaving M: S3-FIFO evicts it; reclaim it next. */
		meta_update(folio, M_MAIN | M_PROMO, 0, 0);
		__sync_fetch_and_add(&nr_demote, 1);
		tail = true;
	}
out:
	return tail ? ACT_LRU_TAIL : ACT_LRU_HEAD;
}

SEC("struct_ops/s3_add")
int BPF_PROG(s3_add_head, struct lruvec *lruvec, struct folio *folio)
{
	return s3_add(folio, false);
}

SEC("struct_ops/s3_add_tail")
int BPF_PROG(s3_add_tail, struct lruvec *lruvec, struct folio *folio)
{
	return s3_add(folio, true);
}

SEC("struct_ops/s3_verdict")
int BPF_PROG(s3_verdict, struct folio *folio, int referenced_ptes,
	     vm_flags_t vm_flags)
{
	u32 m = meta_update(folio, M_PROMO, 0, referenced_ptes > 0);

	owning = 1;
	if ((m & M_FREQ) >= promote) {
		/* Reclaim adds it back active: into M. */
		meta_update(folio, 0, M_PROMO, 0);
		__sync_fetch_and_add(&nr_promote, 1);
		return FOLIOREF_ACTIVATE;
	}
	__sync_fetch_and_add(&nr_evict, 1);
	return FOLIOREF_RECLAIM;
}

SEC("struct_ops/s3_keep")
bool BPF_PROG(s3_keep, struct folio *folio, int referenced,
	      vm_flags_t vm_flags)
{
	u32 m = meta_update(folio, 0, 0, referenced > 0);

	owning = 1;
	if (m & M_FREQ) {
		meta_update(folio, 0, 0, -1);
		__sync_fetch_and_add(&nr_second_chance, 1);
		return true;
	}
	return false;
}

SEC("struct_ops/s3_low")
bool BPF_PROG(s3_low, struct lruvec *lruvec, enum lru_list lru)
{
	u64 inactive = bpf_oqueue_lruvec_size(lruvec, lru);
	u64 active = bpf_oqueue_lruvec_size(lruvec, lru + LRU_ACTIVE);

	return inactive * 100 < (u64)s_pct * (inactive + active);
}

#define S3_OBS(name, fn, what)						\
	SEC(".struct_ops.link")						\
	struct oqueue_bpf_observer name = {				\
		.entry = (void *)fn,					\
		.path = "fn.oqueue_replaceable_" what ".entry",		\
		.policy = "s3fifo",					\
	}

S3_OBS(s3_accessed_obs, s3_accessed, "folio_mark_accessed");

/* ---- Warmup: Linux decides; observe accesses and track M ---- */

#ifdef S3_WARMUP
/*
 * These stop once the policy's replacements decide (owning): they would count
 * what the replacements count. The access observer goes on.
 */
SEC("struct_ops/s3_lru_add_seen")
void BPF_PROG(s3_lru_add_seen, const struct oqueue_fn_entry *e)
{
	u64 *p;

	if (owning)
		return;
	/* The head page's state: the one the policy keeps for a folio. */
	p = raw_meta(e->args[1]);
	if (p) {
		*(volatile u64 *)p = 0;
		__sync_fetch_and_add(&nr_reset, 1);
	}
}

SEC("struct_ops/s3_add_seen")
void BPF_PROG(s3_add_seen, const struct oqueue_fn_entry *e)
{
	unsigned long fl;
	u64 *p;
	u32 m;

	if (owning)
		return;
	p = raw_meta(e->args[1]);
	if (!p || !raw_folio_flags(e->args[1], &fl) ||
	    (fl & (1UL << PG_unevictable)))
		return;
	m = meta_at(p, fl);
	if (fl & (1UL << PG_active)) {
		/* Linux decides: its activations are M. */
		if (!(m & M_MAIN))
			meta_update_at(p, fl, M_FREQ | M_ACT, M_MAIN, 0);
	} else if (m & M_MAIN) {
		meta_update_at(p, fl, M_MAIN, 0, 0);
	}
}

SEC("struct_ops/s3_verdict_seen")
void BPF_PROG(s3_verdict_seen, const struct oqueue_fn_entry *e)
{
	unsigned long fl;

	if (owning)
		return;
	if (raw_folio_flags(e->args[0], &fl))
		meta_update_at(raw_meta(e->args[0]), fl, 0, 0,
			       (int)e->args[1] > 0);
	/* Until the kernel commits, or aborts; it then stops warming up. */
	if (__sync_fetch_and_add(&nr_heard, 1) + 1 >= CUTOVER_AFTER &&
	    !nr_evict && !nr_promote &&
	    bpf_oqueue_propose_ready("folio_inactive_verdict") == 1)
		__sync_fetch_and_add(&nr_proposed, 1);
}

SEC("struct_ops/s3_keep_seen")
void BPF_PROG(s3_keep_seen, const struct oqueue_fn_entry *e)
{
	unsigned long fl;

	if (owning)
		return;
	if (raw_folio_flags(e->args[0], &fl))
		meta_update_at(raw_meta(e->args[0]), fl, 0, 0,
			       (int)e->args[1] > 0);
}

S3_OBS(s3_lru_add_obs, s3_lru_add_seen, "lru_add");
S3_OBS(s3_add_obs, s3_add_seen, "lruvec_add_folio");
S3_OBS(s3_add_tail_obs, s3_add_seen, "lruvec_add_folio_tail");
S3_OBS(s3_verdict_obs, s3_verdict_seen, "folio_inactive_verdict");
S3_OBS(s3_keep_obs, s3_keep_seen, "folio_keep_active");
#endif

SEC(".struct_ops.link")
struct oqueue_replacement_lru_add s3_lru_add_ops = {
	.replace = (void *)s3_lru_add,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio s3_add_ops = {
	.replace = (void *)s3_add_head,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio_tail s3_add_tail_ops = {
	.replace = (void *)s3_add_tail,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_replacement_folio_inactive_verdict s3_verdict_ops = {
	.replace = (void *)s3_verdict,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_replacement_folio_keep_active s3_keep_ops = {
	.replace = (void *)s3_keep,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_replacement_inactive_is_low s3_low_ops = {
	.replace = (void *)s3_low,
	.policy = "s3fifo",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy s3fifo_policy = {
	.name = "s3fifo",
#ifdef S3_WARMUP
	.warmup = true,
#endif
};
