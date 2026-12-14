// SPDX-License-Identifier: GPL-2.0
/*
 * S3-FIFO page reclaim, loaded into a running kernel.
 *
 * S3-FIFO (Yang et al., SOSP '23) keeps three FIFO queues:
 *  - a small queue S, about 10% of the cache, where new objects enter;
 *  - a main queue M;
 *  - a ghost queue G of objects recently evicted from S.
 * Each object has a 2-bit access counter. An object leaving S's tail moves
 * to M if it was accessed again while in S, and is evicted otherwise. An
 * object leaving M's tail goes back to M's head with its counter
 * decremented if it was accessed, and is evicted otherwise. A miss on an
 * object in G enters M directly. Promotion is lazy: an access only counts.
 *
 * Here S is the inactive list and M the active list, of each LRU type
 * (anon, file), so the LRU counters and PG_active keep their meaning for
 * the rest of the kernel. G is Linux's workingset shadow entries: a
 * refault Linux judges recent enough is activated, which puts it in M.
 * The per-folio state lives in a byte per pfn, owned by this module:
 *   bits 0-1  access counter
 *   bit 2     in M: the folio was last added to the active list
 *   bit 3     valid; an invalid byte is derived from the folio's flags
 *             (counter = PG_referenced, in M = PG_active), so folios this
 *             module never saw, or saw before a reset, look new.
 *
 * It replaces reclaim's replaceables (include/linux/mm_inline.h, mm/swap.c,
 * mm/vmscan.c):
 *  - folio_mark_accessed       count an access, never activate
 *  - lru_add                   a folio (re)enters: start its state afresh
 *  - lruvec_add_folio[_tail]   track M; a folio leaving M goes to S's tail
 *  - folio_inactive_verdict    S's tail: promote if counted >= promote
 *  - folio_keep_active         M's tail: second chance while counted
 *  - inactive_is_low           keep S at s_pct percent of each type
 *
 * The lists need no migration: S and M are the lists that are already
 * there, so the data-structure migration is only the per-folio state,
 * done lazily from the flags. The phase parameter:
 *  - off:    every replacement passes calls through (Linux's reclaim);
 *  - warmup: Linux still decides, but accesses are counted and M
 *            tracked, so that owning starts warm;
 *  - own:    S3-FIFO decides.
 * Going from off straight to own starts cold: the counters start from
 * PG_referenced.
 */

#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mmzone.h>
#include <linux/module.h>
#include <linux/nodemask.h>
#include <linux/oqueue_replace.h>
#include <linux/page_idle.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

/* enum folio_references in mm/vmscan.c, which is private to it. */
enum {
	FOLIOREF_RECLAIM,
	FOLIOREF_RECLAIM_CLEAN,
	FOLIOREF_KEEP,
	FOLIOREF_ACTIVATE,
};

enum { PHASE_OFF, PHASE_WARMUP, PHASE_OWN };
static const char *const phase_names[] = { "off", "warmup", "own" };
static int phase = PHASE_OFF;

static unsigned int s_pct = 10;
module_param(s_pct, uint, 0644);
MODULE_PARM_DESC(s_pct, "Size of S, the inactive list, in percent of each LRU type");

static unsigned int promote = 2;
module_param(promote, uint, 0644);
MODULE_PARM_DESC(promote, "Accesses that move a folio from S to M; Linux counts the access that brings a folio in, so 2 means one more");

static unsigned long nr_promote, nr_evict, nr_second_chance, nr_demote,
		     nr_accessed;
module_param(nr_promote, ulong, 0444);
module_param(nr_evict, ulong, 0444);
module_param(nr_second_chance, ulong, 0444);
module_param(nr_demote, ulong, 0444);
module_param(nr_accessed, ulong, 0444);

#define M_FREQ	0x3
#define M_MAIN	0x4
#define M_VALID	0x8

static u8 *meta;
static unsigned long meta_pfns;

typedef void (*folio_fn_t)(struct folio *folio);
/* Replaceables of actions: the default returns OQUEUE_ACT_DONE. */
typedef int (*add_fn_t)(struct lruvec *lruvec, struct folio *folio);
typedef int (*verdict_fn_t)(struct folio *folio, int referenced_ptes,
			    vm_flags_t vm_flags);
typedef bool (*keep_fn_t)(struct folio *folio, int referenced,
			  vm_flags_t vm_flags);
typedef bool (*low_fn_t)(struct lruvec *lruvec, enum lru_list lru);

static struct oqueue_replaceable *c_accessed, *c_lru_add, *c_add, *c_add_tail,
				*c_verdict, *c_keep, *c_low;

static u8 *meta_of(struct folio *folio)
{
	unsigned long pfn = folio_pfn(folio);

	return pfn < meta_pfns ? &meta[pfn] : NULL;
}

static u8 derive(struct folio *folio)
{
	return M_VALID | (folio_test_referenced(folio) ? 1 : 0) |
	       (folio_test_active(folio) ? M_MAIN : 0);
}

/* Read a folio's state, deriving it if it is not valid. */
static u8 meta_get(struct folio *folio)
{
	u8 *p = meta_of(folio);
	u8 m = p ? READ_ONCE(*p) : 0;

	return m & M_VALID ? m : derive(folio);
}

/*
 * Update a folio's state: clear @clr, set @set, and add @inc (which may be
 * negative) to the counter, saturating at 0 and 3. Returns the new state.
 */
static u8 meta_update(struct folio *folio, u8 clr, u8 set, int inc)
{
	u8 *p = meta_of(folio);
	u8 old, new;
	int f;

	if (!p)
		return derive(folio);
	old = READ_ONCE(*p);
	do {
		u8 m = old & M_VALID ? old : derive(folio);

		f = clamp((int)(m & M_FREQ) + inc, 0, 3);
		new = ((m & ~clr & ~M_FREQ) | set | f) | M_VALID;
	} while (!try_cmpxchg(p, &old, new));
	return new;
}

/* Forget everything about a folio's pfns. */
static void meta_reset(struct folio *folio)
{
	unsigned long pfn = folio_pfn(folio), n = folio_nr_pages(folio);

	if (pfn >= meta_pfns)
		return;
	n = min(n, meta_pfns - pfn);
	while (n--)
		WRITE_ONCE(meta[pfn + n], 0);
}

static void s3_mark_accessed(struct folio *folio)
{
	int ph = READ_ONCE(phase);

	if (ph == PHASE_OFF || folio_test_dropbehind(folio)) {
		((folio_fn_t)c_accessed->dflt)(folio);
		return;
	}
	meta_update(folio, 0, 0, 1);
	nr_accessed++;
	if (ph == PHASE_WARMUP) {
		((folio_fn_t)c_accessed->dflt)(folio);
		return;
	}
	/*
	 * Lazy promotion: count, never activate. PG_referenced records an
	 * access made before the folio reached the LRU, which lru_add()
	 * folds into the fresh state.
	 */
	if (!folio_test_referenced(folio))
		folio_set_referenced(folio);
	if (folio_test_idle(folio))
		folio_clear_idle(folio);
}

static int s3_lru_add(struct lruvec *lruvec, struct folio *folio)
{
	int ph = READ_ONCE(phase);

	if (ph != PHASE_OFF) {
		/* Stale state of a freed folio must not carry over. */
		meta_reset(folio);
		if (ph == PHASE_OWN && folio_test_clear_referenced(folio))
			meta_update(folio, 0, 0, 1);
	}
	return ((add_fn_t)c_lru_add->dflt)(lruvec, folio);
}

/* Where the kernel adds the folio: its list's head or tail. */
static int s3_add(struct lruvec *lruvec, struct folio *folio, bool tail)
{
	int ph = READ_ONCE(phase);
	u8 m;

	if (ph == PHASE_OFF || folio_test_unevictable(folio))
		goto dflt;
	m = meta_get(folio);
	if (folio_test_active(folio)) {
		/* Entering M, from S or as a ghost hit, starts uncounted. */
		if (!(m & M_MAIN))
			meta_update(folio, M_FREQ, M_MAIN, 0);
	} else if (m & M_MAIN) {
		/* Leaving M: S3-FIFO evicts it; reclaim it next. */
		meta_update(folio, M_MAIN, 0, 0);
		if (ph == PHASE_OWN) {
			nr_demote++;
			tail = true;
		}
	}
dflt:
	return tail ? OQUEUE_ACT_LRU_TAIL : OQUEUE_ACT_LRU_HEAD;
}

static int s3_add_head(struct lruvec *lruvec, struct folio *folio)
{
	return s3_add(lruvec, folio, false);
}

static int s3_add_tail(struct lruvec *lruvec, struct folio *folio)
{
	return s3_add(lruvec, folio, true);
}

static int s3_verdict(struct folio *folio, int referenced_ptes,
		      vm_flags_t vm_flags)
{
	int ph = READ_ONCE(phase);
	u8 m;

	if (ph == PHASE_OFF)
		goto dflt;
	m = meta_update(folio, 0, 0, referenced_ptes > 0);
	if (ph == PHASE_WARMUP)
		goto dflt;
	if ((m & M_FREQ) >= promote) {
		nr_promote++;
		return FOLIOREF_ACTIVATE;
	}
	nr_evict++;
	return FOLIOREF_RECLAIM;
dflt:
	return ((verdict_fn_t)c_verdict->dflt)(folio, referenced_ptes,
						vm_flags);
}

static bool s3_keep_active(struct folio *folio, int referenced,
			   vm_flags_t vm_flags)
{
	int ph = READ_ONCE(phase);
	u8 m;

	if (ph == PHASE_OFF)
		goto dflt;
	m = meta_update(folio, 0, 0, referenced > 0);
	if (ph == PHASE_WARMUP)
		goto dflt;
	if (m & M_FREQ) {
		meta_update(folio, 0, 0, -1);
		nr_second_chance++;
		return true;
	}
	return false;
dflt:
	return ((keep_fn_t)c_keep->dflt)(folio, referenced, vm_flags);
}

static bool s3_inactive_is_low(struct lruvec *lruvec, enum lru_list lru)
{
	struct pglist_data *pgdat = lruvec_pgdat(lruvec);
	long inactive, active;

	if (READ_ONCE(phase) != PHASE_OWN)
		return ((low_fn_t)c_low->dflt)(lruvec, lru);
	inactive = atomic_long_read(&pgdat->vm_stat[NR_LRU_BASE + lru]);
	active = atomic_long_read(&pgdat->vm_stat[NR_LRU_BASE + lru +
						  LRU_ACTIVE]);
	return inactive * 100 < (long)s_pct * (inactive + active);
}

static int phase_set(const char *val, const struct kernel_param *kp)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(phase_names); i++) {
		if (sysfs_streq(val, phase_names[i])) {
			WRITE_ONCE(phase, i);
			return 0;
		}
	}
	return -EINVAL;
}

static int phase_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%s\n", phase_names[READ_ONCE(phase)]);
}

static const struct kernel_param_ops phase_ops = {
	.set = phase_set,
	.get = phase_get,
};
module_param_cb(phase, &phase_ops, NULL, 0644);
MODULE_PARM_DESC(phase, "off (Linux), warmup (Linux, counting for S3-FIFO) or own (S3-FIFO)");

struct lookup {
	const char *name;
	struct oqueue_replaceable *c;
};

static int find(struct oqueue_replaceable *c, void *data)
{
	struct lookup *l = data;

	if (strcmp(c->name, l->name))
		return 0;
	l->c = c;
	return 1;
}

static struct {
	const char *name;
	struct oqueue_replaceable **c;
	void *fn;
	bool attached;
} replacements[] = {
	{ "folio_mark_accessed", &c_accessed, s3_mark_accessed },
	{ "lru_add", &c_lru_add, s3_lru_add },
	{ "lruvec_add_folio", &c_add, s3_add_head },
	{ "lruvec_add_folio_tail", &c_add_tail, s3_add_tail },
	{ "folio_inactive_verdict", &c_verdict, s3_verdict },
	{ "folio_keep_active", &c_keep, s3_keep_active },
	{ "inactive_is_low", &c_low, s3_inactive_is_low },
};

static void detach(void)
{
	int i;

	for (i = ARRAY_SIZE(replacements) - 1; i >= 0; i--) {
		if (replacements[i].attached)
			__oqueue_detach_replacement(*replacements[i].c,
						 replacements[i].fn);
		replacements[i].attached = false;
	}
}

static int __init oqueue_lru_s3fifo_init(void)
{
	int nid, i, err;

	for_each_online_node(nid)
		meta_pfns = max(meta_pfns, pgdat_end_pfn(NODE_DATA(nid)));
	meta = vzalloc(meta_pfns);
	if (!meta)
		return -ENOMEM;

	for (i = 0; i < ARRAY_SIZE(replacements); i++) {
		struct lookup l = { .name = replacements[i].name };

		oqueue_for_each_replaceable(find, &l);
		if (!l.c) {
			pr_err("oqueue_lru_s3fifo: no %s replaceable\n",
			       l.name);
			err = -ENOENT;
			goto fail;
		}
		*replacements[i].c = l.c;
	}
	/* The phase is off, so each replacement passes calls through. */
	for (i = 0; i < ARRAY_SIZE(replacements); i++) {
		err = __oqueue_attach_replacement(*replacements[i].c,
					       replacements[i].fn, THIS_MODULE);
		if (err)
			goto fail;
		replacements[i].attached = true;
	}
	pr_info("oqueue_lru_s3fifo: %lu pfns of state\n", meta_pfns);
	return 0;
fail:
	detach();
	vfree(meta);
	return err;
}

static void __exit oqueue_lru_s3fifo_exit(void)
{
	WRITE_ONCE(phase, PHASE_OFF);
	detach();
	vfree(meta);
	pr_info("oqueue_lru_s3fifo: %lu promoted, %lu evicted, %lu second chances, %lu demoted, %lu accesses\n",
		nr_promote, nr_evict, nr_second_chance, nr_demote,
		nr_accessed);
}

module_init(oqueue_lru_s3fifo_init);
module_exit(oqueue_lru_s3fifo_exit);
MODULE_DESCRIPTION("S3-FIFO page reclaim, loaded at runtime");
MODULE_LICENSE("GPL");
