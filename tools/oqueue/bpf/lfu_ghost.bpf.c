// SPDX-License-Identifier: GPL-2.0
/*
 * LFU with ghost admission, "lfu_ghost": lfu.bpf.c built without decay,
 * plus ghost admission and newest-first eviction of the lowest classes. On
 * skewed reads (a hot set of 30%) mixed with a scan, it reads less from
 * disk per pass than lfu_nodecay.bpf.o.
 *
 * As in lfu.bpf.c, the policy's order is an index over Linux's inactive
 * file list in its own maps: per lruvec, NB intrusive lists of pfns, one
 * per frequency class (0, 1, 2-3, ... 64 and over), kept under lru_lock by
 * the hooks that add folios to the LRU and remove them; the access hook, an
 * observer of folio_mark_accessed() (Linux's default still runs, and a
 * folio it activates is added back to the inactive list), only counts, and
 * the candidate walk and a clock hand move entries to their class lazily.
 * Counts never decay. On top of lfu.bpf.c:
 *  - Ghost admission. lru_add computes a key from the folio's mapping
 *    (read with bpf_probe_read_kernel()) and index, and keeps it in the
 *    folio's node. When the policy isolates a folio, it records the key
 *    and an eviction sequence number in an LRU hash. A folio that arrives
 *    within GHOST_NUM/GHOST_DEN of a cache turnover after its key was
 *    evicted starts with BOOST more accesses: a hot folio evicted while
 *    new is protected when it comes back; scanned pages come back later.
 *  - The lowest MRU_BUCKETS classes are walked newest first, so one-time
 *    scan pages are evicted before older ones.
 * Not ablated: its counters suggest the ghost boost does most of the work.
 */
#include "common.bpf.h"
#include "folio_raw.bpf.h"

#ifndef MRU_BUCKETS
#define MRU_BUCKETS	2
#endif
#ifndef BOOST
#define BOOST		2
#endif
/* Ghost distance as nr_indexed * GHOST_NUM / GHOST_DEN. */
#ifndef GHOST_NUM
#define GHOST_NUM	1
#endif
#ifndef GHOST_DEN
#define GHOST_DEN	2
#endif
#ifndef GHOSTS
#define GHOSTS		(1 << 19)
#endif
#ifndef LFU_NODECAY
#define LFU_NODECAY
#endif

#define ACT_DEFAULT	0
/* lruvec_add_folio's actions (include/linux/mm_inline.h): on the inactive list. */
#define ACT_HEAD_INACTIVE	3
#define ACT_TAIL_INACTIVE	4
#define NIL		0xffffffffu

#define ENOENT		2
#define ESRCH		3
#define ENOSPC		28

/* Pfns indexed: 8 GiB of pfn space. A 4 GiB guest already has pfns past
 * 1 << 20 (its RAM above 3 GiB is remapped above the PCI hole), and page
 * cache comes first from the highest zone, so a smaller index is silently
 * inert there. */
#define PFNS		(1 << 21)
/* Frequency classes, a power of two. */
#define NB		8
/* Entries one request walks, and the clock hand's step per list. */
#define SCAN_MAX	256
#define SWEEP		4
#define COUNT_MAX	(1u << 20)

#ifdef LFU_NODECAY
#define DECAY		0
#else
#define DECAY		1
#endif

struct lfu_node {
	u32 prev, next;		/* toward the newest, toward the oldest */
	u8 linked;
	u8 bucket;
	u8 pad[6];
	u64 owner;		/* the lruvec whose list it is on */
	u64 freq;		/* epoch << 32 | count */
	u64 key;		/* hash of mapping, index at lru_add */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, GHOSTS);
	__type(key, u64);
	__type(value, u64);
} ghosts SEC(".maps");

u64 nr_bk_a, nr_bk_b, nr_bk_c, nr_bk_d, nr_bk_e, nr_bk_f, nr_bk_g, nr_bk_h;
u64 ghost_seq, nr_ghost_hit, nr_ghost_far, nr_ghost_add;

struct lfu_head {
	u32 first[NB], last[NB];	/* newest, oldest */
	u64 nr;
	u64 cnt[NB];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PFNS);
	__type(key, u32);
	__type(value, struct lfu_node);
} nodes SEC(".maps");

/* By lruvec, as a number. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, struct lfu_head);
} heads SEC(".maps");

u32 epoch;
u64 nr_indexed, taken_in_epoch;
u64 nr_link, nr_unlink, nr_requests, nr_proposed, nr_taken, nr_stale,
    nr_refused, nr_spent, nr_promoted, nr_swept_down, nr_rotated,
    nr_epochs, nr_accessed, nr_reset;

extern u64 bpf_oqueue_folio_pfn(struct folio *folio) __ksym;
extern bool bpf_oqueue_folio_test_clear_referenced(struct folio *folio) __ksym;
extern s64 bpf_oqueue_lru_isolate(struct lru_candidates *c, u64 pfn) __ksym;

static bool flag(struct folio *folio, int bit)
{
	return folio->flags.f & (1UL << bit);
}

static u32 now(void)
{
	return *(volatile u32 *)&epoch;
}

/* A count as of this epoch. */
static u32 count_of(u64 freq)
{
	u32 c = (u32)freq, d = now() - (u32)(freq >> 32);

	if (!DECAY)
		return c;
	return d >= 32 ? 0 : c >> d;
}

/* 0, 1, 2-3, 4-7, ..., 64 and over: NB classes, without a loop. */
static u32 bucket_of(u32 c)
{
	return (c >= 1) + (c >= 2) + (c >= 4) + (c >= 8) + (c >= 16) +
	       (c >= 32) + (c >= 64);
}

static struct lfu_node *node_of(u32 pfn)
{
	return bpf_map_lookup_elem(&nodes, &pfn);
}

static struct lfu_head *head_of(u64 owner, bool create)
{
	struct lfu_head *h = bpf_map_lookup_elem(&heads, &owner);
	struct lfu_head init;
	int i;

	if (h || !create)
		return h;
	for (i = 0; i < NB; i++) {
		init.first[i] = NIL;
		init.last[i] = NIL;
	}
	init.nr = 0;
	for (i = 0; i < NB; i++)
		init.cnt[i] = 0;
	bpf_map_update_elem(&heads, &owner, &init, BPF_NOEXIST);
	return bpf_map_lookup_elem(&heads, &owner);
}

static void idx_unlink(u32 pfn)
{
	struct lfu_node *n = node_of(pfn), *o;
	struct lfu_head *h;
	u32 b;

	if (!n || !n->linked)
		return;
	n->linked = 0;
	h = head_of(n->owner, false);
	if (!h)
		return;
	b = n->bucket & (NB - 1);
	if (n->prev == NIL)
		h->first[b] = n->next;
	else if ((o = node_of(n->prev)))
		o->next = n->next;
	if (n->next == NIL)
		h->last[b] = n->prev;
	else if ((o = node_of(n->next)))
		o->prev = n->prev;
	h->nr--;
	h->cnt[b]--;
	__sync_fetch_and_sub(&nr_indexed, 1);
	__sync_fetch_and_add(&nr_unlink, 1);
}

/* Link @pfn as the newest entry of its count's list. */
static void idx_link(u32 pfn, u64 owner)
{
	struct lfu_node *n, *o;
	struct lfu_head *h;
	u32 b;

	idx_unlink(pfn);
	n = node_of(pfn);
	h = head_of(owner, true);
	if (!n || !h)
		return;
	b = bucket_of(count_of(*(volatile u64 *)&n->freq)) & (NB - 1);
	n->owner = owner;
	n->bucket = b;
	n->prev = NIL;
	n->next = h->first[b];
	if (h->first[b] == NIL)
		h->last[b] = pfn;
	else if ((o = node_of(h->first[b])))
		o->prev = pfn;
	h->first[b] = pfn;
	h->nr++;
	h->cnt[b]++;
	n->linked = 1;
	__sync_fetch_and_add(&nr_indexed, 1);
	__sync_fetch_and_add(&nr_link, 1);
}

SEC("struct_ops/lfu_lru_add")
int BPF_PROG(lfu_lru_add, struct lruvec *lruvec, struct folio *folio)
{
	struct lfu_node *n = node_of(bpf_oqueue_folio_pfn(folio));
	u64 c = 0;

	/* A new folio, or one put back: the pfn's old count is not its. */
	if (bpf_oqueue_folio_test_clear_referenced(folio))
		c++;
	if (flag(folio, PG_workingset))
		c++;
	{
		u64 key = 0, *g;

		bpf_probe_read_kernel(&key, sizeof(key), &folio->mapping);
		key ^= (u64)folio->index * 0x9E3779B97F4A7C15ull;
		g = bpf_map_lookup_elem(&ghosts, &key);

		if (g) {
			u64 dist = ghost_seq - *g;

			if (dist < nr_indexed * GHOST_NUM / GHOST_DEN) {
				c += BOOST;
				__sync_fetch_and_add(&nr_ghost_hit, 1);
			} else {
				__sync_fetch_and_add(&nr_ghost_far, 1);
			}
			bpf_map_delete_elem(&ghosts, &key);
		}
		if (n)
			n->key = key;
	}
	if (n)
		*(volatile u64 *)&n->freq = (u64)now() << 32 | c;
	__sync_fetch_and_add(&nr_reset, 1);
	return ACT_DEFAULT;
}

/* Only the page cache of regular files: block devices' (ext4's metadata
 * buffers, hot and not freeable while in use) are left to Linux. */
static bool regular_file(struct folio *folio)
{
	struct address_space *m = folio->mapping;
	struct inode *host;

	if (!m)
		return false;
	host = m->host;
	return host && (host->i_mode & 0170000) == 0100000;
}

/*
 * Index the folios going onto an inactive file list. A file folio Linux
 * marked active (a refault that looks like workingset) is added inactive
 * instead: the policy proposes candidates from the inactive list only.
 */
static int lfu_add(struct lruvec *lruvec, struct folio *folio, int inactive)
{
	u32 pfn = bpf_oqueue_folio_pfn(folio);

	if (flag(folio, PG_unevictable) || flag(folio, PG_swapbacked) ||
	    !regular_file(folio)) {
		idx_unlink(pfn);
		return ACT_DEFAULT;
	}
	idx_link(pfn, (u64)lruvec);
	return flag(folio, PG_active) ? inactive : ACT_DEFAULT;
}

SEC("struct_ops/lfu_add_head")
int BPF_PROG(lfu_add_head, struct lruvec *lruvec, struct folio *folio)
{
	return lfu_add(lruvec, folio, ACT_HEAD_INACTIVE);
}

SEC("struct_ops/lfu_add_tail")
int BPF_PROG(lfu_add_tail, struct lruvec *lruvec, struct folio *folio)
{
	return lfu_add(lruvec, folio, ACT_TAIL_INACTIVE);
}

SEC("struct_ops/lfu_del")
int BPF_PROG(lfu_del, struct lruvec *lruvec, struct folio *folio)
{
	idx_unlink(bpf_oqueue_folio_pfn(folio));
	return ACT_DEFAULT;
}

/*
 * An observer of folio_mark_accessed() (a replacement may not replace it: it
 * writes the per-CPU folio batches), not under lru_lock: count, never move.
 */
SEC("struct_ops/lfu_accessed")
void BPF_PROG(lfu_accessed, const struct oqueue_fn_entry *e)
{
	struct lfu_node *n;
	unsigned long fl;
	u64 old, new, pfn;
	u32 c;
	int i;

	/* The default ignores a dropbehind folio. */
	if (!raw_folio_flags(e->args[0], &fl) || (fl & (1UL << PG_dropbehind)))
		return;
	pfn = raw_folio_pfn(e->args[0]);
	n = pfn < PFNS ? node_of(pfn) : NULL;
	if (n) {
		for (i = 0; i < 4; i++) {
			old = *(volatile u64 *)&n->freq;
			c = count_of(old);
			if (c < COUNT_MAX)
				c++;
			new = (u64)now() << 32 | c;
			if (__sync_val_compare_and_swap(&n->freq, old, new) == old)
				break;
		}
	}
	__sync_fetch_and_add(&nr_accessed, 1);
}

/* The list an entry's count belongs in now. */
static u32 want(struct lfu_node *n)
{
	return bucket_of(count_of(*(volatile u64 *)&n->freq));
}

/* The clock hand: the oldest few of each list above the lowest. */
static void sweep(struct lfu_head *h, u64 owner)
{
	struct lfu_node *n;
	u32 pfn;
	int i, b;

	/* SWEEP steps on each list above the lowest. */
	bpf_for(i, 0, (NB - 1) * SWEEP) {
		b = 1 + i / SWEEP;
		pfn = h->last[b & (NB - 1)];
		if (pfn == NIL)
			continue;
		n = node_of(pfn);
		if (!n)
			break;
		if (want(n) < b)
			__sync_fetch_and_add(&nr_swept_down, 1);
		else
			__sync_fetch_and_add(&nr_rotated, 1);
		/* Relinks it as the newest of its count's list. */
		idx_link(pfn, owner);
	}
}

SEC("struct_ops/lfu_candidates")
void BPF_PROG(lfu_candidates, struct lru_candidates *c)
{
	u64 owner = (u64)c->lruvec;
	struct lfu_head *h;
	struct lfu_node *n;
	u32 b = 0, pfn, prev;
	s64 r;
	int i;

	if (c->lru != LRU_INACTIVE_FILE)
		return;
	h = head_of(owner, false);
	if (!h)
		return;
	__sync_fetch_and_add(&nr_requests, 1);
	if (DECAY && taken_in_epoch >= nr_indexed) {
		__sync_fetch_and_add(&epoch, 1);
		taken_in_epoch = 0;
		__sync_fetch_and_add(&nr_epochs, 1);
	}
	sweep(h, owner);
	nr_bk_a = h->cnt[0]; nr_bk_b = h->cnt[1]; nr_bk_c = h->cnt[2];
	nr_bk_d = h->cnt[3]; nr_bk_e = h->cnt[4]; nr_bk_f = h->cnt[5];
	nr_bk_g = h->cnt[6]; nr_bk_h = h->cnt[7];

	pfn = MRU_BUCKETS > 0 ? h->first[0] : h->last[0];
	bpf_for(i, 0, SCAN_MAX) {
		if (pfn == NIL) {
			if (++b >= NB)
				break;
			pfn = b < MRU_BUCKETS ? h->first[b & (NB - 1)] :
						h->last[b & (NB - 1)];
			continue;
		}
		n = node_of(pfn);
		if (!n)
			break;
		prev = b < MRU_BUCKETS ? n->next : n->prev;
		if (want(n) > b) {
			/* Accessed since it was placed: up to its list. */
			idx_link(pfn, owner);
			__sync_fetch_and_add(&nr_promoted, 1);
			pfn = prev;
			continue;
		}
		r = bpf_oqueue_lru_isolate(c, pfn);
		__sync_fetch_and_add(&nr_proposed, 1);
		if (r > 0) {
			/* Off the LRU now; back through lfu_add if kept. */
			u64 key = n->key, seq;

			seq = __sync_fetch_and_add(&ghost_seq, 1);
			bpf_map_update_elem(&ghosts, &key, &seq, BPF_ANY);
			__sync_fetch_and_add(&nr_ghost_add, 1);
			idx_unlink(pfn);
			__sync_fetch_and_add(&nr_taken, r);
			taken_in_epoch++;
		} else if (r == -ENOENT || r == -ESRCH) {
			idx_unlink(pfn);
			__sync_fetch_and_add(&nr_stale, 1);
		} else if (r == -ENOSPC) {
			__sync_fetch_and_add(&nr_spent, 1);
			break;
		} else {
			__sync_fetch_and_add(&nr_refused, 1);
		}
		pfn = prev;
	}
}

SEC(".struct_ops.link")
struct oqueue_replacement_lru_add lfu_lru_add_ops = {
	.replace = (void *)lfu_lru_add,
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio lfu_add_ops = {
	.replace = (void *)lfu_add_head,
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio_tail lfu_add_tail_ops = {
	.replace = (void *)lfu_add_tail,
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_del_folio lfu_del_ops = {
	.replace = (void *)lfu_del,
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer lfu_accessed_obs = {
	.entry = (void *)lfu_accessed,
	.path = "fn.oqueue_replaceable_folio_mark_accessed.entry",
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lru_candidates lfu_candidates_ops = {
	.replace = (void *)lfu_candidates,
	.policy = "lfu_ghost",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy lfu_policy = {
	.name = "lfu_ghost",
};
