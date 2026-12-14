// SPDX-License-Identifier: GPL-2.0
/*
 * MRU page reclaim as a BPF policy, "mru": evict the file folio most
 * recently added to the inactive list first. It suits a cyclic scan of a
 * file larger than the page cache, where LRU evicts each page just before
 * the scan comes back to it.
 *
 * Linux's lists stay as they are; the policy's order is an index over the
 * inactive file list in its own maps: an intrusive doubly linked list of
 * pfns, one per lruvec, kept by the hooks that add folios to the LRU and
 * remove them, all of which run under the lruvec's lru_lock. Reclaim asks
 * for candidates through lru_candidates, under the same lock, and the
 * policy proposes them from the head with bpf_oqueue_lru_isolate(), which
 * checks each pfn and says whether it took it. An entry the kernel calls
 * stale (the folio was freed, or moved behind the policy's back) is
 * dropped; whatever the proposals leave of the budget, Linux fills from
 * its tail.
 *
 * The index is ordered by access, as cache_ext's list is: a new folio goes
 * at the old end, so one that was read ahead and is not read yet is evicted
 * last, and a folio the access hook notes is moved to the head by the next
 * candidate request. Folios still being read in (not up to date, locked) are
 * refused by the kernel with -EAGAIN and the walk goes on to the next one.
 * The access hook is an observer of folio_mark_accessed(): the reachability
 * rule refuses a replacement of it, since it writes the per-CPU folio batches.
 * Linux's default still runs, setting PG_referenced and activating a folio
 * accessed twice; a folio Linux added active, by that or as a refault that
 * looks like workingset, is put on the inactive list instead, so the
 * inactive list holds the cache. An activated folio is linked at the old
 * end again, and the next candidate request moves it to the head, as the
 * access hook noted it.
 */
#include "common.bpf.h"
#include "folio_raw.bpf.h"

#define ACT_DEFAULT	0
/* lruvec_add_folio's actions (include/linux/mm_inline.h): on the inactive list. */
#define ACT_HEAD_INACTIVE	3
#define ACT_TAIL_INACTIVE	4
#define NIL		0xffffffffu

#define ENOENT		2
#define EAGAIN		11
#define EBUSY		16
#define EPERM		1
#define ERANGE		34
#define ESRCH		3
#define ENOSPC		28

/* Pfns indexed: 8 GiB of pfn space. A 4 GiB guest already has pfns past
 * 1 << 20 (its RAM above 3 GiB is remapped above the PCI hole), and page
 * cache comes first from the highest zone, so a smaller index is silently
 * inert there. Folios past the index are counted in nr_oob. */
#define PFNS		(1 << 21)
/* Entries one request looks at. */
#define SCAN_MAX	512
/* Accessed folios noted for a lruvec's list, and how many a request moves. */
#define ACC_RING	(1 << 12)
#define DRAIN_MAX	1024

struct mru_node {
	u32 prev, next;		/* toward the head, toward the tail */
	u32 linked;
	u32 pad;
	u64 owner;		/* the lruvec whose list it is on */
};

struct mru_head {
	u32 first, last;	/* most and least recently accessed */
	u64 nr;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PFNS);
	__type(key, u32);
	__type(value, struct mru_node);
} nodes SEC(".maps");

/* By lruvec, as a number. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u64);
	__type(value, struct mru_head);
} heads SEC(".maps");

/*
 * Pfns of folios accessed since a candidate request last looked. The access
 * hook holds no lock, so it cannot move an entry on the list; it only notes
 * the access here, and the next request (under lru_lock) moves each noted
 * folio to the head. Overruns lose the oldest notes.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, ACC_RING);
	__type(key, u32);
	__type(value, u32);
} acc_ring SEC(".maps");
u64 acc_head, acc_tail;

u64 nr_oob, nr_deactivated, nr_link, nr_unlink, nr_requests, nr_proposed, nr_taken, nr_stale,
    nr_refused, nr_eagain, nr_ebusy, nr_eperm, nr_erange, nr_moved, nr_spent, nr_accessed;

extern u64 bpf_oqueue_folio_pfn(struct folio *folio) __ksym;
extern s64 bpf_oqueue_lru_isolate(struct lru_candidates *c, u64 pfn) __ksym;

static bool flag(struct folio *folio, int bit)
{
	return folio->flags.f & (1UL << bit);
}

static struct mru_node *node_of(u32 pfn)
{
	return bpf_map_lookup_elem(&nodes, &pfn);
}

static struct mru_head *head_of(u64 owner, bool create)
{
	struct mru_head *h = bpf_map_lookup_elem(&heads, &owner);
	struct mru_head init = { .first = NIL, .last = NIL };

	if (h || !create)
		return h;
	bpf_map_update_elem(&heads, &owner, &init, BPF_NOEXIST);
	return bpf_map_lookup_elem(&heads, &owner);
}

static void idx_unlink(u32 pfn)
{
	struct mru_node *n = node_of(pfn), *o;
	struct mru_head *h;

	if (!n || !n->linked)
		return;
	n->linked = 0;
	h = head_of(n->owner, false);
	if (!h)
		return;
	if (n->prev == NIL)
		h->first = n->next;
	else if ((o = node_of(n->prev)))
		o->next = n->next;
	if (n->next == NIL)
		h->last = n->prev;
	else if ((o = node_of(n->next)))
		o->prev = n->prev;
	h->nr--;
	__sync_fetch_and_add(&nr_unlink, 1);
}

/* Put @pfn's entry at the head (just accessed) or the tail (new, unread). */
static void link_at(u32 pfn, u64 owner, bool at_head)
{
	struct mru_node *n, *o;
	struct mru_head *h;

	idx_unlink(pfn);
	n = node_of(pfn);
	h = head_of(owner, true);
	if (!n || !h)
		return;
	n->owner = owner;
	if (at_head) {
		n->prev = NIL;
		n->next = h->first;
		if (h->first == NIL)
			h->last = pfn;
		else if ((o = node_of(h->first)))
			o->prev = pfn;
		h->first = pfn;
	} else {
		n->next = NIL;
		n->prev = h->last;
		if (h->last == NIL)
			h->first = pfn;
		else if ((o = node_of(h->last)))
			o->next = pfn;
		h->last = pfn;
	}
	h->nr++;
	n->linked = 1;
	__sync_fetch_and_add(&nr_link, 1);
}

/* Only the page cache of regular files: block devices' (ext4's metadata
 * buffers, which are hot and cannot be freed while they are in use) are
 * left to Linux. cache_ext's policy has the same scope, by directory. */
static bool regular_file(struct folio *folio)
{
	struct address_space *m = folio->mapping;
	struct inode *host;

	/* The mapping of a file folio on the LRU is a plain pointer. */
	if (!m)
		return false;
	host = m->host;
	return host && (host->i_mode & 0170000) == 0100000;
}

/*
 * Index the folios going onto the inactive file list. A file folio Linux
 * marked active (a refault that looks like workingset) is added inactive
 * instead: the policy proposes candidates from the inactive list only, so
 * folios on the active list would never be evicted by it.
 */
static int mru_add(struct lruvec *lruvec, struct folio *folio, int inactive)
{
	u32 pfn = bpf_oqueue_folio_pfn(folio);

	if (pfn >= PFNS)
		__sync_fetch_and_add(&nr_oob, 1);
	if (flag(folio, PG_unevictable) || flag(folio, PG_swapbacked) ||
	    !regular_file(folio)) {
		idx_unlink(pfn);
		return ACT_DEFAULT;
	}
	/* New and not yet read: the old end, so it is evicted last. */
	link_at(pfn, (u64)lruvec, false);
	if (flag(folio, PG_active)) {
		__sync_fetch_and_add(&nr_deactivated, 1);
		return inactive;
	}
	return ACT_DEFAULT;
}

SEC("struct_ops/mru_add_head")
int BPF_PROG(mru_add_head, struct lruvec *lruvec, struct folio *folio)
{
	return mru_add(lruvec, folio, ACT_HEAD_INACTIVE);
}

SEC("struct_ops/mru_add_tail")
int BPF_PROG(mru_add_tail, struct lruvec *lruvec, struct folio *folio)
{
	return mru_add(lruvec, folio, ACT_TAIL_INACTIVE);
}

SEC("struct_ops/mru_del")
int BPF_PROG(mru_del, struct lruvec *lruvec, struct folio *folio)
{
	idx_unlink(bpf_oqueue_folio_pfn(folio));
	return ACT_DEFAULT;
}

/*
 * An observer of folio_mark_accessed() (a replacement may not replace it: it
 * writes the per-CPU folio batches), not under lru_lock: only note the
 * access, never move the entry.
 */
SEC("struct_ops/mru_accessed")
void BPF_PROG(mru_accessed, const struct oqueue_fn_entry *e)
{
	unsigned long fl;
	u64 pfn;

	/* The default ignores a dropbehind folio. */
	if (!raw_folio_flags(e->args[0], &fl) || (fl & (1UL << PG_dropbehind)))
		return;
	pfn = raw_folio_pfn(e->args[0]);
	if (pfn < PFNS) {
		u64 at = __sync_fetch_and_add(&acc_head, 1);
		u32 slot = at & (ACC_RING - 1);
		u32 *p = bpf_map_lookup_elem(&acc_ring, &slot);

		if (p)
			*p = pfn;
	}
	__sync_fetch_and_add(&nr_accessed, 1);
}

/* Move the folios accessed since the last request to the head of their list. */
static void drain(struct lru_candidates *c)
{
	u64 head = acc_head, tail = acc_tail, owner = (u64)c->lruvec;
	struct mru_node *n;
	int i;

	if (head - tail > ACC_RING)
		tail = head - ACC_RING;
	bpf_for(i, 0, DRAIN_MAX) {
		u32 slot = tail & (ACC_RING - 1), *p;

		if (tail >= head)
			break;
		tail++;
		p = bpf_map_lookup_elem(&acc_ring, &slot);
		if (!p)
			continue;
		n = node_of(*p);
		if (!n || !n->linked || n->owner != owner)
			continue;
		link_at(*p, owner, true);
		__sync_fetch_and_add(&nr_moved, 1);
	}
	acc_tail = tail;
}

SEC("struct_ops/mru_candidates")
void BPF_PROG(mru_candidates, struct lru_candidates *c)
{
	struct mru_head *h;
	struct mru_node *n;
	u32 pfn, next;
	s64 r;
	int i;

	if (c->lru != LRU_INACTIVE_FILE)
		return;
	h = head_of((u64)c->lruvec, false);
	if (!h)
		return;
	__sync_fetch_and_add(&nr_requests, 1);
	drain(c);
	pfn = h->first;
	bpf_for(i, 0, SCAN_MAX) {
		if (pfn == NIL)
			break;
		n = node_of(pfn);
		if (!n)
			break;
		next = n->next;
		r = bpf_oqueue_lru_isolate(c, pfn);
		__sync_fetch_and_add(&nr_proposed, 1);
		if (r > 0) {
			/* Off the LRU now; back through mru_add if kept. */
			idx_unlink(pfn);
			__sync_fetch_and_add(&nr_taken, r);
		} else if (r == -ENOENT || r == -ESRCH) {
			idx_unlink(pfn);
			__sync_fetch_and_add(&nr_stale, 1);
		} else if (r == -ENOSPC) {
			__sync_fetch_and_add(&nr_spent, 1);
			break;
		} else {
			/* Not ready (-EAGAIN: read-ahead in flight) or busy: next. */
			__sync_fetch_and_add(&nr_refused, 1);
			if (r == -EAGAIN)
				__sync_fetch_and_add(&nr_eagain, 1);
			else if (r == -EBUSY)
				__sync_fetch_and_add(&nr_ebusy, 1);
			else if (r == -EPERM)
				__sync_fetch_and_add(&nr_eperm, 1);
			else if (r == -ERANGE)
				__sync_fetch_and_add(&nr_erange, 1);
		}
		pfn = next;
	}
}

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio mru_add_ops = {
	.replace = (void *)mru_add_head,
	.policy = "mru",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_add_folio_tail mru_add_tail_ops = {
	.replace = (void *)mru_add_tail,
	.policy = "mru",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lruvec_del_folio mru_del_ops = {
	.replace = (void *)mru_del,
	.policy = "mru",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer mru_accessed_obs = {
	.entry = (void *)mru_accessed,
	.path = "fn.oqueue_replaceable_folio_mark_accessed.entry",
	.policy = "mru",
};

SEC(".struct_ops.link")
struct oqueue_replacement_lru_candidates mru_candidates_ops = {
	.replace = (void *)mru_candidates,
	.policy = "mru",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy mru_policy = {
	.name = "mru",
};
