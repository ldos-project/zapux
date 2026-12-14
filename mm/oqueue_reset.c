// SPDX-License-Identifier: GPL-2.0
/*
 * The memory steps of the rebuild after a forced detach
 * (CONFIG_OQUEUE_REBUILD; see <linux/oqueue_rebuild.h>): the LRU lists,
 * rebuilt in batches from the folios' own flags through the default
 * bodies of lruvec_del_folio and lruvec_add_folio, and every open file's
 * readahead state. They are the recovery functions of the ZAPOS sets
 * mm_lru (reconstructible, mm/swap.c) and mm_file_ra (a cache, below),
 * which zapos_recover() calls after a revocation.
 */

#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/mm_inline.h>
#include <linux/mmzone.h>
#include <linux/oqueue_replaceables.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_rebuild.h>
#include <linux/zapos.h>
#include <linux/sched/clock.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>

static void hold_done(struct oqueue_rebuild_stats *st, u64 t0)
{
	u64 hold = local_clock() - t0;

	st->holds++;
	st->max_hold_ns = max(st->max_hold_ns, hold);
}

/* ---- LRU ---- */

/*
 * Where the rebuild of one list is: the first folio it rotated, with a
 * reference (each rotated folio goes to the head, so the list is done
 * once that one is back at the tail), and a bound on the pages it rotates
 * in case that folio leaves the list for good.
 */
struct rotate_state {
	struct folio *first;
	/* A first folio that left the list, to put without lru_lock. */
	struct folio *put;
	unsigned long left;
	bool done;
};

/*
 * Up to @batch folios from the tails of @lruvec's lists to their heads,
 * through the defaults, until every folio a list held is rotated once (a
 * folio on the wrong list goes to the one its flags name). Folios added
 * to a head meanwhile are new, added by the default, and not rotated.
 * Under lru_lock.
 */
static unsigned long rotate_locked(struct lruvec *lruvec,
				   struct rotate_state *rs, unsigned long batch,
				   struct oqueue_rebuild_stats *st)
{
	unsigned long done = 0;
	enum lru_list lru;

	for_each_evictable_lru(lru) {
		struct list_head *head = &lruvec->lists[lru];
		struct rotate_state *r = &rs[lru];

		/*
		 * The first folio rotated left this list since (isolated,
		 * moved): the next one rotated stands in for it.
		 */
		if (r->first && (!folio_test_lru(r->first) ||
				 folio_lru_list(r->first) != lru ||
				 folio_lruvec(r->first) != lruvec)) {
			r->put = r->first;
			r->first = NULL;
		}
		while (!r->done && done < batch) {
			struct folio *folio;
			long nr;

			if (list_empty(head) || !r->left) {
				r->done = true;
				break;
			}
			folio = list_last_entry(head, struct folio, lru);
			if (folio == r->first) {
				r->done = true;
				break;
			}
			nr = folio_nr_pages(folio);
			__oqueue_replaceable_body_lruvec_del_folio(lruvec, folio);
			__oqueue_replaceable_body_lruvec_add_folio(lruvec, folio);
			/*
			 * On this list again, unless its flags name another.
			 * A folio on a list may be on its way to being freed
			 * (refcount 0, waiting for this lock to leave the
			 * list): only a reference that can still be had.
			 */
			if (!r->first && folio_lru_list(folio) == lru &&
			    folio_test_lru(folio) && folio_try_get(folio))
				r->first = folio;
			r->left -= min_t(unsigned long, r->left, nr);
			st->objs++;
			st->pages += nr;
			done++;
		}
	}
	return done;
}
ZAPOS_WRITES(mm_lru, rotate_locked);

static void rebuild_lruvec(struct lruvec *lruvec, unsigned long batch,
			   struct oqueue_rebuild_stats *st)
{
	struct rotate_state rs[NR_LRU_LISTS] = { };
	enum lru_list lru;

	spin_lock_irq(&lruvec->lru_lock);
	for_each_evictable_lru(lru) {
		long n = lruvec_page_state(lruvec, NR_LRU_BASE + lru);

		/* Twice the pages it holds, and a batch, at most. */
		rs[lru].left = 2 * max(n, 0L) + batch;
	}
	spin_unlock_irq(&lruvec->lru_lock);
	for (;;) {
		unsigned long n;
		u64 t0;

		spin_lock_irq(&lruvec->lru_lock);
		t0 = local_clock();
		n = rotate_locked(lruvec, rs, batch, st);
		hold_done(st, t0);
		spin_unlock_irq(&lruvec->lru_lock);
		/* Not under lru_lock, which freeing an LRU folio takes. */
		for_each_evictable_lru(lru) {
			if (rs[lru].put)
				folio_put(rs[lru].put);
			rs[lru].put = NULL;
		}
		if (!n)
			break;
		cond_resched();
	}
	for_each_evictable_lru(lru)
		if (rs[lru].first)
			folio_put(rs[lru].first);
}

/*
 * Every lruvec's evictable folios, @batch per hold of its lru_lock, from the
 * tails of its lists to their heads through the default lruvec_del_folio
 * and lruvec_add_folio bodies, onto the list their flags name, for as many
 * pages as each list held at the start. Process context; sleeps between
 * batches.
 */
static void oqueue_rebuild_lru(unsigned long batch,
			       struct oqueue_rebuild_stats *st)
{
	u64 start = local_clock();
	int nid;

	for_each_online_node(nid) {
		struct mem_cgroup *memcg = mem_cgroup_iter(NULL, NULL, NULL);

		do {
			rebuild_lruvec(mem_cgroup_lruvec(memcg, NODE_DATA(nid)),
				       batch, st);
			cond_resched();
		} while ((memcg = mem_cgroup_iter(NULL, memcg, NULL)));
	}
	st->total_ns = local_clock() - start;
}

unsigned int oqueue_rebuild_batch = 256;
struct oqueue_rebuild_last oqueue_rebuild_last;

static struct oqueue_replaceable *scan_list;

static int find_scan_list(struct oqueue_replaceable *c, void *data)
{
	if (strcmp(c->name, "lruvec_scan_list"))
		return 0;
	scan_list = c;
	return 1;
}

/* Whether the lists of some lruvec are a policy's, not the lruvec's. */
static bool lru_owned(void)
{
	if (!scan_list)
		oqueue_for_each_replaceable(find_scan_list, NULL);
	return scan_list && oqueue_is_replaced(scan_list);
}

/*
 * The rebuild (and resort) of mm_lru: every lruvec's lists from its
 * folios' flags, oqueue_rebuild_batch folios per hold of its lru_lock.
 * Not while an active policy owns the lists (a replacement of
 * lruvec_scan_list: its folios are on its own lists, which the rebuild
 * cannot see; detaching it rebuilds them) nor under MGLRU (mm_lru_gen's).
 */
void mm_lru_rebuild(void)
{
	struct oqueue_rebuild_last *l = &oqueue_rebuild_last;

	memset(&l->lru_st, 0, sizeof(l->lru_st));
	if (lru_gen_enabled()) {
		l->lru = "mglru";
	} else if (lru_owned()) {
		l->lru = "owned";
	} else {
		l->lru = "rebuilt";
		oqueue_rebuild_lru(READ_ONCE(oqueue_rebuild_batch),
				   &l->lru_st);
	}
}

/* ---- Readahead state ---- */

static void ra_reset(struct file_ra_state *ra)
{
	ra->start = 0;
	ra->size = 0;
	ra->async_size = 0;
	ra->order = 0;
	ra->mmap_miss = 0;
	ra->prev_pos = -1;
}

static int ra_reset_fd(const void *data, struct file *file, unsigned int fd)
{
	struct oqueue_rebuild_stats *st = (void *)data;

	ra_reset(&file->f_ra);
	st->objs++;
	return 0;
}

/* Every task's file table once (threads sharing their leader's skipped). */
static void oqueue_rebuild_ra(struct oqueue_rebuild_stats *st)
{
	struct task_struct *g, *p;
	u64 start = local_clock(), t0;

	rcu_read_lock();
	for_each_process_thread(g, p) {
		task_lock(p);
		if (p->files && (p == g || p->files != g->files)) {
			t0 = local_clock();
			iterate_fd(p->files, 0, ra_reset_fd, st);
			hold_done(st, t0);
		}
		task_unlock(p);
	}
	rcu_read_unlock();
	st->total_ns = local_clock() - start;
}

/*
 * The purge of mm_file_ra: every open file's readahead state back to
 * that of a file just opened. Losing it costs a ramp-up of the window
 * only; a policy may have sized or placed it.
 */
void mm_file_ra_purge(void)
{
	memset(&oqueue_rebuild_last.ra_st, 0,
	       sizeof(oqueue_rebuild_last.ra_st));
	oqueue_rebuild_ra(&oqueue_rebuild_last.ra_st);
}
ZAPOS_CACHE(mm_file_ra, struct file, f_ra, ZAPOS_ORDER_FREE, mm_file_ra_purge);
ZAPOS_WRITES(mm_file_ra, ra_reset);
