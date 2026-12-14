// SPDX-License-Identifier: GPL-2.0
/*
 * Scheduler-aware readahead, as the replacement of the ra_window replaceable
 * (<linux/oqueue_replaceables.h>).
 *
 * Linux ramps a sequential reader's readahead window up to the maximum
 * whatever the reader's pace. Pages read ahead wait in the page cache until
 * the reader gets to them; the slower the reader, the longer they wait, and
 * under memory pressure the more of them are evicted unread and read again.
 * This policy sizes the window from how the reader is scheduled:
 *
 *  - an inline observer on the sched_switch defined OQueue counts each
 *    task's scheduling cycles (switch-outs) and keeps the mean time from
 *    one of its switch-ins to the next;
 *  - an inline observer on block_rq_complete keeps the mean read latency;
 *  - at each readahead decision, the reader's pace is pages per cycle: how
 *    far its reads advanced since its last decision, over the cycles since.
 *    The window is pages per cycle times the cycles a read takes to
 *    complete plus margin_cycles, at least min_pages, and never more than
 *    Linux proposed. A reader that was not switched out since its last
 *    decision keeps Linux's window.
 *
 * So a reader that sleeps between small reads gets a window just big
 * enough to hide the disk's latency, while one that keeps the CPU, or reads
 * in long bursts between sleeps, keeps Linux's window.
 *
 * mode=0 attaches everything but returns Linux's window, to measure the
 * cost of observing and replacing; mode=1 applies the policy.
 */

#include <linux/blk_types.h>
#include <linux/hash.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/oqueue.h>
#include <linux/oqueue_replaceables.h>
#include <linux/oqueue_events.h>
#include <linux/pagemap.h>
#include <linux/sched.h>

static int mode = 1;
module_param(mode, int, 0644);
MODULE_PARM_DESC(mode, "0: Linux's window (observe only), 1: scheduler-aware");

static unsigned long min_pages = 4;
module_param(min_pages, ulong, 0644);
MODULE_PARM_DESC(min_pages, "Smallest window the policy picks");

static unsigned long margin_cycles = 1;
module_param(margin_cycles, ulong, 0644);
MODULE_PARM_DESC(margin_cycles, "Cycles of reading to cover beyond the read latency");

static unsigned long nr_decisions;
module_param(nr_decisions, ulong, 0444);
MODULE_PARM_DESC(nr_decisions, "Readahead decisions seen");

static unsigned long nr_resized;
module_param(nr_resized, ulong, 0444);
MODULE_PARM_DESC(nr_resized, "Decisions where the policy changed Linux's window");

static u64 read_lat_ns;
module_param(read_lat_ns, ullong, 0444);
MODULE_PARM_DESC(read_lat_ns, "Mean latency of block reads");

/*
 * Per-task state, in a table indexed by a hash of the PID. Inline observers
 * cannot allocate or lock, so a collision just hands the slot to the newer
 * task, and observers on different CPUs may race on a slot: both only make
 * the estimates noisier.
 */
#define PF_TASK_BITS	12

struct pf_task {
	/* Written by the sched_switch observer. */
	pid_t		pid;
	u64		last_in_ns;
	/* Mean time from one switch-in to the next, EWMA with weight 1/8. */
	u64		cycle_ns;
	/* Switch-outs since the slot was claimed. */
	unsigned long	cycles;

	/* Written by the task itself, in pf_ra_window(). */
	const struct address_space *mapping;
	pgoff_t		last_index;
	unsigned long	last_cycles;
	/* Pages per cycle, times 16, EWMA with weight 1/4. */
	unsigned long	ppc16;
};

static struct pf_task tasks[1 << PF_TASK_BITS];

static struct pf_task *pf_task(pid_t pid)
{
	return &tasks[hash_32(pid, PF_TASK_BITS)];
}

static void on_sched_switch(const void *elem, void *data)
{
	const struct oqueue_fn_entry *e = elem;
	struct oqueue_args_sched_switch a;
	struct pf_task *t;
	u64 d;

	oqueue_decode_sched_switch(e, &a);
	if (a.prev_pid) {
		t = pf_task(a.prev_pid);
		if (READ_ONCE(t->pid) != a.prev_pid) {
			WRITE_ONCE(t->last_in_ns, 0);
			WRITE_ONCE(t->cycle_ns, 0);
			WRITE_ONCE(t->mapping, NULL);
			WRITE_ONCE(t->pid, a.prev_pid);
		}
		WRITE_ONCE(t->cycles, t->cycles + 1);
	}
	if (a.next_pid) {
		t = pf_task(a.next_pid);
		if (READ_ONCE(t->pid) != a.next_pid)
			return;
		if (t->last_in_ns && e->ts > t->last_in_ns) {
			d = e->ts - t->last_in_ns;
			WRITE_ONCE(t->cycle_ns, t->cycle_ns ?
				   t->cycle_ns - (t->cycle_ns >> 3) + (d >> 3) : d);
		}
		WRITE_ONCE(t->last_in_ns, e->ts);
	}
}

static void on_block_complete(const void *elem, void *data)
{
	struct oqueue_args_block_rq_complete a;
	u64 lat = READ_ONCE(read_lat_ns);

	oqueue_decode_block_rq_complete(elem, &a);
	if (a.op != REQ_OP_READ || a.error)
		return;
	WRITE_ONCE(read_lat_ns, lat ? lat - (lat >> 3) + (a.latency_ns >> 3) :
				      a.latency_ns);
}

static unsigned long pf_ra_window(struct readahead_control *ractl,
				  unsigned long req_count,
				  unsigned long proposed,
				  unsigned long max_pages, bool async)
{
	struct pf_task *t = pf_task(current->pid);
	pgoff_t index = readahead_index(ractl);
	unsigned long cycles, ppc16, want;
	u64 cycle_ns, lat;

	nr_decisions++;
	if (READ_ONCE(t->pid) != current->pid)
		return proposed;
	cycles = READ_ONCE(t->cycles);
	if (READ_ONCE(t->mapping) != ractl->mapping) {
		WRITE_ONCE(t->mapping, ractl->mapping);
		t->last_index = index;
		t->last_cycles = cycles;
		t->ppc16 = 0;
		return proposed;
	}
	/* Not switched out since the last decision: no pace to go by. */
	if (cycles == t->last_cycles)
		return proposed;
	if (index > t->last_index) {
		ppc16 = (index - t->last_index) * 16 / (cycles - t->last_cycles);
		t->ppc16 = t->ppc16 ? t->ppc16 - (t->ppc16 >> 2) + (ppc16 >> 2) :
				      ppc16;
	}
	t->last_index = index;
	t->last_cycles = cycles;

	cycle_ns = READ_ONCE(t->cycle_ns);
	lat = READ_ONCE(read_lat_ns);
	if (!mode || !t->ppc16 || !cycle_ns || !lat)
		return proposed;
	/* The cycles until a read issued now completes, plus the margin. */
	want = 1 + div64_u64(lat + cycle_ns - 1, cycle_ns) + margin_cycles;
	want = DIV_ROUND_UP(t->ppc16 * want, 16);
	want = max3(want, min_pages, req_count);
	want = min(want, proposed);
	if (want != proposed)
		nr_resized++;
	return want;
}

static struct oqueue_callback_observer *switch_observer, *block_observer;

/*
 * Attach @fn as an inline observer of @q, which reads timestamps, consuming
 * the reference on @q.
 */
static struct oqueue_callback_observer *attach_inline(struct oqueue *q,
						      oqueue_observer_fn fn)
{
	struct oqueue_callback_observer *io;

	if (IS_ERR(q))
		return ERR_CAST(q);
	io = oqueue_attach_observer(q, OQUEUE_OBSERVER_INLINE |
				    OQUEUE_OBSERVER_TIMESTAMPS, fn, NULL);
	oqueue_put(q);
	return io;
}

static int __init oqueue_prefetch_init(void)
{
	int err;

	switch_observer = attach_inline(OQUEUE_FIND(sched_switch),
					on_sched_switch);
	if (IS_ERR(switch_observer))
		return PTR_ERR(switch_observer);
	block_observer = attach_inline(OQUEUE_FIND(block_rq_complete),
				       on_block_complete);
	if (IS_ERR(block_observer)) {
		err = PTR_ERR(block_observer);
		goto err_switch;
	}
	err = oqueue_attach_replacement(ra_window, pf_ra_window);
	if (err)
		goto err_block;
	return 0;

err_block:
	oqueue_detach_observer(block_observer, NULL);
err_switch:
	oqueue_detach_observer(switch_observer, NULL);
	return err;
}

static void __exit oqueue_prefetch_exit(void)
{
	oqueue_detach_replacement(ra_window, pf_ra_window);
	oqueue_detach_observer(block_observer, NULL);
	oqueue_detach_observer(switch_observer, NULL);
}

module_init(oqueue_prefetch_init);
module_exit(oqueue_prefetch_exit);
MODULE_DESCRIPTION("Scheduler-aware readahead through OQueues");
MODULE_LICENSE("GPL");
