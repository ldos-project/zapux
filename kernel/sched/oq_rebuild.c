// SPDX-License-Identifier: GPL-2.0
/*
 * The scheduler's rebuild after a policy is revoked: every task's
 * scheduling state rebuilt through the default class (the rebuild
 * function of the run-queue sets, sched_rebuild_runqueues(), which
 * zapos_recover() runs) and the per-task walk the scheduler's purge
 * functions use. See <linux/oqueue_rebuild.h>.
 *
 * Rebuilding a task is the class-change path __sched_setscheduler() takes:
 * under the task's rq lock, sched_change dequeues it (if queued) and puts
 * it back (if running), the class its policy and priority name is set, and
 * sched_change enqueues it again, with DEQUEUE_CLASS when the class
 * differs. Stop and idle tasks keep their classes. The dequeue and enqueue
 * re-insert the task in every run-queue structure its class keeps (the
 * cfs_rq timeline and rq->cfs_tasks, the rt_rq priority queue and
 * pushable list, the dl_rq tree and pushable tree, the core-sched tree),
 * keyed by its own vruntime, deadline and priority.
 */
#include <linux/oqueue_rebuild.h>
#include <linux/zapos.h>
#include <linux/sched/clock.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/pid_namespace.h>
#include "sched.h"

static bool fixed_class(struct task_struct *p)
{
	return p->sched_class == &stop_sched_class ||
	       p->sched_class == &idle_sched_class;
}

static void rebuild_task(struct task_struct *p, struct oqueue_rebuild_stats *st)
{
	unsigned int flags = DEQUEUE_SAVE | DEQUEUE_MOVE;
	const struct sched_class *next;
	struct balance_callback *head;
	struct rq_flags rf;
	struct rq *rq;
	u64 t0, hold;

	rq = task_rq_lock(p, &rf);
	t0 = local_clock();
	if (fixed_class(p)) {
		task_rq_unlock(rq, p, &rf);
		return;
	}
	next = __setscheduler_class(p->policy, p->prio);
	if (next != p->sched_class)
		flags |= DEQUEUE_CLASS;
	/*
	 * An RT task already on its priority queue keeps its place there,
	 * as __sched_setscheduler() keeps it for an unchanged priority: the
	 * FIFO order of equal priorities is POSIX-visible and not derivable.
	 * One that is queued but off its list is put back at the tail.
	 */
	else if (p->sched_class == &rt_sched_class && p->rt.on_list)
		flags &= ~DEQUEUE_MOVE;
	scoped_guard (sched_change, p, flags)
		p->sched_class = next;
	preempt_disable();
	head = splice_balance_callbacks(rq);
	hold = local_clock() - t0;
	task_rq_unlock(rq, p, &rf);
	balance_callbacks(rq, head);
	preempt_enable();

	st->objs++;
	st->holds++;
	st->max_hold_ns = max(st->max_hold_ns, hold);
}

/*
 * Every task, @batch per RCU read section, resuming at the next pid, as
 * /proc's readdir does; tasks forked behind the cursor are new and start
 * from the defaults. Process context; sleeps between batches.
 */
void sched_each_task(unsigned long batch,
		     void (*fn)(struct task_struct *p, void *data), void *data)
{
	int nr = 1;

	for (;;) {
		unsigned long i;
		bool done = false;

		rcu_read_lock();
		for (i = 0; i < batch; i++) {
			struct pid *pid = find_ge_pid(nr, &init_pid_ns);
			struct task_struct *p;

			if (!pid) {
				done = true;
				break;
			}
			nr = pid_nr(pid) + 1;
			p = pid_task(pid, PIDTYPE_PID);
			if (p)
				fn(p, data);
		}
		rcu_read_unlock();
		if (done)
			break;
		cond_resched();
	}
}

static void rebuild_one(struct task_struct *p, void *data)
{
	rebuild_task(p, data);
}

/*
 * The rebuild function of the scheduler's run-queue sets (ZAPOS_RECONSTRUCTIBLE
 * in fair.c, rt.c, deadline.c, core.c): every task re-inserted through the
 * default class, 64 per RCU read section. Also their resort: the trees and
 * plists sort on insert, by each task's own key.
 */
void sched_rebuild_runqueues(void)
{
	struct oqueue_rebuild_stats st = { };

	sched_each_task(64, rebuild_one, &st);
}
