/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Per-CPU epochs for a policy transition's cutover (kernel/oqueue/epoch.c).
 *
 * A transition (struct oqueue_swap) routes each replaceable through its
 * switch, which calls the old policy's replacement while the transition
 * warms up and the new one's once it is active. With epochs, each CPU
 * crosses from the old side to the new on its own: at its next call
 * through any of the transition's switches once the epoch has begun (or
 * the transition is active), or when it is kicked (an IPI to CPUs that do
 * not call, idle ones included), or when it goes offline. A CPU has
 * *passed* the epoch once it has crossed and every old-side call that
 * started on it has returned; the cutover is complete when every possible
 * CPU has passed (offline ones pass when the epoch begins). Then the old
 * replacements run nowhere and never will again: calls that reached them
 * straight through the static call, before the switches went in, are not
 * counted, but oqueue_policy_warmup() waits an SRCU grace period of each
 * switched replaceable once its switch is in, before anything can cut over.
 *
 * Guarantees, per CPU X:
 *  - the new replacement is never called on X before X crosses: the crossing
 *    is a store X makes in the same switch call, before it calls it;
 *  - once X has crossed, no call on X chooses the old side (unless the
 *    transition is aborted, when every CPU goes back to the old side);
 *  - once X has passed, every old-side call that chose its side on X has
 *    returned. Old-side calls are counted on the CPU they start on and are
 *    not pinned (one may sleep, and a pinned sleeper would stall CPU
 *    hotplug): one that migrated may still run elsewhere until its own
 *    CPU passes. Once every CPU has passed, the old replacements run nowhere.
 * A CPU's flags are set only by that CPU (its calls, the kicks, its
 * hotplug teardown), or under cpus_read_lock() while it is offline; its
 * count is dropped by whichever CPU the call returns on. Each flag store
 * and each drop is followed by a full barrier and a check of the other,
 * so the last of them passes the CPU. Remote readers see a pass through a
 * fully ordered atomic and the release of @done.
 *
 * Calls where RCU is not watching never reach a switch (they get the
 * default, see __OQ_REPLACED()), so idle CPUs cross by the kick.
 */
#ifndef _LINUX_OQUEUE_EPOCH_H
#define _LINUX_OQUEUE_EPOCH_H

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/irq_work.h>
#include <linux/list.h>
#include <linux/percpu.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <asm/barrier.h>

struct oqueue_swap;

/* The measurement interface of oqueue_epoch_last_stats() is available. */
#define OQUEUE_EPOCH_STATS	1

/* How a CPU passed, for statistics. */
enum oqueue_epoch_how {
	OQUEUE_EPOCH_NATURAL,	/* crossed at its own call */
	OQUEUE_EPOCH_KICKED,	/* crossed by the kick */
	OQUEUE_EPOCH_DRAINED,	/* its last old-side call returned */
	OQUEUE_EPOCH_OFFLINE,	/* offline when the epoch began */
	OQUEUE_EPOCH_HOTPLUG,	/* went offline during the epoch */
	OQUEUE_EPOCH_NR_HOW,
};

struct oqueue_epoch_cpu {
	/* Calls on this CPU choose the new side. */
	bool		crossed;
	/* Crossed, and no old-side call started here still runs. */
	int		passed;
	/*
	 * Calls on this CPU between choosing a side and, for the old side,
	 * returning (each call counts itself before it chooses).
	 */
	atomic_t	inflight;
	/* Asked for readiness before the commit, and ready. */
	bool		prep_want;
	int		prepared;
};

struct oqueue_epoch {
	struct oqueue_epoch_cpu __percpu *cpu;
	/* Possible CPUs that have not passed. */
	atomic_t	left;
	/*
	 * Before the commit (oqueue_epoch_poll()): asked, possible CPUs not
	 * ready yet, all ready; and on the hotplug list.
	 */
	int		armed;
	atomic_t	prep_left;
	int		ready;
	/*
	 * Woken once @ready is set: the last CPU to get ready (its last
	 * old-side call returning, in any context) queues @ready_iw, which
	 * wakes the commit waiting in oqueue_epoch_wait_ready().
	 */
	wait_queue_head_t ready_wq;
	struct irq_work	ready_iw;
	bool		listed;
	/* oqueue_epoch_begin() has run: CPUs cross even while warming up. */
	int		begun;
	/* Every possible CPU has passed. */
	int		done;
	/* Kicks sent, and how CPUs passed. */
	atomic_t	kicks;
	atomic_t	how[OQUEUE_EPOCH_NR_HOW];
	bool		timed_out;
	/*
	 * ktime_get_mono_fast_ns(): cutover (CAS) or begin, every CPU
	 * passed, and oqueue_epoch_wait() seeing it.
	 */
	u64		start_ns;
	u64		all_passed_ns;
	u64		complete_ns;
	/* On the list of begun epochs, for CPU hotplug. */
	struct list_head node;
};

/* The last epoch that completed or timed out, for measurements. */
struct oqueue_epoch_stats {
	/* ktime_get_mono_fast_ns(), as in struct oqueue_epoch. */
	u64		begin_ns;
	u64		all_passed_ns;
	u64		complete_ns;
	unsigned int	cpus;
	unsigned int	natural, kicked, drained, offline, hotplug;
	unsigned int	kicks;
	unsigned int	timed_out;
};

/*
 * From a switch, with the transition's state (loaded with acquire):
 * OQUEUE_SWAP_ACTIVE if this call goes to the new side; otherwise the
 * state, and the call is an old-side call that must end with
 * __oqueue_epoch_exit(). Not needed once the epoch is done and the
 * transition is active: then every CPU is on the new side.
 */
int __oqueue_epoch_enter(struct oqueue_epoch *ep, int state, int *cpu);
void __oqueue_epoch_exit(struct oqueue_epoch *ep, int cpu);

/* Every CPU has passed; pairs with the release in the last pass. */
static __always_inline bool oqueue_epoch_done(struct oqueue_epoch *ep)
{
	return smp_load_acquire(&ep->done);
}

/* Whether the current CPU has crossed (a hint when preemptible). */
bool oqueue_epoch_crossed(struct oqueue_epoch *ep);

/* At oqueue_policy_warmup(), and when the transition is freed. */
int oqueue_epoch_init(struct oqueue_swap *s);
void oqueue_epoch_destroy(struct oqueue_swap *s);
/*
 * Process context. Begin the epoch (once; later calls do nothing): CPUs
 * cross from now on even if the transition still warms up; offline CPUs
 * pass; CPUs that have not crossed are kicked. Does not wait for anything.
 */
void oqueue_epoch_begin(struct oqueue_swap *s);
/* Kick the online CPUs that have not crossed; process context. */
void oqueue_epoch_advance(struct oqueue_swap *s);
/*
 * Begin, then advance until every CPU has passed or @deadline (jiffies)
 * has come; -ETIMEDOUT then (the old side's last calls still run). Checks
 * at least once, after the kicks, even if @deadline has passed. Process
 * context; may sleep.
 */
int oqueue_epoch_wait(struct oqueue_swap *s, unsigned long deadline);
/* Before the commit: whether every CPU is ready (see epoch.c); no crossing. */
bool oqueue_epoch_poll(struct oqueue_swap *s);
/*
 * Poll, then sleep until every CPU is ready, woken as the last one gets
 * ready, until @deadline (jiffies): 0, or -ETIMEDOUT. Polls at least once.
 * Process context.
 */
int oqueue_epoch_wait_ready(struct oqueue_swap *s, unsigned long deadline);
bool oqueue_epoch_begun(struct oqueue_swap *s);
bool oqueue_epoch_all_passed(struct oqueue_swap *s);
/* From the cutover's CAS, any context: when CPUs began crossing. */
void oqueue_epoch_cutover(struct oqueue_swap *s);
void oqueue_epoch_last_stats(struct oqueue_epoch_stats *st);

/*
 * Neither wait has a timeout of its own: the commit gives both the
 * deadline of its one budget, OQUEUE_POLICY_TIMEOUT_MS
 * (<linux/oqueue_replace.h>) from its start, readiness before the
 * decision and the cutover after it. Calls still running on the old side
 * past it are waited for by the SRCU grace periods of the transition's
 * replaceables, without a bound, after the commit has decided.
 */

#endif /* _LINUX_OQUEUE_EPOCH_H */
