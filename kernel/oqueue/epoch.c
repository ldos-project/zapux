// SPDX-License-Identifier: GPL-2.0
/*
 * Per-CPU epochs for policy transitions; see <linux/oqueue_epoch.h>.
 *
 * Each CPU's flags (struct oqueue_epoch_cpu) are set only on that CPU: by
 * switch calls, which choose their side with preemption off; by the kick
 * IPIs; and by the CPU's hotplug teardown. Its in-flight count is raised
 * by a call on it and dropped where an old-side call returns, which may be
 * another CPU (old-side calls are not pinned). Every flag store and every
 * drop is followed by a full barrier and a check of the other:
 *
 *   call:   if (crossed) new side; else { inflight++; if (crossed ||
 *           cutting over) { crossed = 1; inflight--; maybe pass; new side }
 *           else old side, then inflight--; maybe pass }
 *   kick:   crossed = 1; maybe pass
 *   "maybe pass": if (crossed && !inflight) pass
 *
 * A call counts itself before it reads @crossed, so whatever crosses the
 * CPU in between sees it in @inflight and does not pass the CPU; the call
 * then sees @crossed and goes to the new side. A CPU therefore passes only
 * once no old-side call that started on it is running, and none can
 * start. The pass is a fully ordered xchg() and atomic_dec_and_test(), so
 * everything the CPU did before it (the old replacement's last accesses
 * included) is visible to whoever sees @left reach zero or acquires
 * @done.
 */

#include <linux/cpu.h>
#include <linux/cpuhotplug.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_epoch.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/timekeeping.h>
#include <linux/zapos.h>

/* Begun epochs, for hotplug; and the last one's statistics. */
static DEFINE_MUTEX(epoch_lock);
static LIST_HEAD(epochs);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_epochs, epochs, ZAPOS_ORDER_FREE);
static struct oqueue_epoch_stats last_stats;

static void pass(struct oqueue_epoch *ep, struct oqueue_epoch_cpu *pc,
		 enum oqueue_epoch_how how)
{
	/* Exactly once per CPU, whichever context gets here first. */
	if (xchg(&pc->passed, 1))
		return;
	atomic_inc(&ep->how[how]);
	if (atomic_dec_and_test(&ep->left)) {
		ep->all_passed_ns = ktime_get_mono_fast_ns();
		/* Pairs with the acquires in oqueue_epoch_done() and below. */
		smp_store_release(&ep->done, 1);
	}
}

/*
 * Pass @pc's CPU if it crossed and no call it counted is in flight. Run
 * after storing @crossed (on the CPU) or after dropping @inflight (by an
 * old-side call, possibly on another CPU it migrated to): the full
 * barrier on each side makes at least one of them see both.
 */
static __always_inline void maybe_pass(struct oqueue_epoch *ep,
				       struct oqueue_epoch_cpu *pc,
				       enum oqueue_epoch_how how)
{
	smp_mb();
	if (READ_ONCE(pc->crossed) && !atomic_read(&pc->inflight))
		pass(ep, pc, how);
}

/*
 * Readiness for a commit (oqueue_epoch_poll(), before the transition's
 * state is set): a CPU is ready once, after it was asked, no old-side call
 * counted on it was in flight. Nothing crosses to the new side for this.
 * The last CPU to get ready wakes the commit through an irq_work, since
 * it may get there from any context (an old-side call returning).
 */
static void prep(struct oqueue_epoch *ep, struct oqueue_epoch_cpu *pc)
{
	if (xchg(&pc->prepared, 1))
		return;
	if (atomic_dec_and_test(&ep->prep_left)) {
		smp_store_release(&ep->ready, 1);
		irq_work_queue(&ep->ready_iw);
	}
}

static void ready_wake(struct irq_work *iw)
{
	struct oqueue_epoch *ep = container_of(iw, struct oqueue_epoch,
					       ready_iw);

	wake_up_all(&ep->ready_wq);
}

/* As maybe_pass(), for readiness. */
static __always_inline void maybe_prep(struct oqueue_epoch *ep,
				       struct oqueue_epoch_cpu *pc)
{
	smp_mb();
	if (READ_ONCE(pc->prep_want) && !READ_ONCE(pc->prepared) &&
	    !atomic_read(&pc->inflight))
		prep(ep, pc);
}

int notrace __oqueue_epoch_enter(struct oqueue_epoch *ep, int state, int *cpu)
{
	struct oqueue_epoch_cpu *pc;

	/*
	 * Choose with preemption off, so the count, the check and the
	 * crossing are this CPU's. An old-side call is then not pinned: it
	 * may sleep and migrate (a pinned sleeper would hold up CPU hotplug,
	 * which waits for it while its wakeup cannot run), and drops the
	 * count of the CPU it started on when it returns.
	 */
	preempt_disable_notrace();
	*cpu = smp_processor_id();
	pc = this_cpu_ptr(ep->cpu);
	/* An aborted transition goes back to the old side everywhere. */
	if (state != OQUEUE_SWAP_ABORTED && READ_ONCE(pc->crossed)) {
		/* Crossed for good: nothing to count. */
		preempt_enable_notrace();
		return OQUEUE_SWAP_ACTIVE;
	}
	/* Count this call before choosing a side (see the comment above). */
	atomic_inc(&pc->inflight);
	smp_mb__after_atomic();
	if (state != OQUEUE_SWAP_ABORTED &&
	    (READ_ONCE(pc->crossed) || state == OQUEUE_SWAP_ACTIVE ||
	     smp_load_acquire(&ep->begun))) {
		/* The crossing: before this CPU's first call to the new side. */
		WRITE_ONCE(pc->crossed, true);
		atomic_dec(&pc->inflight);
		if (!READ_ONCE(pc->passed))
			maybe_pass(ep, pc, OQUEUE_EPOCH_NATURAL);
		maybe_prep(ep, pc);
		preempt_enable_notrace();
		return OQUEUE_SWAP_ACTIVE;
	}
	/* Old side: counted on this CPU until __oqueue_epoch_exit(). */
	preempt_enable_notrace();
	return state;
}
EXPORT_SYMBOL_GPL(__oqueue_epoch_enter);

/* An old-side call that started on @cpu returned (on any CPU). */
void notrace __oqueue_epoch_exit(struct oqueue_epoch *ep, int cpu)
{
	struct oqueue_epoch_cpu *pc = per_cpu_ptr(ep->cpu, cpu);

	/* Fully ordered: the old replacement's accesses come first. */
	atomic_dec_return(&pc->inflight);
	maybe_pass(ep, pc, OQUEUE_EPOCH_DRAINED);
	maybe_prep(ep, pc);
}
EXPORT_SYMBOL_GPL(__oqueue_epoch_exit);

int oqueue_epoch_init(struct oqueue_swap *s)
{
	struct oqueue_epoch *ep;

	ep = kzalloc(sizeof(*ep), GFP_KERNEL);
	if (!ep)
		return -ENOMEM;
	ep->cpu = alloc_percpu(struct oqueue_epoch_cpu);
	if (!ep->cpu) {
		kfree(ep);
		return -ENOMEM;
	}
	atomic_set(&ep->left, num_possible_cpus());
	atomic_set(&ep->prep_left, num_possible_cpus());
	INIT_LIST_HEAD(&ep->node);
	init_waitqueue_head(&ep->ready_wq);
	init_irq_work(&ep->ready_iw, ready_wake);
	s->ep = ep;
	return 0;
}

void oqueue_epoch_destroy(struct oqueue_swap *s)
{
	struct oqueue_epoch *ep = s->ep;

	if (!ep)
		return;
	mutex_lock(&epoch_lock);
	list_del(&ep->node);
	mutex_unlock(&epoch_lock);
	/* The wakeup may still be pending on another CPU. */
	irq_work_sync(&ep->ready_iw);
	free_percpu(ep->cpu);
	kfree(ep);
	s->ep = NULL;
}
ZAPOS_WRITES(oqueue_epochs, oqueue_epoch_destroy);

void oqueue_epoch_cutover(struct oqueue_swap *s)
{
	/* The first of the CAS and begin(); NMI-safe clock. */
	cmpxchg64(&s->ep->start_ns, 0, ktime_get_mono_fast_ns());
}

static bool not_crossed(int cpu, void *info)
{
	struct oqueue_epoch *ep = info;

	return !READ_ONCE(per_cpu_ptr(ep->cpu, cpu)->crossed);
}

/* IPI: cross this CPU, idle or not calling, at an interrupt boundary. */
static void kick(void *info)
{
	struct oqueue_epoch *ep = info;
	struct oqueue_epoch_cpu *pc = this_cpu_ptr(ep->cpu);

	if (READ_ONCE(pc->crossed))
		return;
	WRITE_ONCE(pc->crossed, true);
	maybe_pass(ep, pc, OQUEUE_EPOCH_KICKED);
}

static void kick_locked(struct oqueue_epoch *ep)
{
	lockdep_assert_cpus_held();
	atomic_inc(&ep->kicks);
	/* Waits for the handlers: @ep outlives them. */
	on_each_cpu_cond_mask(not_crossed, kick, ep, true, cpu_online_mask);
}

static bool not_prepared(int cpu, void *info)
{
	struct oqueue_epoch *ep = info;

	return !READ_ONCE(per_cpu_ptr(ep->cpu, cpu)->prepared);
}

/* IPI: ask this CPU for readiness; it is ready now unless a call runs. */
static void prep_kick(void *info)
{
	struct oqueue_epoch *ep = info;
	struct oqueue_epoch_cpu *pc = this_cpu_ptr(ep->cpu);

	WRITE_ONCE(pc->prep_want, true);
	maybe_prep(ep, pc);
}

/* On the hotplug list, once; cpus_read_lock() held. */
static void list_epoch(struct oqueue_epoch *ep)
{
	mutex_lock(&epoch_lock);
	if (!ep->listed) {
		list_add(&ep->node, &epochs);
		ep->listed = true;
	}
	mutex_unlock(&epoch_lock);
}
ZAPOS_WRITES(oqueue_epochs, list_epoch);

void oqueue_epoch_begin(struct oqueue_swap *s)
{
	struct oqueue_epoch *ep = s->ep;
	int cpu;

	might_sleep();
	if (READ_ONCE(ep->begun))
		return;
	oqueue_epoch_cutover(s);
	cpus_read_lock();
	list_epoch(ep);
	/*
	 * Offline CPUs make no calls, and stay offline until we unlock;
	 * crossed, they call the new side once they come up.
	 */
	for_each_possible_cpu(cpu) {
		struct oqueue_epoch_cpu *pc = per_cpu_ptr(ep->cpu, cpu);

		if (cpu_online(cpu))
			continue;
		WRITE_ONCE(pc->crossed, true);
		pass(ep, pc, OQUEUE_EPOCH_OFFLINE);
	}
	/* Orders the crossings of the passes above; pairs with enter. */
	smp_store_release(&ep->begun, 1);
	kick_locked(ep);
	cpus_read_unlock();
}
EXPORT_SYMBOL_GPL(oqueue_epoch_begin);

void oqueue_epoch_advance(struct oqueue_swap *s)
{
	cpus_read_lock();
	kick_locked(s->ep);
	cpus_read_unlock();
}
EXPORT_SYMBOL_GPL(oqueue_epoch_advance);

/*
 * Every CPU has passed, and the calls that reached the old replacements
 * before the switches went in have returned. Process context.
 */
bool oqueue_epoch_all_passed(struct oqueue_swap *s)
{
	struct oqueue_epoch *ep = s->ep;

	return smp_load_acquire(&ep->done);
}
EXPORT_SYMBOL_GPL(oqueue_epoch_all_passed);

bool oqueue_epoch_begun(struct oqueue_swap *s)
{
	return smp_load_acquire(&s->ep->begun);
}
EXPORT_SYMBOL_GPL(oqueue_epoch_begun);

bool notrace oqueue_epoch_crossed(struct oqueue_epoch *ep)
{
	return READ_ONCE(raw_cpu_ptr(ep->cpu)->crossed);
}

/*
 * Before the commit: ask every CPU for readiness (once; later calls ask
 * again the CPUs not ready yet) and say whether all are. Offline CPUs are
 * ready. No CPU crosses: the old policy keeps deciding until the commit's
 * store, and an abort leaves it so. Process context.
 */
bool oqueue_epoch_poll(struct oqueue_swap *s)
{
	struct oqueue_epoch *ep = s->ep;
	int cpu;

	cpus_read_lock();
	if (!READ_ONCE(ep->armed)) {
		list_epoch(ep);
		for_each_possible_cpu(cpu)
			if (!cpu_online(cpu))
				prep(ep, per_cpu_ptr(ep->cpu, cpu));
		/* Seen by the hotplug teardown, under epoch_lock's order. */
		smp_store_release(&ep->armed, 1);
	}
	if (!smp_load_acquire(&ep->ready))
		on_each_cpu_cond_mask(not_prepared, prep_kick, ep, true,
				      cpu_online_mask);
	cpus_read_unlock();
	return smp_load_acquire(&ep->ready);
}
EXPORT_SYMBOL_GPL(oqueue_epoch_poll);

/*
 * CPUs asked by the poll get ready on their own, the last waking us; one
 * that came online since was not asked, so poll again now and then.
 */
#define EPOCH_REPOLL_MS	10

int oqueue_epoch_wait_ready(struct oqueue_swap *s, unsigned long deadline)
{
	struct oqueue_epoch *ep = s->ep;
	long left;

	might_sleep();
	while (!oqueue_epoch_poll(s)) {
		left = (long)(deadline - jiffies);
		if (left <= 0)
			return -ETIMEDOUT;
		wait_event_timeout(ep->ready_wq,
				   smp_load_acquire(&ep->ready),
				   min_t(long, left,
					 msecs_to_jiffies(EPOCH_REPOLL_MS)));
	}
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_epoch_wait_ready);

static void record(struct oqueue_epoch *ep)
{
	mutex_lock(&epoch_lock);
	last_stats = (struct oqueue_epoch_stats) {
		.begin_ns	= ep->start_ns,
		.all_passed_ns	= ep->all_passed_ns,
		.complete_ns	= ep->complete_ns,
		.cpus		= num_possible_cpus(),
		.natural	= atomic_read(&ep->how[OQUEUE_EPOCH_NATURAL]),
		.kicked		= atomic_read(&ep->how[OQUEUE_EPOCH_KICKED]),
		.drained	= atomic_read(&ep->how[OQUEUE_EPOCH_DRAINED]),
		.offline	= atomic_read(&ep->how[OQUEUE_EPOCH_OFFLINE]),
		.hotplug	= atomic_read(&ep->how[OQUEUE_EPOCH_HOTPLUG]),
		.kicks		= atomic_read(&ep->kicks),
		.timed_out	= ep->timed_out,
	};
	mutex_unlock(&epoch_lock);
}

int oqueue_epoch_wait(struct oqueue_swap *s, unsigned long deadline)
{
	struct oqueue_epoch *ep = s->ep;
	int err = 0;

	oqueue_epoch_begin(s);
	/*
	 * Every online CPU has crossed by now (kicked if need be); what is
	 * left is old-side calls that still run, which pass their CPU as
	 * they return, and the grace periods for the calls from before the
	 * switches. Kick again in case a CPU came online uncrossed.
	 */
	while (!oqueue_epoch_all_passed(s)) {
		if (time_after(jiffies, deadline)) {
			ep->timed_out = true;
			err = -ETIMEDOUT;
			break;
		}
		if (smp_load_acquire(&ep->done)) {
			usleep_range(100, 200);
		} else {
			usleep_range(20, 50);
			oqueue_epoch_advance(s);
		}
	}
	if (!err)
		ep->complete_ns = ktime_get_mono_fast_ns();
	record(ep);
	return err;
}
EXPORT_SYMBOL_GPL(oqueue_epoch_wait);

void oqueue_epoch_last_stats(struct oqueue_epoch_stats *st)
{
	mutex_lock(&epoch_lock);
	*st = last_stats;
	mutex_unlock(&epoch_lock);
}
EXPORT_SYMBOL_GPL(oqueue_epoch_last_stats);

/*
 * On the CPU going down, from its hotplug thread (task context, bound to
 * it): ready it, and cross it once the commit is stored. Old-side calls
 * still counted on it have been or will be migrated away; the last one to
 * return passes it.
 */
static int epoch_cpu_down(unsigned int cpu)
{
	struct oqueue_epoch *ep;

	mutex_lock(&epoch_lock);
	list_for_each_entry(ep, &epochs, node) {
		struct oqueue_epoch_cpu *pc = per_cpu_ptr(ep->cpu, cpu);

		/* Before the commit, it only gets ready: nothing crosses. */
		WRITE_ONCE(pc->prep_want, true);
		maybe_prep(ep, pc);
		if (!READ_ONCE(ep->begun) || READ_ONCE(pc->passed))
			continue;
		WRITE_ONCE(pc->crossed, true);
		maybe_pass(ep, pc, OQUEUE_EPOCH_HOTPLUG);
	}
	mutex_unlock(&epoch_lock);
	return 0;
}

static int __init oqueue_epoch_hotplug_init(void)
{
	int ret;

	ret = cpuhp_setup_state_nocalls(CPUHP_AP_ONLINE_DYN, "oqueue/epoch:online",
					NULL, epoch_cpu_down);
	return ret < 0 ? ret : 0;
}
core_initcall(oqueue_epoch_hotplug_init);
