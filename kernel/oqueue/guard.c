// SPDX-License-Identifier: GPL-2.0
/*
 * Guards of policies by name: observers, periodic functions and threads,
 * of a module (trusted native code) or of an eBPF guard map (bpf.c: loaded
 * like any BPF program, it can only revoke), that may revoke the policy
 * they guard. See <linux/oqueue_guard.h>.
 *
 * A guard is installed by policy name and holds no reference to a policy:
 * revoking looks the name up among the policies (replace.c) when the
 * revocation runs, so a guard installed before its policy, or one that
 * outlives a policy replaced by another of the same name, guards whichever
 * policy of that name is active or warming up then. A guard of the name
 * OQUEUE_GUARD_ANY_POLICY guards every policy. Revocation requests
 * come from any context and are carried out by a work item, as a decision
 * guard's rejection is: no revocation waits for a guard's code, nor a
 * guard's code for a revocation.
 */
#include <linux/irq_work.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_guard.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/oqueue_thread.h>
#include <linux/zapos.h>

#include "internal.h"

enum guard_part_kind {
	GUARD_OBSERVER,
	GUARD_TIMER,
	GUARD_THREAD,
};

/* One observer, periodic function or thread of a guard. */
struct guard_part {
	struct list_head		node;
	struct oqueue_guard		*g;
	enum guard_part_kind		kind;
	/* GUARD_OBSERVER */
	struct oqueue_callback_observer	*obs;
	/* GUARD_TIMER */
	struct delayed_work		dwork;
	unsigned long			period;
	oqueue_guard_timer_fn		fn;
	void				*data;
	/* GUARD_THREAD, with @data */
	struct oqueue_thread		*thread;
	oqueue_guard_thread_fn		thread_fn;
};

struct oqueue_guard {
	/* On guards; under guard_lock, as are the fields below but req. */
	struct list_head	node;
	char			policy[OQUEUE_POLICY_NAME_LEN];
	struct module		*owner;
	struct list_head	parts;
	unsigned int		nr_observers;
	unsigned int		nr_timers;
	unsigned int		nr_threads;
	unsigned long		revocations;
	unsigned long		misses;
	char			last[OQUEUE_GUARD_REASON_LEN];
	/*
	 * A revocation waiting for the work item: bit 0 of pending is set
	 * by the first oqueue_guard_revoke() to queue it, which writes
	 * reason and since, and is cleared by the work once it has them.
	 */
	unsigned long		pending;
	char			reason[OQUEUE_GUARD_REASON_LEN];
	u64			since;
	struct llist_node	revoke_node;
};

static DEFINE_MUTEX(guard_lock);
static LIST_HEAD(guards);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_policy_guards, guards, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_guard_parts, struct oqueue_guard, parts, ZAPOS_ORDER_FREE);

/* ---- Revoking ---- */

static LLIST_HEAD(guard_revoke_list);
ZAPOS_PROTECTED_VAR(oqueue_guard_revoke_list, guard_revoke_list,
		   ZAPOS_ORDER_FREE);

static void guard_revoke_workfn(struct work_struct *work)
{
	struct llist_node *list = llist_del_all(&guard_revoke_list);
	char reason[OQUEUE_GUARD_REASON_LEN];
	struct oqueue_guard *g, *tmp;
	u64 since;
	int err;

	llist_for_each_entry_safe(g, tmp, list, revoke_node) {
		strscpy(reason, g->reason);
		since = READ_ONCE(g->since);
		/* Requests from now on queue g again. */
		clear_bit_unlock(0, &g->pending);
		err = __oqueue_policy_revoke_by_name(g->policy, reason, since);
		mutex_lock(&guard_lock);
		if (err) {
			g->misses++;
		} else {
			g->revocations++;
			strscpy(g->last, reason);
		}
		mutex_unlock(&guard_lock);
	}
}
ZAPOS_WRITES(oqueue_guard_revoke_list, guard_revoke_workfn);
static DECLARE_WORK(guard_revoke_work, guard_revoke_workfn);

static void guard_revoke_irq_work(struct irq_work *iw)
{
	schedule_work(&guard_revoke_work);
}
static struct irq_work guard_revoke_iw = IRQ_WORK_INIT(guard_revoke_irq_work);

/**
 * oqueue_guard_revoke() - Revoke the policy a guard guards
 * @g: the guard, while it is installed
 * @reason: why, shown in oqueuefs's "policies"; truncated to
 *	OQUEUE_GUARD_REASON_LEN - 1 characters
 *
 * Any context, NMI included: every policy of @g's name (every policy, for
 * OQUEUE_GUARD_ANY_POLICY) that is active or warming up when the work item
 * runs is revoked. A request made while one
 * is queued is folded into it.
 */
void notrace oqueue_guard_revoke(struct oqueue_guard *g, const char *reason)
{
	if (test_and_set_bit_lock(0, &g->pending))
		return;
	strscpy(g->reason, reason ?: "");
	WRITE_ONCE(g->since, ktime_get_mono_fast_ns());
	llist_add(&g->revoke_node, &guard_revoke_list);
	irq_work_queue(&guard_revoke_iw);
}
EXPORT_SYMBOL_GPL(oqueue_guard_revoke);
ZAPOS_WRITES(oqueue_guard_revoke_list, oqueue_guard_revoke);

/* ---- Guards ---- */

/**
 * oqueue_policy_add_guard() - Install a guard of the policies named @policy
 * @policy: the policy's name, which need not exist yet, or
 *	OQUEUE_GUARD_ANY_POLICY to guard every policy
 * @owner: the module whose code the guard runs, or NULL
 *
 * Process context. The guard has no observer or periodic function until
 * they are added.
 *
 * Return: the guard, or an ERR_PTR.
 */
struct oqueue_guard *oqueue_policy_add_guard(const char *policy,
					     struct module *owner)
{
	struct oqueue_guard *g;

	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g)
		return ERR_PTR(-ENOMEM);
	if (!*policy || strscpy(g->policy, policy) < 0) {
		kfree(g);
		return ERR_PTR(-EINVAL);
	}
	g->owner = owner;
	INIT_LIST_HEAD(&g->parts);
	mutex_lock(&guard_lock);
	list_add_tail(&g->node, &guards);
	mutex_unlock(&guard_lock);
	pr_info("oqueue: %s guards policy %s\n", owner ? owner->name : "bpf",
		g->policy);
	return g;
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_guard);
ZAPOS_WRITES(oqueue_policy_guards, oqueue_policy_add_guard);

static void guard_timer_workfn(struct work_struct *work)
{
	struct guard_part *gp = container_of(to_delayed_work(work),
					     struct guard_part, dwork);

	gp->fn(gp->g, gp->data);
	/* Not again once oqueue_policy_remove_guard() cancels it. */
	queue_delayed_work(system_dfl_wq, &gp->dwork, gp->period);
}

/**
 * oqueue_policy_add_guard_observer() - Observe an OQueue for a guard
 * @g: the guard
 * @path: the OQueue, as for oqueue_find()
 * @mode: as for oqueue_attach_observer()
 * @fn: the callback, which may call oqueue_guard_revoke(@g, ...)
 * @data: passed to @fn
 *
 * Attached at once, until oqueue_policy_remove_guard(): the guard
 * observes whether or not a policy of its name is installed. Process
 * context.
 *
 * Return: 0, or the error of oqueue_find() or oqueue_attach_observer().
 */
int oqueue_policy_add_guard_observer(struct oqueue_guard *g, const char *path,
				     enum oqueue_observer_mode mode,
				     oqueue_observer_fn fn, void *data)
{
	struct guard_part *gp;
	struct oqueue *q;

	gp = kzalloc(sizeof(*gp), GFP_KERNEL);
	if (!gp)
		return -ENOMEM;
	q = oqueue_find(path);
	if (IS_ERR(q)) {
		kfree(gp);
		return PTR_ERR(q);
	}
	gp->obs = oqueue_attach_observer(q, mode, fn, data);
	oqueue_put(q);
	if (IS_ERR(gp->obs)) {
		int err = PTR_ERR(gp->obs);

		kfree(gp);
		return err;
	}
	gp->g = g;
	gp->kind = GUARD_OBSERVER;
	mutex_lock(&guard_lock);
	list_add_tail(&gp->node, &g->parts);
	g->nr_observers++;
	mutex_unlock(&guard_lock);
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_guard_observer);
ZAPOS_WRITES(oqueue_guard_parts, oqueue_policy_add_guard_observer);

/**
 * oqueue_policy_add_guard_timer() - Call a guard's function periodically
 * @g: the guard
 * @period_ms: between the end of a call and the start of the next, from
 *	OQUEUE_GUARD_PERIOD_MIN_MS to OQUEUE_GUARD_PERIOD_MAX_MS
 * @fn: called from a workqueue, in process context, where it may sleep;
 *	it may call oqueue_guard_revoke(@g, ...)
 * @data: passed to @fn
 *
 * The first call is @period_ms from now. Process context.
 *
 * Return: 0, -EINVAL for a period out of range, or -ENOMEM.
 */
int oqueue_policy_add_guard_timer(struct oqueue_guard *g,
				  unsigned int period_ms,
				  oqueue_guard_timer_fn fn, void *data)
{
	struct guard_part *gp;

	if (period_ms < OQUEUE_GUARD_PERIOD_MIN_MS ||
	    period_ms > OQUEUE_GUARD_PERIOD_MAX_MS || !fn)
		return -EINVAL;
	gp = kzalloc(sizeof(*gp), GFP_KERNEL);
	if (!gp)
		return -ENOMEM;
	gp->g = g;
	gp->kind = GUARD_TIMER;
	gp->fn = fn;
	gp->data = data;
	gp->period = msecs_to_jiffies(period_ms);
	INIT_DELAYED_WORK(&gp->dwork, guard_timer_workfn);
	mutex_lock(&guard_lock);
	list_add_tail(&gp->node, &g->parts);
	g->nr_timers++;
	mutex_unlock(&guard_lock);
	queue_delayed_work(system_dfl_wq, &gp->dwork, gp->period);
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_guard_timer);
ZAPOS_WRITES(oqueue_guard_parts, oqueue_policy_add_guard_timer);

static int guard_thread_run(void *data)
{
	struct guard_part *gp = data;

	return gp->thread_fn(gp->g, gp->data);
}

/* Killed, and logged by thread.c: it guards nothing more until removed. */
static void guard_thread_overrun(void *data, u64 ns)
{
	struct guard_part *gp = data;

	pr_warn("oqueue: a thread of the guard of policy %s is killed: it no longer guards\n",
		gp->g->policy);
}

/**
 * oqueue_policy_add_guard_thread() - Run a guard's function on its own thread
 * @g: the guard
 * @fn: called over and over, on a kernel thread of its own, in process
 *	context, where it may sleep; it returns the milliseconds to wait
 *	before the next call, or a negative number to end the calls; it may
 *	call oqueue_guard_revoke(@g, ...) and oqueue_thread_sleep_ms()
 * @data: passed to @fn
 *
 * The first call is at once. The thread is held to the budget of
 * <linux/oqueue_thread.h>: a call over it kills the thread. Process
 * context.
 *
 * Return: 0, or the error of oqueue_thread_create().
 */
int oqueue_policy_add_guard_thread(struct oqueue_guard *g,
				   oqueue_guard_thread_fn fn, void *data)
{
	struct guard_part *gp;

	if (!fn)
		return -EINVAL;
	gp = kzalloc(sizeof(*gp), GFP_KERNEL);
	if (!gp)
		return -ENOMEM;
	gp->g = g;
	gp->kind = GUARD_THREAD;
	gp->thread_fn = fn;
	gp->data = data;
	gp->thread = oqueue_thread_create(g->policy, guard_thread_run,
					  guard_thread_overrun, gp);
	if (IS_ERR(gp->thread)) {
		int err = PTR_ERR(gp->thread);

		kfree(gp);
		return err;
	}
	mutex_lock(&guard_lock);
	list_add_tail(&gp->node, &g->parts);
	g->nr_threads++;
	mutex_unlock(&guard_lock);
	oqueue_thread_start(gp->thread);
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_guard_thread);
ZAPOS_WRITES(oqueue_guard_parts, oqueue_policy_add_guard_thread);

/* Stop @gp's calls and wait for those running; then it can be freed. */
static void guard_part_stop(struct guard_part *gp)
{
	struct oqueue_callback_stats stats;

	if (gp->kind == GUARD_OBSERVER)
		oqueue_detach_observer(gp->obs, &stats);
	else if (gp->kind == GUARD_THREAD)
		oqueue_thread_destroy(gp->thread);
	else
		cancel_delayed_work_sync(&gp->dwork);
}

/**
 * oqueue_policy_remove_guard() - Remove a guard
 * @g: the guard
 *
 * Detaches its observers and stops its periodic functions, waiting for
 * calls into them, and for a revocation it has requested, to finish: none
 * runs after this returns, and @g is freed. Process context, not from the
 * guard's own callbacks.
 */
void oqueue_policy_remove_guard(struct oqueue_guard *g)
{
	struct guard_part *gp, *tmp;
	LIST_HEAD(parts);

	mutex_lock(&guard_lock);
	list_del(&g->node);
	list_splice_init(&g->parts, &parts);
	mutex_unlock(&guard_lock);
	list_for_each_entry_safe(gp, tmp, &parts, node) {
		guard_part_stop(gp);
		kfree(gp);
	}
	/* Nothing can request a revocation now: carry out the last one. */
	irq_work_sync(&guard_revoke_iw);
	flush_work(&guard_revoke_work);
	pr_info("oqueue: %s no longer guards policy %s\n",
		g->owner ? g->owner->name : "bpf", g->policy);
	kfree(g);
}
EXPORT_SYMBOL_GPL(oqueue_policy_remove_guard);
ZAPOS_WRITES(oqueue_policy_guards, oqueue_policy_remove_guard);
ZAPOS_WRITES(oqueue_guard_parts, oqueue_policy_remove_guard);

/**
 * oqueue_policy_guard_count() - The guards of a policy name installed now
 * @name: the policy's name
 *
 * Return: the guards of @name and of OQUEUE_GUARD_ANY_POLICY.
 */
unsigned int oqueue_policy_guard_count(const char *name)
{
	struct oqueue_guard *g;
	unsigned int n = 0;

	mutex_lock(&guard_lock);
	list_for_each_entry(g, &guards, node)
		if (!strcmp(g->policy, name) ||
		    !strcmp(g->policy, OQUEUE_GUARD_ANY_POLICY))
			n++;
	mutex_unlock(&guard_lock);
	return n;
}

/*
 * oqueuefs's "guards" (see <linux/oqueue_guard.h>): the guards of policy
 * names, "policy <policy> <owner> observers=<n> timers=<n>[ threads=<n>]
 * revocations=<n>[ # <last>]", then those of functions, then what guards
 * each policy.
 */
void oqueue_guard_show_all(struct seq_file *m)
{
	struct oqueue_guard *g;

	mutex_lock(&guard_lock);
	list_for_each_entry(g, &guards, node) {
		seq_printf(m, "policy %s %s observers=%u timers=%u",
			   g->policy, g->owner ? g->owner->name : "bpf",
			   g->nr_observers, g->nr_timers);
		if (g->nr_threads)
			seq_printf(m, " threads=%u", g->nr_threads);
		seq_printf(m, " revocations=%lu", g->revocations);
		if (g->last[0])
			seq_printf(m, " # %s", g->last);
		seq_putc(m, '\n');
	}
	mutex_unlock(&guard_lock);
	oqueue_fn_guards_show_all(m);
	oqueue_policy_coverage_show(m);
}

/* ---- Modules ---- */

/* Remove the guards that their modules left installed. */
static int guard_module_notify(struct notifier_block *nb, unsigned long state,
			       void *data)
{
	struct module *mod = data;
	struct oqueue_guard *g;

	if (state != MODULE_STATE_GOING)
		return NOTIFY_DONE;
	for (;;) {
		struct oqueue_guard *found = NULL;

		mutex_lock(&guard_lock);
		list_for_each_entry(g, &guards, node) {
			if (g->owner == mod) {
				found = g;
				break;
			}
		}
		mutex_unlock(&guard_lock);
		if (!found)
			break;
		pr_warn("oqueue: %s unloaded while guarding policy %s\n",
			mod->name, found->policy);
		oqueue_policy_remove_guard(found);
	}
	return NOTIFY_DONE;
}

static struct notifier_block guard_module_nb = {
	.notifier_call = guard_module_notify,
};

static int __init oqueue_guard_init(void)
{
	return register_module_notifier(&guard_module_nb);
}
core_initcall(oqueue_guard_init);
