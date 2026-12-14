// SPDX-License-Identifier: GPL-2.0
/*
 * A guard of a policy that revokes it when a runnable task waits too long
 * to run, as sched_ext's watchdog does: a constraint across decisions,
 * which no guard of one decision can check.
 *
 * It guards the policies named by the module parameter "policy"
 * (<linux/oqueue_guard.h>): it is not part of them, it may be loaded
 * before them, and it keeps guarding while policies of that name are
 * replaced. Two inline observers of the guard keep, per task, when it last
 * became runnable: on sched_wakeup, and on sched_switch when the task
 * switched out stays runnable; a task's switch-in ends its wait, and the
 * longest wait that ended goes into worst_ns; a task that switches out
 * blocked is not waiting. Every period_ms, a periodic function of the
 * guard takes worst_ns, and also scans for tasks still waiting, and
 * revokes the policy if either is over max_wait_ms.
 *
 * The table is indexed by a hash of the PID; inline observers cannot
 * allocate or lock, so a collision hands the slot to the newer task, and
 * misses the older one's wait. A wakeup of a task that had not yet
 * switched out counts as a wait until it does; a guard that must not
 * over-report would check the task's state from the periodic function.
 */

#include <linux/atomic.h>
#include <linux/hash.h>
#include <linux/module.h>
#include <linux/oqueue.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_events.h>
#include <linux/timekeeping.h>

static char *policy = "prefetch_pace";
module_param(policy, charp, 0444);
MODULE_PARM_DESC(policy, "Name of the policies to guard");

static unsigned int max_wait_ms = 1000;
module_param(max_wait_ms, uint, 0644);
MODULE_PARM_DESC(max_wait_ms, "Longest a runnable task may wait to run");

static unsigned int period_ms = 100;
module_param(period_ms, uint, 0444);
MODULE_PARM_DESC(period_ms, "Milliseconds between checks");

static unsigned long nr_checks;
module_param(nr_checks, ulong, 0444);
MODULE_PARM_DESC(nr_checks, "Checks made");

static unsigned long nr_revokes;
module_param(nr_revokes, ulong, 0444);
MODULE_PARM_DESC(nr_revokes, "Revocations requested");

#define WD_TASK_BITS	12

struct wd_task {
	pid_t	pid;
	/* When it became runnable (ktime_get_mono_fast_ns()), or 0. */
	u64	since;
};

static struct wd_task tasks[1 << WD_TASK_BITS];
/* The longest wait that ended since the last check. */
static atomic64_t worst_ns;

static void runnable(pid_t pid, u64 ts)
{
	struct wd_task *t = &tasks[hash_32(pid, WD_TASK_BITS)];

	if (!pid || !ts)
		return;
	if (READ_ONCE(t->pid) != pid) {
		WRITE_ONCE(t->pid, pid);
		WRITE_ONCE(t->since, ts);
	} else if (!READ_ONCE(t->since)) {
		/* Woken again before it ran: it waits since the first. */
		WRITE_ONCE(t->since, ts);
	}
}

static void runs(pid_t pid, u64 ts)
{
	struct wd_task *t = &tasks[hash_32(pid, WD_TASK_BITS)];
	u64 since = READ_ONCE(t->since), worst;

	if (READ_ONCE(t->pid) != pid || !since)
		return;
	WRITE_ONCE(t->since, 0);
	if (ts <= since)
		return;
	worst = atomic64_read(&worst_ns);
	while (ts - since > worst &&
	       !atomic64_try_cmpxchg(&worst_ns, &worst, ts - since))
		;
}

/* Inline observer of sched_wakeup. */
static void on_wakeup(const void *elem, void *data)
{
	const struct oqueue_fn_entry *e = elem;
	struct oqueue_args_sched_wakeup a;

	oqueue_decode_sched_wakeup(e, &a);
	runnable(a.pid, e->ts);
}

/* Inline observer of sched_switch. */
static void on_switch(const void *elem, void *data)
{
	const struct oqueue_fn_entry *e = elem;
	struct oqueue_args_sched_switch a;

	oqueue_decode_sched_switch(e, &a);
	if (a.prev_pid) {
		struct wd_task *t = &tasks[hash_32(a.prev_pid, WD_TASK_BITS)];

		/*
		 * It ran until now, whatever woke it before. Preempted or
		 * yielded, it waits to run again from now; blocked, it is
		 * not runnable until it is woken.
		 */
		WRITE_ONCE(t->pid, a.prev_pid);
		WRITE_ONCE(t->since, a.prev_state ? 0 : e->ts);
	}
	if (a.next_pid)
		runs(a.next_pid, e->ts);
}

/* The guard's periodic check, in process context. */
static void check(struct oqueue_guard *g, void *data)
{
	u64 limit = (u64)READ_ONCE(max_wait_ms) * NSEC_PER_MSEC;
	u64 now = ktime_get_mono_fast_ns(), worst, since;
	char reason[OQUEUE_GUARD_REASON_LEN];
	unsigned int i;

	nr_checks++;
	worst = atomic64_xchg(&worst_ns, 0);
	for (i = 0; i < ARRAY_SIZE(tasks); i++) {
		since = READ_ONCE(tasks[i].since);
		if (since && now > since)
			worst = max(worst, now - since);
	}
	if (worst <= limit)
		return;
	snprintf(reason, sizeof(reason), "a runnable task waited %llu ms",
		 div_u64(worst, NSEC_PER_MSEC));
	nr_revokes++;
	oqueue_guard_revoke(g, reason);
}

static struct oqueue_guard *guard;

static int __init oqueue_guard_watchdog_init(void)
{
	int err;

	guard = oqueue_policy_add_guard(policy, THIS_MODULE);
	if (IS_ERR(guard))
		return PTR_ERR(guard);
	err = oqueue_policy_add_guard_observer(guard,
			"fn.oqueue_tp_sched_wakeup.entry",
			OQUEUE_OBSERVER_INLINE | OQUEUE_OBSERVER_TIMESTAMPS,
			on_wakeup, NULL);
	if (!err)
		err = oqueue_policy_add_guard_observer(guard,
			"fn.oqueue_tp_sched_switch.entry",
			OQUEUE_OBSERVER_INLINE | OQUEUE_OBSERVER_TIMESTAMPS,
			on_switch, NULL);
	if (!err)
		err = oqueue_policy_add_guard_timer(guard, period_ms, check,
						    NULL);
	if (err)
		oqueue_policy_remove_guard(guard);
	return err;
}

static void __exit oqueue_guard_watchdog_exit(void)
{
	oqueue_policy_remove_guard(guard);
	pr_info("oqueue_guard_watchdog: %lu checks, %lu revocations requested\n",
		nr_checks, nr_revokes);
}

module_init(oqueue_guard_watchdog_init);
module_exit(oqueue_guard_watchdog_exit);
MODULE_DESCRIPTION("A guard that revokes a policy when a runnable task waits too long");
MODULE_LICENSE("GPL");
