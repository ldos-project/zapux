// SPDX-License-Identifier: GPL-2.0
/*
 * Threads of policies and guards; see <linux/oqueue_thread.h>.
 *
 * One kernel thread per struct oqueue_thread, from create to destroy. It
 * calls @run while the thread is started, between calls sleeps for the
 * delay @run asked for, and otherwise sleeps until it is started again.
 * Each call is a repetition rather than one long-lived call, so that the
 * thread can be stopped and held to its budget between two calls: code it
 * runs, a BPF program above all, cannot be interrupted, and a BPF program
 * cannot loop for ever, so a thread that should run for as long as its
 * policy does is a sequence of bounded calls.
 *
 * Stopping only clears a flag and wakes the thread, from any context but
 * NMI: a policy's transition never waits for its thread. The thread notices
 * between calls, and within one in oqueue_thread_sleep_ms() and
 * oqueue_thread_should_stop(), and in any wait that tests
 * oqueue_thread_should_stop() (the weak observer kfuncs' wait does).
 */
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/minmax.h>
#include <linux/moduleparam.h>
#include <linux/oqueue_thread.h>
#include <linux/sched.h>
#include <linux/sched/cputime.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/wait.h>

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "oqueue."

static unsigned int thread_budget_ms = 20;
module_param(thread_budget_ms, uint, 0644);
MODULE_PARM_DESC(thread_budget_ms,
		 "CPU time one call of a policy's or guard's thread may take before the thread is killed");

static unsigned int thread_share_pct = 25;
module_param(thread_share_pct, uint, 0644);
MODULE_PARM_DESC(thread_share_pct,
		 "Percent of a CPU a policy's or guard's thread may use over a second before it waits");

enum {
	/* Started: calls are made. */
	OQT_STARTED,
	/* @run returned a negative number: no call until started again. */
	OQT_ENDED,
	/* A call went over budget: no call until started again. */
	OQT_KILLED,
};

struct oqueue_thread {
	struct task_struct	*task;
	oqueue_thread_fn	run;
	oqueue_thread_overrun_fn overrun;
	void			*data;
	unsigned long		flags;
	wait_queue_head_t	wq;
	/* Written by the thread only. */
	u64			runs;
	u64			cpu_ns;
	u64			max_ns;
	u64			throttled;
	u64			win_start;
	u64			win_ns;
};

static bool oqt_runnable(struct oqueue_thread *t)
{
	unsigned long f = READ_ONCE(t->flags);

	return (f & BIT(OQT_STARTED)) && !(f & (BIT(OQT_ENDED) | BIT(OQT_KILLED)));
}

static bool oqt_stopping(struct oqueue_thread *t)
{
	return kthread_should_stop() || !oqt_runnable(t);
}

static int oqt_fn(void *arg);

/**
 * oqueue_thread_current() - The thread the caller runs in
 *
 * Return: the thread, or NULL if the caller is not one's @run.
 */
struct oqueue_thread *oqueue_thread_current(void)
{
	if (!(current->flags & PF_KTHREAD) || kthread_func(current) != oqt_fn)
		return NULL;
	return kthread_data(current);
}
EXPORT_SYMBOL_GPL(oqueue_thread_current);

/**
 * oqueue_thread_should_stop() - Whether the calling thread is told to stop
 *
 * From a thread's @run: true once it is stopped or destroyed, which a call
 * that loops should check. True outside a thread, too.
 */
bool oqueue_thread_should_stop(void)
{
	struct oqueue_thread *t = oqueue_thread_current();

	return !t || oqt_stopping(t);
}
EXPORT_SYMBOL_GPL(oqueue_thread_should_stop);

/**
 * oqueue_thread_sleep_ms() - Sleep in a thread's call
 * @ms: how long, at most OQUEUE_THREAD_PERIOD_MAX_MS
 *
 * From a thread's @run. Returns early, with -EINTR, once the thread is told
 * to stop, and at once if it is already.
 *
 * Return: 0 after @ms, -EINTR if told to stop, or -EINVAL outside a thread.
 */
int oqueue_thread_sleep_ms(unsigned int ms)
{
	struct oqueue_thread *t = oqueue_thread_current();

	if (!t)
		return -EINVAL;
	ms = min(ms, OQUEUE_THREAD_PERIOD_MAX_MS);
	wait_event_interruptible_timeout(t->wq, oqt_stopping(t),
					 msecs_to_jiffies(ms));
	return oqt_stopping(t) ? -EINTR : 0;
}
EXPORT_SYMBOL_GPL(oqueue_thread_sleep_ms);

/* Count @ns of CPU in this second; wait for the next if over the share. */
static void oqt_account(struct oqueue_thread *t, u64 ns)
{
	u64 now = ktime_get_mono_fast_ns(), share;

	WRITE_ONCE(t->runs, t->runs + 1);
	WRITE_ONCE(t->cpu_ns, t->cpu_ns + ns);
	if (ns > t->max_ns)
		WRITE_ONCE(t->max_ns, ns);
	if (now - t->win_start >= NSEC_PER_SEC) {
		t->win_start = now;
		t->win_ns = 0;
	}
	t->win_ns += ns;
	share = (u64)READ_ONCE(thread_share_pct) * (NSEC_PER_SEC / 100);
	if (t->win_ns <= share)
		return;
	WRITE_ONCE(t->throttled, t->throttled + 1);
	wait_event_interruptible_timeout(t->wq, oqt_stopping(t),
		nsecs_to_jiffies(t->win_start + NSEC_PER_SEC - now));
}

static int oqt_fn(void *arg)
{
	struct oqueue_thread *t = arg;

	for (;;) {
		u64 c0, ns;
		int ret;

		wait_event_interruptible(t->wq, kthread_should_stop() ||
					 oqt_runnable(t));
		if (kthread_should_stop())
			break;
		c0 = task_sched_runtime(current);
		ret = t->run(t->data);
		ns = task_sched_runtime(current) - c0;
		if (ns > (u64)READ_ONCE(thread_budget_ms) * NSEC_PER_MSEC) {
			WRITE_ONCE(t->runs, t->runs + 1);
			WRITE_ONCE(t->cpu_ns, t->cpu_ns + ns);
			WRITE_ONCE(t->max_ns, max(t->max_ns, ns));
			set_bit(OQT_KILLED, &t->flags);
			pr_warn("oqueue: thread %s killed: a call took %llu us of CPU, over its %u ms budget\n",
				t->task->comm, ns / NSEC_PER_USEC,
				READ_ONCE(thread_budget_ms));
			if (t->overrun)
				t->overrun(t->data, ns);
			continue;
		}
		oqt_account(t, ns);
		if (ret < 0) {
			set_bit(OQT_ENDED, &t->flags);
			continue;
		}
		ret = clamp(ret, OQUEUE_THREAD_PERIOD_MIN_MS,
			    OQUEUE_THREAD_PERIOD_MAX_MS);
		wait_event_interruptible_timeout(t->wq, oqt_stopping(t),
						 msecs_to_jiffies(ret));
	}
	return 0;
}

/**
 * oqueue_thread_create() - Make a thread, stopped
 * @name: for its task name, "oq-<name>"
 * @run: called while it is started
 * @overrun: called when a call goes over budget, or NULL
 * @data: passed to both
 *
 * Process context.
 *
 * Return: the thread, or an ERR_PTR.
 */
struct oqueue_thread *oqueue_thread_create(const char *name,
					   oqueue_thread_fn run,
					   oqueue_thread_overrun_fn overrun,
					   void *data)
{
	struct oqueue_thread *t;
	struct task_struct *task;

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return ERR_PTR(-ENOMEM);
	t->run = run;
	t->overrun = overrun;
	t->data = data;
	init_waitqueue_head(&t->wq);
	task = kthread_create(oqt_fn, t, "oq-%s", name);
	if (IS_ERR(task)) {
		kfree(t);
		return ERR_CAST(task);
	}
	t->task = task;
	wake_up_process(task);
	return t;
}
EXPORT_SYMBOL_GPL(oqueue_thread_create);

/**
 * oqueue_thread_start() - Start calling a thread's @run
 * @t: the thread
 *
 * Again, after oqueue_thread_stop(), after @run ended the calls, or after
 * the thread was killed for going over budget. Any context but NMI.
 */
void oqueue_thread_start(struct oqueue_thread *t)
{
	clear_bit(OQT_ENDED, &t->flags);
	clear_bit(OQT_KILLED, &t->flags);
	set_bit(OQT_STARTED, &t->flags);
	wake_up_process(t->task);
}
EXPORT_SYMBOL_GPL(oqueue_thread_start);

/**
 * oqueue_thread_stop() - Make no new call of a thread's @run
 * @t: the thread
 *
 * Does not wait: a call in progress finishes, and sees
 * oqueue_thread_should_stop(). Any context but NMI.
 */
void oqueue_thread_stop(struct oqueue_thread *t)
{
	clear_bit(OQT_STARTED, &t->flags);
	/* Out of whatever wait it is in: each tests oqt_stopping(). */
	wake_up_process(t->task);
}
EXPORT_SYMBOL_GPL(oqueue_thread_stop);

/**
 * oqueue_thread_destroy() - Stop a thread and free it
 * @t: the thread
 *
 * Waits for the call in progress: no call is made after this returns.
 * Process context, not from the thread itself.
 */
void oqueue_thread_destroy(struct oqueue_thread *t)
{
	clear_bit(OQT_STARTED, &t->flags);
	kthread_stop(t->task);
	kfree(t);
}
EXPORT_SYMBOL_GPL(oqueue_thread_destroy);

void oqueue_thread_show(struct seq_file *m, struct oqueue_thread *t)
{
	seq_printf(m, "runs=%llu cpu_us=%llu max_us=%llu throttled=%llu killed=%d",
		   READ_ONCE(t->runs), READ_ONCE(t->cpu_ns) / NSEC_PER_USEC,
		   READ_ONCE(t->max_ns) / NSEC_PER_USEC, READ_ONCE(t->throttled),
		   test_bit(OQT_KILLED, &t->flags));
}
EXPORT_SYMBOL_GPL(oqueue_thread_show);
