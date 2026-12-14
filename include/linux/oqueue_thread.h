/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Threads of policies and guards: a kernel thread that calls one function
 * over and over, for code that polls (a weak observer, say) or waits on its
 * own cadence rather than reacting to each element.
 *
 *   t = oqueue_thread_create("pace", run, overrun, data);
 *   oqueue_thread_start(t);	calls begin
 *   ...
 *   oqueue_thread_stop(t);	no new call; does not wait
 *   oqueue_thread_destroy(t);	waits for the call in progress, frees t
 *
 * The thread calls @run(@data) in process context, where it may sleep;
 * @run returns how many milliseconds to wait before the next call
 * (OQUEUE_THREAD_PERIOD_MIN_MS to OQUEUE_THREAD_PERIOD_MAX_MS; less is
 * the minimum, more the maximum), or a negative number to end the calls
 * until the thread is started again. Each call is one repetition: a stop
 * takes effect between two calls, and within a call at its next
 * oqueue_thread_sleep_ms() or oqueue_thread_should_stop(), which return at
 * once once the thread is told to stop. Stopping never waits for the
 * thread; only oqueue_thread_destroy() does.
 *
 * Budget: each call may use oqueue.thread_budget_ms of CPU (20 ms by
 * default; time asleep does not count). A call over budget cannot be
 * interrupted, but when it returns the thread is killed: no call is made
 * again until it is started again, and @overrun(@data, ns) is called from
 * the thread, in process context, with the CPU time the call took. Over
 * each second, the calls may use oqueue.thread_share_pct percent of a CPU
 * (25 by default); a thread over that share waits for the next second.
 *
 * The thread is an ordinary kernel thread, "oq-<name>", with its own CPU
 * time in /proc. A BPF thread (struct oqueue_bpf_thread, and the run()
 * program of struct oqueue_bpf_guard, in kernel/oqueue/bpf_weak.c and
 * bpf.c) is one whose @run calls a sleepable struct_ops program.
 */
#ifndef _LINUX_OQUEUE_THREAD_H
#define _LINUX_OQUEUE_THREAD_H

#include <linux/types.h>

struct oqueue_thread;
struct seq_file;

#define OQUEUE_THREAD_PERIOD_MIN_MS	1
#define OQUEUE_THREAD_PERIOD_MAX_MS	3600000

/* Milliseconds to the next call, or negative to end the calls. */
typedef int (*oqueue_thread_fn)(void *data);
/* A call used @ns of CPU, over the budget: the thread is killed. */
typedef void (*oqueue_thread_overrun_fn)(void *data, u64 ns);

#ifdef CONFIG_OQUEUE_FPROBE

struct oqueue_thread *oqueue_thread_create(const char *name,
					   oqueue_thread_fn run,
					   oqueue_thread_overrun_fn overrun,
					   void *data);
void oqueue_thread_start(struct oqueue_thread *t);
void oqueue_thread_stop(struct oqueue_thread *t);
void oqueue_thread_destroy(struct oqueue_thread *t);

/* From the thread's own @run. */
struct oqueue_thread *oqueue_thread_current(void);
bool oqueue_thread_should_stop(void);
int oqueue_thread_sleep_ms(unsigned int ms);

/* "runs=<n> cpu_us=<n> max_us=<n> killed=<0|1>" */
void oqueue_thread_show(struct seq_file *m, struct oqueue_thread *t);

#endif /* CONFIG_OQUEUE_FPROBE */

#endif /* _LINUX_OQUEUE_THREAD_H */
