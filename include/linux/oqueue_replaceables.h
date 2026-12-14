/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Replaceable functions of core kernel code; see <linux/oqueue_replace.h>.
 * Each is observable in oqueuefs as fn/oqueue_replaceable_<name>/{entry,exit}.
 */
#ifndef _LINUX_ZAPOS_REPLACEABLES_H
#define _LINUX_ZAPOS_REPLACEABLES_H

#include <linux/oqueue_replace.h>
#include <linux/types.h>

struct readahead_control;

/*
 * Size, in pages, of the readahead window starting at ractl->ra->start:
 * @proposed is the size Linux chose, which the default returns. @async is
 * true for asynchronous readahead, triggered by reaching a PG_readahead
 * folio, and false for synchronous readahead on a cache miss of
 * @req_count pages. The result is clamped to [1, max(@proposed,
 * @max_pages)]. Called in the reading task's context, which may hold the
 * mapping's invalidate_lock; replacements must not sleep or take locks.
 */
ZAPOS_REPLACEABLE_DECLARE(ra_window, unsigned long,
			  struct readahead_control *, ractl,
			  unsigned long, req_count, unsigned long, proposed,
			  unsigned long, max_pages, bool, async);

/*
 * A bounded, per-leaf-CFS-runqueue snapshot for scheduler policies. Index 0
 * is always Linux's EEVDF choice. Other entries are runnable and eligible
 * tasks from that same runqueue; the scheduler still performs the task-state
 * transition after the policy returns an index. wait_ns is zero when
 * CONFIG_SCHEDSTATS is unavailable or disabled.
 */
#define OQUEUE_SCHED_MAX_CANDIDATES	8
struct oqueue_sched_candidate {
	pid_t pid;
	pid_t tgid;
	u64 wait_ns;
};

struct oqueue_sched_candidates {
	u32 nr;
	u32 default_index;
	struct oqueue_sched_candidate task[OQUEUE_SCHED_MAX_CANDIDATES];
};

/*
 * The task the fair class runs next, as an index into @candidates (0, the
 * default, is Linux's EEVDF choice); an index out of range falls back to
 * EEVDF. Runs with the runqueue lock held: the replacement must not sleep.
 */
ZAPOS_REPLACEABLE_DECLARE(sched_pick_fair_task, unsigned int,
			  struct oqueue_sched_candidates *, candidates);

/*
 * Where a waking or forking task goes: a CPU in @p's affinity mask, or a
 * negative number for Linux's own choice. The kernel checks the CPU (allowed
 * and active) and uses its own choice if the answer is no good. Runs with
 * @p's pi_lock held and interrupts off: the replacement must not sleep.
 */
ZAPOS_REPLACEABLE_DECLARE(sched_select_cpu, int,
			  struct task_struct *, p, int, prev_cpu,
			  int, wake_flags);

/*
 * Whether a task that has just woken (or been enqueued) on a CPU may preempt
 * the one running there: 0 to let @curr run on, non-zero for Linux's own
 * decision. The policy cannot force a preemption. Runs with the runqueue lock
 * held: the replacement must not sleep.
 */
ZAPOS_REPLACEABLE_DECLARE(sched_wakeup_may_preempt, int,
			  struct task_struct *, p, struct task_struct *, curr,
			  int, wake_flags);

/*
 * The time slice (ns) a task asks for each time its slice is renewed: @dflt is
 * Linux's (the base slice) for a task that did not set its own. The kernel
 * clamps the answer to 100 us .. 100 ms. Runs with the runqueue lock held:
 * the replacement must not sleep.
 */
ZAPOS_REPLACEABLE_DECLARE(sched_task_slice, unsigned int,
			  struct task_struct *, p, unsigned int, dflt);

#endif /* _LINUX_ZAPOS_REPLACEABLES_H */
