// SPDX-License-Identifier: GPL-2.0
/*
 * A small runtime OQueue scheduler policy: prefer one TGID while every other
 * eligible task stays below a wait bound. The OQueue guard rejects a choice
 * that would exceed that bound, returning the kernel's EEVDF choice instead.
 */
#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/oqueue_replaceables.h>
#include <linux/time64.h>

static unsigned int target_tgid;
module_param(target_tgid, uint, 0644);
MODULE_PARM_DESC(target_tgid, "TGID to prefer when it is an eligible candidate");

static unsigned int guard_tgid;
module_param(guard_tgid, uint, 0644);
MODULE_PARM_DESC(guard_tgid, "TGID whose runnable wait is guarded");

static unsigned int max_wait_ms = 100;
module_param(max_wait_ms, uint, 0644);
MODULE_PARM_DESC(max_wait_ms, "Fall back to EEVDF when guard_tgid exceeds this wait");

static atomic64_t nr_preferred;
static atomic64_t nr_overrides;
static atomic64_t nr_guard_rejects;
static atomic64_t nr_guard_candidates;
static atomic64_t max_guard_wait_ns;

static void record_guard_wait(u64 wait_ns)
{
	s64 old = atomic64_read(&max_guard_wait_ns);

	while (wait_ns > old) {
		s64 seen = atomic64_cmpxchg(&max_guard_wait_ns, old, wait_ns);

		if (seen == old)
			break;
		old = seen;
	}
}

static unsigned int prefer_tgid(struct oqueue_sched_candidates *candidates)
{
	unsigned int target = READ_ONCE(target_tgid);
	unsigned int i;

	if (!target || candidates->default_index >= candidates->nr)
		return candidates->default_index;

	for (i = 0; i < candidates->nr; i++) {
		if (candidates->task[i].tgid != target)
			continue;

		atomic64_inc(&nr_preferred);
		if (i != candidates->default_index)
			atomic64_inc(&nr_overrides);
		return i;
	}

	return candidates->default_index;
}

static bool guard_wait(unsigned int decision,
		       struct oqueue_sched_candidates *candidates)
{
	unsigned int protected = READ_ONCE(guard_tgid);
	u64 limit = (u64)READ_ONCE(max_wait_ms) * NSEC_PER_MSEC;
	unsigned int i;

	if (decision >= candidates->nr)
		goto reject;
	if (!protected || !limit)
		return true;
	for (i = 0; i < candidates->nr; i++) {
		const struct oqueue_sched_candidate *candidate =
			&candidates->task[i];

		if (candidate->tgid != protected)
			continue;
		atomic64_inc(&nr_guard_candidates);
		record_guard_wait(candidate->wait_ns);
		if (candidate->wait_ns >= limit)
			goto reject;
	}

	return true;

reject:
	atomic64_inc(&nr_guard_rejects);
	return false;
}

static int __init oqueue_sched_policy_init(void)
{
	int err;

	err = oqueue_attach_guard(sched_pick_fair_task, guard_wait);
	if (err)
		return err;

	err = oqueue_attach_replacement(sched_pick_fair_task, prefer_tgid);
	if (err) {
		oqueue_detach_guard(sched_pick_fair_task, guard_wait);
		return err;
	}

	pr_info("oqueue_sched_policy: prefer TGID %u; guard TGID %u at %u ms\n",
		READ_ONCE(target_tgid), READ_ONCE(guard_tgid),
		READ_ONCE(max_wait_ms));
	return 0;
}

static void __exit oqueue_sched_policy_exit(void)
{
	oqueue_detach_replacement(sched_pick_fair_task, prefer_tgid);
	oqueue_detach_guard(sched_pick_fair_task, guard_wait);
	pr_info("oqueue_sched_policy: preferred=%lld overrides=%lld guard_candidates=%lld max_guard_wait_ns=%lld guard_rejects=%lld\n",
		atomic64_read(&nr_preferred), atomic64_read(&nr_overrides),
		atomic64_read(&nr_guard_candidates),
		atomic64_read(&max_guard_wait_ns),
		atomic64_read(&nr_guard_rejects));
}

module_init(oqueue_sched_policy_init);
module_exit(oqueue_sched_policy_exit);
MODULE_DESCRIPTION("Runtime OQueue fair-scheduler policy with wait guard");
MODULE_LICENSE("GPL");
