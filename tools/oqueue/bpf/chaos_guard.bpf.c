// SPDX-License-Identifier: GPL-2.0
/*
 * The operator's guards for chaos_pol.bpf.c's policies: what
 * every policy's decisions must satisfy, attached for the whole run. A
 * rejected decision gets the default's value and revokes the policy.
 *
 *   ra_window                 1 .. Linux's window (no larger, not 0)
 *   sched_task_slice          100 us .. 100 ms (the kernel's own clamp)
 *   sched_wakeup_may_preempt  0, 1 or 2
 *   sched_select_cpu          negative, or a CPU of the task's mask
 *   lruvec_add_folio          any action but LRU_TAIL_INACTIVE (4)
 */
#include "common.bpf.h"

u64 checked, rej_ra, rej_slice, rej_preempt, rej_selcpu, rej_lru;

SEC("struct_ops/g_ra")
bool BPF_PROG(g_ra, unsigned long decision, struct readahead_control *ractl,
	      unsigned long req_count, unsigned long proposed,
	      unsigned long max_pages, bool async)
{
	__sync_fetch_and_add(&checked, 1);
	if (decision >= 1 && decision <= (proposed ? proposed : 1))
		return true;
	__sync_fetch_and_add(&rej_ra, 1);
	return false;
}

SEC("struct_ops/g_slice")
bool BPF_PROG(g_slice, unsigned int decision, struct task_struct *p,
	      unsigned int dflt)
{
	__sync_fetch_and_add(&checked, 1);
	if (decision >= 100000U && decision <= 100000000U)
		return true;
	__sync_fetch_and_add(&rej_slice, 1);
	return false;
}

SEC("struct_ops/g_preempt")
bool BPF_PROG(g_preempt, int decision, struct task_struct *p,
	      struct task_struct *curr, int wake_flags)
{
	__sync_fetch_and_add(&checked, 1);
	if (decision >= 0 && decision <= 2)
		return true;
	__sync_fetch_and_add(&rej_preempt, 1);
	return false;
}

SEC("struct_ops/g_selcpu")
bool BPF_PROG(g_selcpu, int decision, struct task_struct *p, int prev_cpu,
	      int wake_flags)
{
	__sync_fetch_and_add(&checked, 1);
	if (decision < 0)
		return true;
	if (decision < 64 && (p->cpus_mask.bits[0] >> decision) & 1)
		return true;
	__sync_fetch_and_add(&rej_selcpu, 1);
	return false;
}

SEC("struct_ops/g_lru")
bool BPF_PROG(g_lru, int decision, struct lruvec *lruvec, struct folio *folio)
{
	__sync_fetch_and_add(&checked, 1);
	if (decision != 4)
		return true;
	__sync_fetch_and_add(&rej_lru, 1);
	return false;
}

SEC(".struct_ops.link")
struct oqueue_guard_ra_window g_ra_ops = { .check = (void *)g_ra };
SEC(".struct_ops.link")
struct oqueue_guard_sched_task_slice g_slice_ops = { .check = (void *)g_slice };
SEC(".struct_ops.link")
struct oqueue_guard_sched_wakeup_may_preempt g_preempt_ops = {
	.check = (void *)g_preempt,
};
SEC(".struct_ops.link")
struct oqueue_guard_sched_select_cpu g_selcpu_ops = { .check = (void *)g_selcpu };
SEC(".struct_ops.link")
struct oqueue_guard_lruvec_add_folio g_lru_ops = { .check = (void *)g_lru };
