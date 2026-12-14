// SPDX-License-Identifier: GPL-2.0
/*
 * scx_simple's other trait as a zapOS policy, "sched_nopreempt": a task that
 * wakes up does not preempt the running one; the running task is only
 * preempted when its slice runs out. sched_ext's scx_simple has no wakeup
 * preemption, and that, more than its global queue or its vtime order, is what
 * keeps a lock holder from being preempted in a workload like schbench's.
 */
#include "common.bpf.h"

u64 asked;

SEC("struct_ops/may_preempt")
int BPF_PROG(may_preempt, struct task_struct *p, struct task_struct *curr,
	     int wake_flags)
{
	__sync_fetch_and_add(&asked, 1);
	return 0;
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_wakeup_may_preempt sched_nopreempt_ops = {
	.replace = (void *)may_preempt,
	.policy = "sched_nopreempt",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy sched_nopreempt_policy = {
	.name = "sched_nopreempt",
};
