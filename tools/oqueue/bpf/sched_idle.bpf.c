// SPDX-License-Identifier: GPL-2.0
/*
 * scx_simple's wake-up placement as a zapOS policy, "sched_idle": a waking
 * or forking task goes to an idle CPU it may run on (its previous one if that
 * is idle), as scx_simple_select_cpu() does with scx_bpf_select_cpu_dfl();
 * when none is idle, Linux chooses.
 */
#include "common.bpf.h"

extern s32 bpf_oqueue_sched_idle_cpu(struct task_struct *p, s32 prev_cpu) __ksym;

u64 placed, default_choice;

SEC("struct_ops/select")
int BPF_PROG(select, struct task_struct *p, int prev_cpu, int wake_flags)
{
	s32 cpu = bpf_oqueue_sched_idle_cpu(p, prev_cpu);

	if (cpu < 0) {
		__sync_fetch_and_add(&default_choice, 1);
		return -1;
	}
	__sync_fetch_and_add(&placed, 1);
	return cpu;
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_select_cpu sched_idle_ops = {
	.replace = (void *)select,
	.policy = "sched_idle",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy sched_idle_policy = {
	.name = "sched_idle",
};
