// SPDX-License-Identifier: GPL-2.0
/*
 * scx_simple's time slice as a zapOS policy, "sched_slice": every task asks
 * for 20 ms (SCX_SLICE_DFL) instead of Linux's base slice of about 2 ms.
 * With sched_nopreempt, this is what makes EEVDF behave like scx_simple on
 * schbench.
 */
#include "common.bpf.h"

#define SLICE_NS	(20U * 1000 * 1000)

u64 asked;

SEC("struct_ops/slice")
unsigned int BPF_PROG(slice, struct task_struct *p, unsigned int dflt)
{
	__sync_fetch_and_add(&asked, 1);
	return SLICE_NS;
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_task_slice sched_slice_ops = {
	.replace = (void *)slice,
	.policy = "sched_slice",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy sched_slice_policy = {
	.name = "sched_slice",
};
