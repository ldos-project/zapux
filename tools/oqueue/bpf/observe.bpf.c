// SPDX-License-Identifier: GPL-2.0
/*
 * Inline observers: sched_wakeup, a defined OQueue (entry elements), and
 * the exit OQueue of ra_window, whose elements carry whoever replaces it's
 * return value.
 */
#include "common.bpf.h"

u64 wakeups, wakeup_max_prio, wakeup_last_pid;
u64 ra_exits, ra_ret_sum, ra_ret_last;

SEC("struct_ops/on_wakeup")
void BPF_PROG(on_wakeup, const struct oqueue_fn_entry *e)
{
	/* OQUEUE_DEFINE(sched_wakeup, pid_t, pid, int, cpu, int, prio) */
	u64 prio = e->args[2];

	__sync_fetch_and_add(&wakeups, 1);
	wakeup_last_pid = e->args[0];
	if (prio > wakeup_max_prio)
		wakeup_max_prio = prio;
}

SEC("struct_ops/on_ra_exit")
void BPF_PROG(on_ra_exit, const struct oqueue_fn_exit *e)
{
	__sync_fetch_and_add(&ra_exits, 1);
	__sync_fetch_and_add(&ra_ret_sum, e->ret);
	ra_ret_last = e->ret;
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer wakeup_obs = {
	.entry = (void *)on_wakeup,
	.path = "fn.oqueue_tp_sched_wakeup.entry",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer ra_exit_obs = {
	.exit = (void *)on_ra_exit,
	.path = "fn.oqueue_replaceable_ra_window.exit",
};
