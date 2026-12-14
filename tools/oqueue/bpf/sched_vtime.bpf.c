// SPDX-License-Identifier: GPL-2.0
/*
 * scx_simple's weighted-vtime scheduling as a zapOS policy, "sched_vtime":
 * among the eligible tasks of a CPU's runqueue, run the one that has used
 * the least CPU time (sched_ext's scx_simple does the same over one global
 * queue, with p->scx.dsq_vtime).
 *
 * The time a task has used is charged from the sched_switch OQueue: an inline
 * observer adds the time since a task was switched in to its vtime when it is
 * switched out. A task that has slept longer than one slice is not credited
 * more than a slice, as in scx_simple (vtime_now - SLICE).
 *
 * Differences from scx_simple: the
 * choice is only among the tasks EEVDF finds eligible on this CPU's runqueue
 * (the kernel decides which CPU a task is on, and there is no global queue),
 * the weight is not read (every task is charged as nice 0), and the slice is
 * EEVDF's.
 */
#include "common.bpf.h"

#define SCHED_CANDIDATES	8
#define SLICE_NS	(20ULL * 1000 * 1000)

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u64);
} vtime SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u64);
} last_in SEC(".maps");

u64 vtime_now, picks, overrides, switches;

static __always_inline u64 task_vtime(u32 pid)
{
	u64 *v = bpf_map_lookup_elem(&vtime, &pid);
	u64 now = vtime_now;

	if (!v)
		return now;
	if (*v + SLICE_NS < now)
		return now - SLICE_NS;
	return *v;
}

SEC("struct_ops/on_switch")
void BPF_PROG(on_switch, const struct oqueue_fn_entry *e)
{
	/* OQUEUE_EVENT(sched_switch, pid_t, prev_pid, pid_t, next_pid, ...) */
	u32 prev = e->args[0], next = e->args[1];
	u64 now = bpf_ktime_get_ns();
	u64 *in, v;

	__sync_fetch_and_add(&switches, 1);
	if (prev) {
		in = bpf_map_lookup_elem(&last_in, &prev);
		if (in) {
			v = task_vtime(prev) + (now - *in);
			bpf_map_update_elem(&vtime, &prev, &v, BPF_ANY);
			bpf_map_delete_elem(&last_in, &prev);
		}
	}
	if (next) {
		bpf_map_update_elem(&last_in, &next, &now, BPF_ANY);
		v = task_vtime(next);
		bpf_map_update_elem(&vtime, &next, &v, BPF_ANY);
		if (v > vtime_now)
			vtime_now = v;
	}
}

SEC("struct_ops/pick")
unsigned int BPF_PROG(pick, struct oqueue_sched_candidates *c)
{
	unsigned int best = c->default_index, i;
	u64 best_v = ~0ULL;

	if (!c->nr || c->nr > SCHED_CANDIDATES ||
	    c->default_index >= c->nr)
		return c->default_index;
#pragma unroll
	for (i = 0; i < SCHED_CANDIDATES; i++) {
		u64 v;

		if (i >= c->nr)
			break;
		v = task_vtime(c->task[i].pid);
		if (v < best_v || (v == best_v && i == c->default_index)) {
			best_v = v;
			best = i;
		}
	}
	__sync_fetch_and_add(&picks, 1);
	if (best != c->default_index)
		__sync_fetch_and_add(&overrides, 1);
	return best;
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer sched_vtime_obs = {
	.entry = (void *)on_switch,
	.path = "fn.oqueue_tp_sched_switch.entry",
};

SEC(".struct_ops.link")
struct oqueue_replacement_sched_pick_fair_task sched_vtime_ops = {
	.replace = (void *)pick,
	.policy = "sched_vtime",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy sched_vtime_policy = {
	.name = "sched_vtime",
};
