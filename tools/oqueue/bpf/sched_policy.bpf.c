// SPDX-License-Identifier: GPL-2.0
/*
 * A policy of sched_pick_fair_task and its decision guard: prefer the
 * tasks of one TGID, and revoke the policy once a task of another waits
 * too long. sched_config (target_tgid, guard_tgid, max_wait_ns) is set
 * through the map after loading (e.g. bpftool map update); while it is
 * zero, the default decides.
 */
#include "common.bpf.h"

#define SCHED_CANDIDATES 8

struct scheduler_config {
	__u32 target_tgid;
	__u32 guard_tgid;
	__u64 max_wait_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scheduler_config);
} sched_config SEC(".maps");

u64 preferred, overrides, guard_candidates, max_guard_wait_ns, guard_rejects;

static __always_inline struct scheduler_config *get_config(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&sched_config, &key);
}

static __always_inline void record_guard_wait(u64 wait_ns)
{
#pragma unroll
	for (int i = 0; i < 4; i++) {
		u64 old = max_guard_wait_ns;

		if (wait_ns <= old)
			break;
		if (__sync_val_compare_and_swap(&max_guard_wait_ns, old,
						wait_ns) == old)
			break;
	}
}

SEC("struct_ops/prefer_sched")
unsigned int BPF_PROG(prefer_sched,
		      struct oqueue_sched_candidates *candidates)
{
	struct scheduler_config *config = get_config();

	if (!config || !config->target_tgid ||
	    !candidates->nr || candidates->nr > SCHED_CANDIDATES ||
	    candidates->default_index >= candidates->nr)
		return candidates->default_index;

#pragma unroll
	for (int i = 0; i < SCHED_CANDIDATES; i++) {
		if (i >= candidates->nr)
			break;
		if (candidates->task[i].tgid != config->target_tgid)
			continue;
		__sync_fetch_and_add(&preferred, 1);
		if (i != candidates->default_index)
			__sync_fetch_and_add(&overrides, 1);
		return i;
	}
	return candidates->default_index;
}

SEC("struct_ops/guard_sched")
bool BPF_PROG(guard_sched, unsigned int decision,
	      struct oqueue_sched_candidates *candidates)
{
	struct scheduler_config *config = get_config();

	if (!config || decision >= candidates->nr ||
	    candidates->nr > SCHED_CANDIDATES) {
		__sync_fetch_and_add(&guard_rejects, 1);
		return false;
	}
	if (!config->guard_tgid || !config->max_wait_ns)
		return true;

#pragma unroll
	for (int i = 0; i < SCHED_CANDIDATES; i++) {
		if (i >= candidates->nr)
			break;
		if (candidates->task[i].tgid != config->guard_tgid)
			continue;
		__sync_fetch_and_add(&guard_candidates, 1);
		record_guard_wait(candidates->task[i].wait_ns);
		if (candidates->task[i].wait_ns >= config->max_wait_ns) {
			__sync_fetch_and_add(&guard_rejects, 1);
			return false;
		}
	}
	return true;
}

SEC(".struct_ops.link")
struct oqueue_replacement_sched_pick_fair_task prefer_ops = {
	.replace = (void *)prefer_sched,
	.policy = "prefer_sched",
};

SEC(".struct_ops.link")
struct oqueue_guard_sched_pick_fair_task wait_guard_ops = {
	.check = (void *)guard_sched,
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy prefer_sched_policy = {
	.name = "prefer_sched",
};
