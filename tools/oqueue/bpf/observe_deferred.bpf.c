// SPDX-License-Identifier: GPL-2.0
/* Deferred byte snapshots of samples/oqueue/oqueue_sample.ko's ticks. */
#include "common.bpf.h"

struct observer_tick {
	u64 seq;
	u64 jiffies;
	u64 wakeups;
	u64 wakeups_cpu0;
};

u64 ordinary_calls, ordinary_last_seq, ordinary_bad_size, ordinary_bad_order;
u64 sleepable_calls, sleepable_last_seq, sleepable_bad_size;
u64 sleepable_bad_order, sleepable_copy_faults, sleepable_copy_success;
u64 ordinary_entries, ordinary_exits, sleepable_entries, sleepable_exits;

SEC("struct_ops/deferred_entry")
void BPF_PROG(deferred_entry, const struct oqueue_fn_entry *entry)
{
	ordinary_entries++;
}

SEC("struct_ops/deferred_exit")
void BPF_PROG(deferred_exit, const struct oqueue_fn_exit *exit)
{
	ordinary_exits++;
}

SEC("struct_ops.s/sleepable_entry")
void BPF_PROG(sleepable_entry, const struct oqueue_fn_entry *entry)
{
	sleepable_entries++;
}

SEC("struct_ops.s/sleepable_exit")
void BPF_PROG(sleepable_exit, const struct oqueue_fn_exit *exit)
{
	sleepable_exits++;
}

SEC("struct_ops/deferred_tick")
void BPF_PROG(deferred_tick, const void *elem, u32 size)
{
	struct observer_tick tick;

	if (size != sizeof(tick)) {
		ordinary_bad_size++;
		return;
	}
	if (bpf_probe_read_kernel(&tick, sizeof(tick), elem))
		return;
	if (ordinary_calls && tick.seq <= ordinary_last_seq)
		ordinary_bad_order++;
	ordinary_last_seq = tick.seq;
	ordinary_calls++;
}

SEC("struct_ops.s/sleepable_tick")
void BPF_PROG(sleepable_tick, const void *elem, u32 size)
{
	struct observer_tick tick;
	u64 value;
	long ret;

	if (size != sizeof(tick)) {
		sleepable_bad_size++;
		return;
	}
	if (bpf_probe_read_kernel(&tick, sizeof(tick), elem))
		return;
	if (sleepable_calls && tick.seq <= sleepable_last_seq)
		sleepable_bad_order++;
	sleepable_last_seq = tick.seq;
	/* The scalar is a snapshot, not a retained kernel pointer. The low
	 * tick sequence is not a user mapping, so EFAULT is expected. This
	 * exercises a genuinely sleepable helper, not proof of actual sleep;
	 * the native observer regression supplies the latter.
	 */
	ret = bpf_copy_from_user(&value, sizeof(value), (const void *)tick.seq);
	if (ret)
		sleepable_copy_faults++;
	else
		sleepable_copy_success++;
	sleepable_calls++;
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer deferred_tick_obs = {
	.elem = (void *)deferred_tick,
	.path = "samples.oqueue.ticks",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer sleepable_tick_obs = {
	.elem_sleepable = (void *)sleepable_tick,
	.path = "samples.oqueue.ticks",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer deferred_entry_obs = {
	.entry = (void *)deferred_entry,
	.path = "fn.oqueue_sample_work.entry",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer deferred_exit_obs = {
	.exit = (void *)deferred_exit,
	.path = "fn.oqueue_sample_work.exit",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer sleepable_entry_obs = {
	.entry_sleepable = (void *)sleepable_entry,
	.path = "fn.oqueue_sample_work.entry",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer sleepable_exit_obs = {
	.exit_sleepable = (void *)sleepable_exit,
	.path = "fn.oqueue_sample_work.exit",
	.mode = OQUEUE_OBSERVER_DEFERRED,
};
