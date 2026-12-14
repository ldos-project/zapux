// SPDX-License-Identifier: GPL-2.0
/*
 * A replaceable and an OQueue of a module, samples/oqueue/oqueue_sample.ko:
 * replace sample_period, falling through to the module's default and
 * doubling it, and observe samples.oqueue.ticks, an OQueue with its own
 * element type, through elem().
 */
#include "common.bpf.h"

/* In the module's BTF, not vmlinux.h. */
struct oqueue_replacement_sample_period {
	unsigned int (*replace)(u64 seq, unsigned int period_ms);
	struct oqueue_replaceable *replaceable;
};

struct oqueue_sample_tick {
	u64 seq;
	u64 jiffies;
	u64 wakeups;
	u64 wakeups_cpu0;
};

extern unsigned int
oqueue_replaceable_sample_period(u64 seq, unsigned int period_ms) __ksym;

u64 period_calls, period_last;
u64 ticks, tick_size, tick_last_seq;

SEC("struct_ops/double_period")
unsigned int BPF_PROG(double_period, u64 seq, unsigned int period_ms)
{
	unsigned int p = oqueue_replaceable_sample_period(seq, period_ms) * 2;

	__sync_fetch_and_add(&period_calls, 1);
	period_last = p;
	return p;
}

SEC("struct_ops/on_tick")
void BPF_PROG(on_tick, const void *elem, u32 size)
{
	struct oqueue_sample_tick t;

	if (bpf_probe_read_kernel(&t, sizeof(t), elem))
		return;
	__sync_fetch_and_add(&ticks, 1);
	tick_size = size;
	tick_last_seq = t.seq;
}

SEC(".struct_ops.link")
struct oqueue_replacement_sample_period double_period_ops = {
	.replace = (void *)double_period,
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer tick_obs = {
	.elem = (void *)on_tick,
	.path = "samples.oqueue.ticks",
};
