// SPDX-License-Identifier: GPL-2.0
/*
 * Guards of the policy "double" (policy_double.bpf.c), struct
 * oqueue_bpf_guard maps: trusted code that is not part of the policy, is
 * installed before it, and revokes it on a condition across decisions.
 *
 * Two guard maps share their state in maps: an observer of ra_window's
 * entries keeps, per CPU, the window the kernel proposed, and an observer
 * of its exits counts the decisions that returned more than that. The
 * second map's sleepable tick() takes the count every 100 ms, and revokes
 * the policy if more than eight decisions in that time enlarged the
 * window: one such decision is a tuning choice, a run of them is not.
 *
 * With -DPGUARD_TICK, only a tick() that revokes the policy on its third
 * call, whatever it does: a periodic guard on its own. With -DPGUARD_ANY
 * as well, it guards every policy (the name "*"), and ticks every 500 ms.
 */
#include "common.bpf.h"

extern int bpf_oqueue_revoke_policy(const char *reason__str,
				    struct bpf_prog_aux *aux) __ksym;

u64 ticks, revokes, revoke_errs;

#ifdef PGUARD_TICK

static const char reason[] = "third tick";

SEC("struct_ops.s/tick")
void BPF_PROG(tick)
{
	if (__sync_add_and_fetch(&ticks, 1) != 3)
		return;
	if (bpf_oqueue_revoke_policy(reason, NULL))
		revoke_errs++;
	else
		revokes++;
}

SEC(".struct_ops.link")
#ifdef PGUARD_ANY
struct oqueue_bpf_guard tick_guard = {
	.policy = "*",
	.tick = (void *)tick,
	.period_ms = 500,
};
#else
struct oqueue_bpf_guard tick_guard = {
	.policy = "double",
	.tick = (void *)tick,
	.period_ms = 100,
};
#endif

#else

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} proposed SEC(".maps");

u64 entries, exits, enlarged, oversized;

static const char reason[] = "more than 8 enlarged windows in 100 ms";

/* ra_window(ractl, req_count, proposed, max_pages, async) */
SEC("struct_ops/on_entry")
void BPF_PROG(on_entry, const struct oqueue_fn_entry *e)
{
	u32 zero = 0;
	u64 *p = bpf_map_lookup_elem(&proposed, &zero);

	__sync_fetch_and_add(&entries, 1);
	if (p)
		*p = e->args[2];
}

SEC("struct_ops/on_exit")
void BPF_PROG(on_exit, const struct oqueue_fn_exit *e)
{
	u32 zero = 0;
	u64 *p = bpf_map_lookup_elem(&proposed, &zero);

	__sync_fetch_and_add(&exits, 1);
	if (p && *p && e->ret > *p) {
		__sync_fetch_and_add(&oversized, 1);
		__sync_fetch_and_add(&enlarged, 1);
	}
}

SEC("struct_ops.s/tick")
void BPF_PROG(tick)
{
	u64 n = __sync_lock_test_and_set(&oversized, 0);

	__sync_fetch_and_add(&ticks, 1);
	if (n <= 8)
		return;
	if (bpf_oqueue_revoke_policy(reason, NULL))
		revoke_errs++;
	else
		revokes++;
}

SEC(".struct_ops.link")
struct oqueue_bpf_guard entry_guard = {
	.policy = "double",
	.entry = (void *)on_entry,
	.path = "fn.oqueue_replaceable_ra_window.entry",
};

SEC(".struct_ops.link")
struct oqueue_bpf_guard exit_guard = {
	.policy = "double",
	.exit = (void *)on_exit,
	.path = "fn.oqueue_replaceable_ra_window.exit",
	.tick = (void *)tick,
	.period_ms = 100,
};

#endif
