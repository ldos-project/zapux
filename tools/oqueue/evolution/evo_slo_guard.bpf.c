// SPDX-License-Identifier: GPL-2.0
/*
 * Guards of the policy name EVO_POLICY ("evo"): installed before the first
 * candidate, they outlive every candidate of that name, and revoke
 * whichever one is active or warming up when the workload's health says so.
 * They watch the workload, not kernel invariants: a candidate can be legal
 * in every decision and still be bad for the application.
 *
 * lat_guard: an observer guard. An inline observer of vfs_read()'s exit
 *	OQueue, with timestamps, counts the reads of the workload (its comm is
 *	"evo_workload") and adds up their durations. Its tick(), every
 *	TICK_MS, takes the sums and revokes the policy if at least MIN_READS
 *	reads took more than SLO_MEAN_US on average.
 *
 * app_guard: a periodic guard. Its sleepable tick() polls the evo_app map,
 *	which the workload itself fills (evo_workload -m evo_app) with the
 *	latencies of its last interval, and revokes the policy once
 *	APP_BAD_TICKS fresh values in a row have a median above APP_SLO_US: a
 *	backstop for a policy so bad that most reads wait for the disk.
 *	(The median, not the p99: under vm-test's throttled disk every
 *	interval's p99 is one request's wait, about 1.1 ms, whatever the
 *	policy.)
 *
 * The defaults fit tools/oqueue/vm-test/evolution.sh's device, where Linux's
 * readahead gives a mean read latency of about 30 us in the sequential
 * phase and 125 us in the runs phase. The thresholds are compile-time
 * constants: oqbpf cannot set read-only data. Override them with
 * EVO_GUARD_FLAGS (see the Makefile).
 */
#include "common.bpf.h"

#ifndef EVO_POLICY
#define EVO_POLICY "evo"
#endif
#ifndef SLO_MEAN_US
#define SLO_MEAN_US	400
#endif
#ifndef MIN_READS
#define MIN_READS	100
#endif
#ifndef TICK_MS
#define TICK_MS		1000
#endif
#ifndef APP_SLO_US
#define APP_SLO_US	500
#endif
#ifndef APP_BAD_TICKS
#define APP_BAD_TICKS	3
#endif

extern int bpf_oqueue_revoke_policy(const char *reason__str,
				    struct bpf_prog_aux *aux) __ksym;

/* The same layout as evo_workload's struct evo_app. */
struct evo_app {
	u64 seq;
	u64 p50_us;
	u64 p99_us;
	u64 mbps;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct evo_app);
} evo_app SEC(".maps");

u64 reads, read_ns;
u64 ticks, last_reads, last_mean_us, app_seen, app_bad, app_last_p50;
u64 revokes, revoke_errs;

static const char lat_reason[] = "workload mean read latency over SLO";
static const char app_reason[] = "workload median latency over SLO";

static __always_inline bool is_workload(void)
{
	static const char want[] = "evo_workload";
	char comm[16];

	if (bpf_get_current_comm(comm, sizeof(comm)))
		return false;
	for (int i = 0; i < sizeof(want); i++)
		if (comm[i] != want[i])
			return false;
	return true;
}

static __always_inline void revoke(const char *reason)
{
	if (bpf_oqueue_revoke_policy(reason, NULL))
		revoke_errs++;
	else
		revokes++;
}

/* vfs_read() returned; e->duration is set since we asked for timestamps. */
SEC("struct_ops/on_read_exit")
void BPF_PROG(on_read_exit, const struct oqueue_fn_exit *e)
{
	if (!is_workload())
		return;
	__sync_fetch_and_add(&reads, 1);
	__sync_fetch_and_add(&read_ns, e->duration);
}

SEC("struct_ops/lat_tick")
void BPF_PROG(lat_tick)
{
	u64 n = __sync_lock_test_and_set(&reads, 0);
	u64 ns = __sync_lock_test_and_set(&read_ns, 0);

	ticks++;
	last_reads = n;
	last_mean_us = n ? ns / n / 1000 : 0;
	if (n >= MIN_READS && ns > n * SLO_MEAN_US * 1000ULL)
		revoke(lat_reason);
}

SEC("struct_ops.s/app_tick")
void BPF_PROG(app_tick)
{
	u32 zero = 0;
	struct evo_app *a = bpf_map_lookup_elem(&evo_app, &zero);

	if (!a || a->seq == app_seen)
		return;
	app_seen = a->seq;
	app_last_p50 = a->p50_us;
	if (a->p50_us <= APP_SLO_US) {
		app_bad = 0;
		return;
	}
	if (++app_bad >= APP_BAD_TICKS) {
		app_bad = 0;
		revoke(app_reason);
	}
}

SEC(".struct_ops.link")
struct oqueue_bpf_guard lat_guard = {
	.policy = EVO_POLICY,
	.exit = (void *)on_read_exit,
	.path = "fn.vfs_read.exit",
	.mode = OQUEUE_OBSERVER_INLINE | OQUEUE_OBSERVER_TIMESTAMPS,
	.tick = (void *)lat_tick,
	.period_ms = TICK_MS,
};

SEC(".struct_ops.link")
struct oqueue_bpf_guard app_guard = {
	.policy = EVO_POLICY,
	.tick = (void *)app_tick,
	.period_ms = TICK_MS,
};
