// SPDX-License-Identifier: GPL-2.0
/*
 * Observers joining application intent (fn.oqueue_tp_app_signal.entry,
 * from samples/oqueue/oqueue_app_signal.c) with scheduler events: for each
 * thread with a live lease, the delay from wakeup to running, and whether
 * a latency-sensitive thread over its objective was delayed. An observer
 * of should_proactive_compact_node counts the proactive compactions that
 * start while such a thread is in distress.
 *
 * Built as app_trace.bpf.o (observers only) and, with APP_QUIET, as
 * app_quiet.bpf.o, which also replaces should_proactive_compact_node with a
 * bounded gate (app_gate.h): Linux's decision, deferred at most twice in a
 * row while the evidence is fresh, then a cooldown.
 */
#include "common.bpf.h"
#ifdef APP_QUIET
#include "app_gate.h"
#endif

#ifndef APP_OBSERVER_MODE
#define APP_OBSERVER_MODE OQUEUE_OBSERVER_INLINE
#endif

struct app_state {
	u64 cookie;
	u64 expires_ns;
	u64 slo_ns;
	u64 latency_ns;
	u64 wake_ns;
	u32 phase;
	u32 pad;
#ifdef APP_QUIET
	u64 generation;
#endif
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, u32);
	__type(value, struct app_state);
} apps SEC(".maps");

u64 app_signals, app_registrations, app_idle, stale_idle, map_errors;
u64 sched_wakeups, sched_dispatches, sched_slow, sched_delay_sum_ns;
u64 sched_delay_max_ns, expired_signals;
u64 compact_checks, compact_allowed, compact_would_defer;
u64 distress_until_ns;
u64 distress_cookie, distress_lock, candidate_contention;
u32 distress_tid;

#ifdef APP_QUIET
/* A single shared budget is conservative across nodes: never per-CPU budgets.
 * CAS serializes signal/map publication, scheduler candidates and gate
 * state, without spinning in scheduler hooks.
 * Unlike bpf_spin_lock, this lock permits map helpers; all exits release it.
 * A contended signal still advances the generation, invalidating old evidence.
 */
u64 app_generation, distress_generation, distress_observed_ns;
u64 gate_calls, gate_default_true, gate_deferred, gate_passthrough;
u64 gate_forced_allow, gate_cooldown, gate_stale, gate_contention;
struct app_gate_state gate_state;
#define APP_EVIDENCE_MAX_AGE_NS 250000000ULL

extern bool
oqueue_replaceable_should_proactive_compact_node(pg_data_t *pgdat) __ksym;
#endif

/* Contention can lose a diagnostic maximum update, never authorize an action. */
static void max_stat(u64 *value, u64 candidate)
{
	u64 old = *value;
	int i;

	for (i = 0; i < 4 && old < candidate; i++) {
		u64 seen = __sync_val_compare_and_swap(value, old, candidate);

		if (seen == old)
			break;
		old = seen;
	}
}

SEC("struct_ops/app_signal")
void BPF_PROG(app_signal, const struct oqueue_fn_entry *a)
{
	u32 tid = a->args[0];
	struct app_state *old, next = {
		.cookie = a->args[1],
		.phase = a->args[2],
		.slo_ns = a->args[3],
		.latency_ns = a->args[4],
		.expires_ns = a->args[5],
	};
#ifdef APP_QUIET
	bool preserve_candidate = false;
#endif

	__sync_fetch_and_add(&app_signals, 1);
#ifdef APP_QUIET
	next.generation = __sync_fetch_and_add(&app_generation, 1) + 1;
	if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
		__sync_fetch_and_add(&candidate_contention, 1);
		return;
	}
	/* Renew a matching violation without refreshing the scheduler timestamp.
	 * Phase/identity/improvement/expiry or any intervening lost signal breaks
	 * the generation chain and requires a new scheduler observation.
	 */
	old = bpf_map_lookup_elem(&apps, &tid);
	if (old && tid == distress_tid && old->cookie == next.cookie &&
	    next.cookie == distress_cookie && old->phase == 1 && next.phase == 1 &&
	    old->slo_ns && old->latency_ns > old->slo_ns &&
	    next.slo_ns && next.latency_ns > next.slo_ns &&
	    a->ts < old->expires_ns && a->ts < next.expires_ns &&
	    a->ts < distress_until_ns &&
	    old->generation == distress_generation &&
	    old->generation + 1 == next.generation)
		preserve_candidate = true;
#endif
	if (!next.phase) {
		old = bpf_map_lookup_elem(&apps, &tid);
		if (!old)
			goto out;
		/* A delayed close of a recycled TID must not remove its new owner. */
		if (old->cookie != next.cookie) {
			__sync_fetch_and_add(&stale_idle, 1);
			goto out;
		}
		if (bpf_map_delete_elem(&apps, &tid))
			__sync_fetch_and_add(&map_errors, 1);
		else
			__sync_fetch_and_add(&app_idle, 1);
		goto out;
	}
	if (bpf_map_update_elem(&apps, &tid, &next, BPF_ANY))
		__sync_fetch_and_add(&map_errors, 1);
	else {
		__sync_fetch_and_add(&app_registrations, 1);
#ifdef APP_QUIET
		if (preserve_candidate)
			distress_generation = next.generation;
#endif
	}
out:
#ifdef APP_QUIET
	__sync_lock_test_and_set(&distress_lock, 0);
#endif
	return;
}

SEC("struct_ops/app_wakeup")
void BPF_PROG(app_wakeup, const struct oqueue_fn_entry *a)
{
	u32 tid = a->args[0]; /* Target TID, NOT a->pid (the waker). */
	struct app_state *s;

#ifdef APP_QUIET
	if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
		__sync_fetch_and_add(&candidate_contention, 1);
		return;
	}
#endif
	s = bpf_map_lookup_elem(&apps, &tid);
	if (!s)
		goto out;
	if (a->ts >= s->expires_ns) {
		__sync_fetch_and_add(&expired_signals, 1);
		goto out;
	}
	__sync_fetch_and_add(&sched_wakeups, 1);
	__sync_val_compare_and_swap(&s->wake_ns, 0, a->ts);
out:
#ifdef APP_QUIET
	__sync_lock_test_and_set(&distress_lock, 0);
#endif
	return;
}

SEC("struct_ops/app_switch")
void BPF_PROG(app_switch, const struct oqueue_fn_entry *a)
{
	u32 tid = a->args[1];
	struct app_state *s;
	u64 wake, delay;

#ifdef APP_QUIET
	if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
		__sync_fetch_and_add(&candidate_contention, 1);
		return;
	}
#endif
	s = bpf_map_lookup_elem(&apps, &tid);
	if (!s)
		goto out;
	if (a->ts >= s->expires_ns) {
		__sync_fetch_and_add(&expired_signals, 1);
		goto out;
	}
	wake = __sync_lock_test_and_set(&s->wake_ns, 0);
	if (!wake || wake > a->ts)
		goto out;
	delay = a->ts - wake;
	__sync_fetch_and_add(&sched_dispatches, 1);
	__sync_fetch_and_add(&sched_delay_sum_ns, delay);
	max_stat(&sched_delay_max_ns, delay);
	if (s->phase == 1 && s->slo_ns && delay > s->slo_ns / 4) {
		__sync_fetch_and_add(&sched_slow, 1);
		if (s->latency_ns > s->slo_ns) {
#ifdef APP_QUIET
			/* A lost/renewed signal cannot revive an older map record. */
			if (s->generation != __sync_fetch_and_add(&app_generation, 0))
				goto out;
#else
			/* Keep one diagnostic candidate, never block a scheduler event. */
			if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
				__sync_fetch_and_add(&candidate_contention, 1);
				return;
			}
#endif
			distress_tid = tid;
			distress_cookie = s->cookie;
			distress_until_ns = s->expires_ns;
#ifdef APP_QUIET
			distress_generation = s->generation;
			distress_observed_ns = a->ts;
#else
			__sync_lock_test_and_set(&distress_lock, 0);
#endif
		}
	}
out:
#ifdef APP_QUIET
	__sync_lock_test_and_set(&distress_lock, 0);
#endif
	return;
}

SEC("struct_ops/app_compaction")
void BPF_PROG(app_compaction, const struct oqueue_fn_exit *a)
{
	struct app_state *s;
	u64 cookie, until;
	u32 tid;

	__sync_fetch_and_add(&compact_checks, 1);
	if (!a->ret)
		return;
	__sync_fetch_and_add(&compact_allowed, 1);
	/* Diagnostic only: never changes the decision or requests compaction. */
	if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
		__sync_fetch_and_add(&candidate_contention, 1);
		return;
	}
	tid = distress_tid;
	cookie = distress_cookie;
	until = distress_until_ns;
	__sync_lock_test_and_set(&distress_lock, 0);
	s = bpf_map_lookup_elem(&apps, &tid);
	if (s && s->cookie == cookie && s->phase == 1 && s->slo_ns &&
	    s->latency_ns > s->slo_ns && a->ts < s->expires_ns && a->ts < until)
		__sync_fetch_and_add(&compact_would_defer, 1);
}

#ifdef APP_QUIET
SEC("struct_ops/app_quiet")
bool BPF_PROG(app_quiet, pg_data_t *pgdat)
{
	/* Preserve Linux's predicate and all kcompactd bookkeeping around it. */
	bool linux_default = oqueue_replaceable_should_proactive_compact_node(pgdat);
	struct app_state *s;
	enum app_gate_verdict verdict;
	u64 now;
	bool fresh;
	u32 tid;

	__sync_fetch_and_add(&gate_calls, 1);
	if (!linux_default)
		return false;
	__sync_fetch_and_add(&gate_default_true, 1);
	if (__sync_val_compare_and_swap(&distress_lock, 0, 1)) {
		__sync_fetch_and_add(&gate_contention, 1);
		__sync_fetch_and_add(&gate_passthrough, 1);
		return true;
	}
	now = bpf_ktime_get_ns();
	tid = distress_tid;
	s = bpf_map_lookup_elem(&apps, &tid);
	fresh = s && s->cookie == distress_cookie && s->phase == 1 &&
		s->slo_ns && s->latency_ns > s->slo_ns &&
		now < s->expires_ns && now < distress_until_ns &&
		distress_observed_ns <= now &&
		now - distress_observed_ns < APP_EVIDENCE_MAX_AGE_NS &&
		s->generation == distress_generation &&
		distress_generation == __sync_fetch_and_add(&app_generation, 0);
	if (!fresh)
		__sync_fetch_and_add(&gate_stale, 1);
	verdict = app_gate_decide(&gate_state, linux_default, fresh, now);
	__sync_lock_test_and_set(&distress_lock, 0);
	if (verdict == APP_GATE_DEFER) {
		__sync_fetch_and_add(&gate_deferred, 1);
		return false;
	}
	__sync_fetch_and_add(&gate_passthrough, 1);
	if (verdict == APP_GATE_FORCED_ALLOW)
		__sync_fetch_and_add(&gate_forced_allow, 1);
	if (verdict == APP_GATE_COOLDOWN_ALLOW)
		__sync_fetch_and_add(&gate_cooldown, 1);
	return true;
}
#endif

SEC(".struct_ops.link")
struct oqueue_bpf_observer app_signal_obs = {
	.entry = (void *)app_signal,
	.mode = APP_OBSERVER_MODE | OQUEUE_OBSERVER_TIMESTAMPS,
	.path = "fn.oqueue_tp_app_signal.entry",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer app_wakeup_obs = {
	.entry = (void *)app_wakeup,
	.mode = APP_OBSERVER_MODE | OQUEUE_OBSERVER_TIMESTAMPS,
	.path = "fn.oqueue_tp_sched_wakeup.entry",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer app_switch_obs = {
	.entry = (void *)app_switch,
	.mode = APP_OBSERVER_MODE | OQUEUE_OBSERVER_TIMESTAMPS,
	.path = "fn.oqueue_tp_sched_switch.entry",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer app_compaction_obs = {
	.exit = (void *)app_compaction,
	.mode = APP_OBSERVER_MODE | OQUEUE_OBSERVER_TIMESTAMPS,
	.path = "fn.oqueue_replaceable_should_proactive_compact_node.exit",
};

#ifdef APP_QUIET
SEC(".struct_ops.link")
struct oqueue_replacement_should_proactive_compact_node app_quiet_ops = {
	.replace = (void *)app_quiet,
	.policy = "app_quiet",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy app_quiet_policy = {
	.name = "app_quiet",
};
#endif
