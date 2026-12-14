/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The gate of app_quiet.bpf.o: whether proactive compaction may start while
 * a latency-sensitive thread is over its objective. Pure decision logic:
 * the caller supplies u64, u32 and bool and holds its lock.
 */
#ifndef OQUEUE_APP_GATE_H
#define OQUEUE_APP_GATE_H

struct app_gate_state {
	u64 window_started_ns;
	u64 cooldown_until_ns;
	u32 consecutive;
	u32 pad;
};

enum app_gate_verdict {
	APP_GATE_DEFAULT_FALSE = 0,
	APP_GATE_ALLOW = 1,
	APP_GATE_DEFER = 2,
	APP_GATE_FORCED_ALLOW = 3,
	APP_GATE_COOLDOWN_ALLOW = 4,
};

static inline enum app_gate_verdict
app_gate_decide(struct app_gate_state *s, bool linux_default, bool fresh, u64 now)
{
	if (!linux_default)
		return APP_GATE_DEFAULT_FALSE;
	if (!fresh) {
		if (s->consecutive) {
			s->window_started_ns = 0;
			s->consecutive = 0;
			s->cooldown_until_ns = now + 2000000000ULL;
			if (s->cooldown_until_ns < now)
				s->cooldown_until_ns = ~(u64)0;
		}
		return APP_GATE_ALLOW;
	}
	if (now < s->cooldown_until_ns)
		return APP_GATE_COOLDOWN_ALLOW;
	if (s->consecutive >= 2 ||
	    (s->consecutive && (now < s->window_started_ns ||
			       now - s->window_started_ns >= 750000000ULL))) {
		s->window_started_ns = 0;
		s->consecutive = 0;
		s->cooldown_until_ns = now + 2000000000ULL;
		if (s->cooldown_until_ns < now)
			s->cooldown_until_ns = ~(u64)0;
		return APP_GATE_FORCED_ALLOW;
	}
	if (!s->consecutive)
		s->window_started_ns = now;
	s->consecutive++;
	return APP_GATE_DEFER;
}

#endif /* OQUEUE_APP_GATE_H */
