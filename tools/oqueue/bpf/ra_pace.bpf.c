// SPDX-License-Identifier: GPL-2.0
/*
 * Pace-aware readahead as a BPF policy: the BPF form of
 * samples/oqueue/oqueue_prefetch_pace.c, one policy of two replacements and
 * three observers.
 *
 * Linux ramps a sequential reader's readahead window up to the maximum
 * whatever the reader's pace, and sizes the first window from the request
 * alone. Pages read ahead wait in the page cache until the reader gets to
 * them, so for a reader that sleeps between small reads, or when memory is
 * short, much of the window is evicted unread and read again. This policy
 * sizes the window from three signals the readahead code never sees:
 *
 *  - how often the reader is scheduled out: an inline observer on
 *    sched_switch (count_switch_out) counts each task's switch-outs and
 *    keeps the mean time between its switch-ins, its cycle;
 *  - how long a read takes to complete: a deferred observer on
 *    block_rq_complete (track_blk_latency) keeps a window of recent read
 *    latencies per CPU and publishes the upper quartile. It is deferred
 *    because it sorts, and it tolerates the delay and the order of its
 *    samples;
 *  - where the CPUs' frequency is heading: a weak observer of
 *    cpufreq_driver_fast_switch(policy, target_freq) (struct
 *    oqueue_bpf_weak_observer "pace_freq"), the power subsystem's call that
 *    sets a CPU's frequency, which governors make at scheduler-tick rate on
 *    every CPU. The policy's own thread (struct oqueue_bpf_thread,
 *    track_freq) polls it every POLL_MS, draining the calls still in the
 *    OQueue's per-CPU histories with bpf_oqueue_weak_next(). The producers
 *    never wait for it, and it tolerates the calls it misses: only the
 *    mean target of the recent ones matters.
 *
 * A reader's pace is the pages it advanced per scheduling cycle between two
 * decisions. The window that hides a read is that pace times the cycles a
 * read takes to complete, plus margin_cycles, at least min_pages and never
 * more than Linux's. The pace was measured at the frequencies of the past,
 * so the window is scaled by the mean recent target frequency over the
 * highest seen, at least half: a reader on CPUs being slowed will consume
 * pages more slowly than it did.
 *
 *  - pace_next ramps the window only as fast as the reader's pace
 *    justifies. Its caller keeps the larger of the current window and the
 *    result, so a slow reader's window is held, not shrunk; a reader not
 *    switched out since its last decision keeps Linux's ramp;
 *  - pace_init starts a new stream at Linux's window, or for a task with a
 *    known pace at that pace's window.
 *
 * The observer, weak observer and thread maps name the policy, so they are
 * its members: attached, and the thread started, when it starts (warming
 * up or active), and stopped with its replacements. A policy that warms up
 * has the frequency trend warm by the time it takes over.
 *
 * BPF cannot define an OQueue, so the block observer reads
 * block_rq_complete directly instead of through a blk_lat queue.
 *
 * Load with: oqbpf ra_pace.bpf.o
 * mode=0 (the rodata below) attaches everything but returns Linux's
 * windows, to measure the cost of observing and replacing.
 */
#include "common.bpf.h"
#include "weak.bpf.h"

extern unsigned long
oqueue_replaceable_get_next_ra_size(struct file_ra_state *ra,
				   unsigned long max) __ksym;

extern unsigned long
oqueue_replaceable_get_init_ra_size(unsigned long size, unsigned long max) __ksym;

const volatile int mode = 1;
const volatile u64 min_pages = 4;
const volatile u64 margin_cycles = 1;

/* Milliseconds between polls of the frequency observer. */
#define POLL_MS		100

u64 nr_decisions, nr_resized;
/* Upper quartile of recent block read latencies. */
u64 read_lat_ns;
/* Mean recent target frequency over the highest seen, times 16: 8 to 16. */
u64 freq_scale16 = 16;

/*
 * Per-task state, in a table indexed by a hash of the PID. Inline observers
 * cannot lock, so a collision hands the slot to the newer task, and
 * observers on different CPUs may race on a slot: both only make the
 * estimates noisier.
 */
#define PF_TASK_BITS	12

struct pf_task {
	/* Written by the sched_switch observer. */
	u32	pid;
	u64	last_in_ns;
	/* Mean time from one switch-in to the next, EWMA with weight 1/8. */
	u64	cycle_ns;
	/* Switch-outs since the slot was claimed. */
	u64	cycles;

	/* Written by the task itself, in the replacements. */
	/* Identifies the stream; never dereferenced. */
	u64	ra;
	u64	last_start;
	u64	last_cycles;
	/* Pages per cycle, times 16, EWMA with weight 1/4. */
	u64	ppc16;
};

struct pf_task tasks[1 << PF_TASK_BITS];

static __always_inline struct pf_task *pf_task(u32 pid)
{
	return &tasks[((pid * 0x9e3779b1U) >> (32 - PF_TASK_BITS)) &
		      ((1 << PF_TASK_BITS) - 1)];
}

/* Inline observer of sched_switch(prev_pid, next_pid, ...). */
SEC("struct_ops/count_switch_out")
void BPF_PROG(count_switch_out, const struct oqueue_fn_entry *e)
{
	u32 prev_pid = e->args[0], next_pid = e->args[1];
	u64 now = bpf_ktime_get_ns();
	struct pf_task *t;
	u64 d;

	if (prev_pid) {
		t = pf_task(prev_pid);
		if (t->pid != prev_pid) {
			t->last_in_ns = 0;
			t->cycle_ns = 0;
			t->ra = 0;
			t->pid = prev_pid;
		}
		t->cycles++;
	}
	if (next_pid) {
		t = pf_task(next_pid);
		if (t->pid != next_pid)
			return;
		if (t->last_in_ns && now > t->last_in_ns) {
			d = now - t->last_in_ns;
			t->cycle_ns = t->cycle_ns ?
				t->cycle_ns - (t->cycle_ns >> 3) + (d >> 3) : d;
		}
		t->last_in_ns = now;
	}
}

#define PF_LAT_SAMPLES	32

struct lat_ring {
	u64	s[PF_LAT_SAMPLES];
	u32	next;
	u32	n;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct lat_ring);
} lat_rings SEC(".maps");

/*
 * Deferred observer of block_rq_complete(dev, sector, bytes, op, error,
 * latency_ns). The ring is its CPU's, and deferred callbacks do not
 * preempt each other, so it needs no lock.
 */
SEC("struct_ops/track_blk_latency")
void BPF_PROG(track_blk_latency, const struct oqueue_fn_entry *e)
{
	u64 op = e->args[3], error = e->args[4], lat = e->args[5];
	u64 sorted[PF_LAT_SAMPLES] = {};
	struct lat_ring *r;
	u32 zero = 0, i, j, n;
	u64 v;

	if (op != 0 /* REQ_OP_READ */ || error)
		return;
	r = bpf_map_lookup_elem(&lat_rings, &zero);
	if (!r)
		return;
	r->s[r->next & (PF_LAT_SAMPLES - 1)] = lat;
	r->next = (r->next + 1) % PF_LAT_SAMPLES;
	if (r->n < PF_LAT_SAMPLES)
		r->n++;
	n = r->n;

	/* Insertion sort of this CPU's recent samples. */
	for (i = 0; i < PF_LAT_SAMPLES; i++) {
		if (i >= n)
			break;
		v = r->s[i];
		for (j = i; j > 0 && j < PF_LAT_SAMPLES; j--) {
			if (sorted[j - 1] <= v)
				break;
			sorted[j] = sorted[j - 1];
		}
		if (j < PF_LAT_SAMPLES)
			sorted[j] = v;
	}
	/* The upper quartile: a read is hidden when its slow ones are. */
	/* n <= PF_LAT_SAMPLES: the mask only shows the verifier the bound. */
	i = (n * 3 / 4) & (PF_LAT_SAMPLES - 1);
	read_lat_ns = sorted[i];
}

SEC(".struct_ops.link")
struct oqueue_bpf_weak_observer freq_hist = {
	.name = "pace_freq",
	.path = "fn.cpufreq_driver_fast_switch.entry",
	.policy = "prefetch_pace",
};

static const char freq_name[] = "pace_freq";

/* The handle of freq_hist, and the highest target seen. */
u32 freq_handle;
u32 max_khz;
u64 freq_lost;

/* Calls to drain in one poll: the histories' length times the CPUs. */
#define MAX_POLL	4096

struct drain {
	struct oqueue_fn_entry	e;
	u64			sum;
	u64			calls;
};

static long drain_one(u64 i, struct drain *d)
{
	u32 khz;
	int n;

	n = bpf_oqueue_weak_next(freq_handle, &d->e, sizeof(d->e));
	if (n <= 0) {
		if (n == -ENOENT)
			freq_handle = 0;
		return 1;
	}
	khz = d->e.args[1];
	d->sum += khz;
	d->calls++;
	if (khz > max_khz)
		max_khz = khz;
	return 0;
}

/*
 * The policy's thread: every POLL_MS, the mean target of the calls of
 * cpufreq_driver_fast_switch(policy, target_freq) since the last poll,
 * against the highest target seen. Nothing is read through @policy, which
 * is long gone, and a poll that saw no call keeps the scale.
 */
SEC("struct_ops.s/track_freq")
int BPF_PROG(track_freq)
{
	struct drain d = {};
	u64 scale;
	s64 lost;
	int n;

	if (!freq_handle) {
		n = bpf_oqueue_weak_find(freq_name);
		if (n < 0)
			return POLL_MS;
		freq_handle = n;
	}
	bpf_loop(MAX_POLL, drain_one, &d, 0);
	if (d.calls && max_khz) {
		scale = d.sum * 16 / (d.calls * max_khz);
		freq_scale16 = scale < 8 ? 8 : scale > 16 ? 16 : scale;
	}
	lost = bpf_oqueue_weak_lost(freq_handle);
	if (lost >= 0)
		freq_lost = lost;
	return POLL_MS;
}

SEC(".struct_ops.link")
struct oqueue_bpf_thread freq_thread = {
	.run = (void *)track_freq,
	.policy = "prefetch_pace",
};

/*
 * Pages of a window that hides @lat_ns of read at pace @ppc16 per cycle,
 * scaled by the CPU frequency trend.
 */
static __always_inline u64 paced_window(u64 ppc16, u64 cycle_ns, u64 lat_ns,
					u64 margin)
{
	u64 cycles = 1 + (lat_ns + cycle_ns - 1) / cycle_ns + margin;

	return (ppc16 * cycles * freq_scale16 + 255) / 256;
}

static __always_inline u64 clamp_u64(u64 v, u64 lo, u64 hi)
{
	return v < lo ? lo : v > hi ? hi : v;
}

/* Replaces get_next_ra_size. */
SEC("struct_ops/pace_next")
unsigned long BPF_PROG(pace_next, struct file_ra_state *ra, unsigned long max)
{
	unsigned long def = oqueue_replaceable_get_next_ra_size(ra, max);
	u32 pid = bpf_get_current_pid_tgid();
	struct pf_task *t = pf_task(pid);
	u64 cycles, cycle_ns, lat, want, start = ra->start;

	__sync_fetch_and_add(&nr_decisions, 1);
	if (t->pid != pid)
		return def;
	cycles = t->cycles;
	if (t->ra != (u64)ra) {
		t->ra = (u64)ra;
		t->last_start = start;
		t->last_cycles = cycles;
		t->ppc16 = 0;
		return def;
	}
	/* Not switched out since the last decision: no pace to go by. */
	if (cycles == t->last_cycles)
		return def;
	if (start > t->last_start) {
		u64 ppc16 = (start - t->last_start) * 16 /
			    (cycles - t->last_cycles);

		t->ppc16 = t->ppc16 ?
			t->ppc16 - (t->ppc16 >> 2) + (ppc16 >> 2) : ppc16;
	}
	t->last_start = start;
	t->last_cycles = cycles;

	cycle_ns = t->cycle_ns;
	lat = read_lat_ns;
	if (!mode || !t->ppc16 || !cycle_ns || !lat)
		return def;
	want = paced_window(t->ppc16, cycle_ns, lat, margin_cycles);
	want = clamp_u64(want, min_pages < def ? min_pages : def, def);
	if (want != def)
		__sync_fetch_and_add(&nr_resized, 1);
	return want;
}

/* Replaces get_init_ra_size. */
SEC("struct_ops/pace_init")
unsigned long BPF_PROG(pace_init, unsigned long size, unsigned long max)
{
	unsigned long def = oqueue_replaceable_get_init_ra_size(size, max);
	u32 pid = bpf_get_current_pid_tgid();
	struct pf_task *t = pf_task(pid);
	u64 want = def, floor = size > min_pages ? size : min_pages;
	u64 cycle_ns, lat;

	__sync_fetch_and_add(&nr_decisions, 1);
	if (!mode)
		return def;
	if (t->pid == pid && t->ppc16) {
		cycle_ns = t->cycle_ns;
		lat = read_lat_ns;
		if (cycle_ns && lat) {
			want = paced_window(t->ppc16, cycle_ns, lat,
					    margin_cycles);
			if (want < floor)
				want = floor;
		}
	}
	if (want > def)
		want = def;
	if (want != def)
		__sync_fetch_and_add(&nr_resized, 1);
	return want;
}

SEC(".struct_ops.link")
struct oqueue_bpf_observer switch_obs = {
	.entry = (void *)count_switch_out,
	.path = "fn.oqueue_tp_sched_switch.entry",
	.policy = "prefetch_pace",
};

SEC(".struct_ops.link")
struct oqueue_bpf_observer blk_obs = {
	.entry = (void *)track_blk_latency,
	.path = "fn.oqueue_tp_block_rq_complete.entry",
	.mode = OQUEUE_OBSERVER_DEFERRED,
	.policy = "prefetch_pace",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_init_ra_size pace_init_ops = {
	.replace = (void *)pace_init,
	.policy = "prefetch_pace",
};

SEC(".struct_ops.link")
struct oqueue_replacement_get_next_ra_size pace_next_ops = {
	.replace = (void *)pace_next,
	.policy = "prefetch_pace",
};

SEC(".struct_ops.link")
struct oqueue_bpf_policy pace_policy = {
	.name = "prefetch_pace",
};
