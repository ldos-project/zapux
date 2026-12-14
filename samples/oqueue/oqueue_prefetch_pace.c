// SPDX-License-Identifier: GPL-2.0
/*
 * Pace-aware readahead: one policy of two replacements and three observers.
 *
 * Linux ramps a sequential reader's readahead window up to the maximum
 * whatever the reader's pace, and sizes the first window from the request
 * alone. Pages read ahead wait in the page cache until the reader gets to
 * them, so for a reader that sleeps between small reads, or when memory is
 * short, much of the window is evicted unread and read again. This policy
 * sizes the window from three signals the readahead code never sees:
 *
 *  - how often the reader is scheduled out: an inline strong observer on
 *    sched_switch (count_switch_out) counts each task's switch-outs and
 *    the mean time between its switch-ins, its cycle;
 *  - how long a read takes to complete: an inline strong observer on
 *    block_rq_complete (copy_blk_lat) copies the fields it needs of each
 *    successful read into an OQueue of this module, blk_lat, and a
 *    deferred strong observer of blk_lat (track_blk_latency) keeps a
 *    window of recent latencies, under a mutex, and publishes their upper
 *    quartile. It is deferred because it takes a lock and sorts; it
 *    tolerates the delay and the order of its samples;
 *  - where the CPUs' frequency is heading: a weak observer of the entry
 *    OQueue of cpufreq_driver_fast_switch (track_freq), the power
 *    subsystem's call that sets a CPU's frequency, which governors make
 *    at scheduler-tick rate on every CPU. It is polled by the policy's own
 *    work every poll_ms, from per-CPU histories the producers never wait
 *    for, and tolerates the calls it misses: only the mean target of the
 *    recent ones matters. It reads the target frequency, a scalar, and
 *    never what the call's pointer arguments point to.
 *
 * The replacements are of get_init_ra_size and get_next_ra_size, the two
 * functions that size a window. A reader's pace is the pages it advanced
 * per scheduling cycle between two decisions. The window that hides a read
 * is that pace times the cycles a read takes to complete, plus
 * margin_cycles, at least min_pages and never more than Linux's. The pace
 * was measured at the frequencies of the past, so the window is scaled by
 * the mean recent target frequency over the highest seen, at least half:
 * a reader on CPUs being slowed will consume pages more slowly than it did.
 *
 *  - pace_next_ra_size ramps the window only as fast as the reader's pace
 *    justifies. Its caller keeps the larger of the current window and the
 *    result, so a slow reader's window is held, not shrunk; a reader not
 *    switched out since its last decision keeps Linux's ramp;
 *  - pace_init_ra_size starts a new stream at Linux's window, or for a
 *    task with a known pace at that pace's window.
 *
 * The replacements and the observers are members of the policy
 * "prefetch_pace" (<linux/oqueue_policy_observer.h>), so they are attached,
 * and revoked, together: once the policy is gone, nothing of it costs the
 * producers anything.
 *
 * mode=0 attaches everything but returns Linux's window, to measure the
 * cost of observing and replacing; mode=1 applies the policy.
 */

#include <linux/blk_types.h>
#include <linux/fs.h>
#include <linux/hash.h>
#include <linux/math64.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/oqueue.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_events.h>
#include <linux/sched.h>
#include <linux/sort.h>
#include <linux/workqueue.h>

/* Replaceables of mm/readahead.c, which keep Linux's functions as defaults. */
ZAPOS_REPLACEABLE_DECLARE(get_init_ra_size, unsigned long,
			  unsigned long, size, unsigned long, max);
ZAPOS_REPLACEABLE_DECLARE(get_next_ra_size, unsigned long,
			  struct file_ra_state *, ra, unsigned long, max);

static int mode = 1;
module_param(mode, int, 0644);
MODULE_PARM_DESC(mode, "0: Linux's windows (observe only), 1: pace-aware");

static unsigned long min_pages = 4;
module_param(min_pages, ulong, 0644);
MODULE_PARM_DESC(min_pages, "Smallest window the policy picks");

static unsigned long margin_cycles = 1;
module_param(margin_cycles, ulong, 0644);
MODULE_PARM_DESC(margin_cycles, "Cycles of reading to cover beyond the read latency");

static unsigned int poll_ms = 100;
module_param(poll_ms, uint, 0644);
MODULE_PARM_DESC(poll_ms, "Milliseconds between polls of the frequency observer");

static unsigned long nr_decisions;
module_param(nr_decisions, ulong, 0444);
MODULE_PARM_DESC(nr_decisions, "Window decisions seen");

static unsigned long nr_resized;
module_param(nr_resized, ulong, 0444);
MODULE_PARM_DESC(nr_resized, "Decisions where the policy changed Linux's window");

static u64 read_lat_ns;
module_param(read_lat_ns, ullong, 0444);
MODULE_PARM_DESC(read_lat_ns, "Upper quartile of recent block read latencies");

/* Mean recent target frequency over the highest seen, times 16: 8 to 16. */
static unsigned int freq_scale16 = 16;
module_param(freq_scale16, uint, 0444);
MODULE_PARM_DESC(freq_scale16, "Window scale from the CPU frequency trend, times 16");

/*
 * Per-task state, in a table indexed by a hash of the PID. Inline observers
 * cannot allocate or lock, so a collision hands the slot to the newer task,
 * and observers on different CPUs may race on a slot: both only make the
 * estimates noisier.
 */
#define PF_TASK_BITS	12

struct pf_task {
	/* Written by the sched_switch observer. */
	pid_t		pid;
	u64		last_in_ns;
	/* Mean time from one switch-in to the next, EWMA with weight 1/8. */
	u64		cycle_ns;
	/* Switch-outs since the slot was claimed. */
	unsigned long	cycles;

	/* Written by the task itself, in the replacements. */
	/* Identifies the stream; never dereferenced. */
	const struct file_ra_state *ra;
	pgoff_t		last_start;
	unsigned long	last_cycles;
	/* Pages per cycle, times 16, EWMA with weight 1/4. */
	unsigned long	ppc16;
};

static struct pf_task tasks[1 << PF_TASK_BITS];

static struct pf_task *pf_task(pid_t pid)
{
	return &tasks[hash_32(pid, PF_TASK_BITS)];
}

/* Inline strong observer of sched_switch. */
static void count_switch_out(const void *elem, void *data)
{
	const struct oqueue_fn_entry *e = elem;
	struct oqueue_args_sched_switch a;
	struct pf_task *t;
	u64 d;

	oqueue_decode_sched_switch(e, &a);
	if (a.prev_pid) {
		t = pf_task(a.prev_pid);
		if (READ_ONCE(t->pid) != a.prev_pid) {
			WRITE_ONCE(t->last_in_ns, 0);
			WRITE_ONCE(t->cycle_ns, 0);
			WRITE_ONCE(t->ra, NULL);
			WRITE_ONCE(t->pid, a.prev_pid);
		}
		WRITE_ONCE(t->cycles, t->cycles + 1);
	}
	if (a.next_pid) {
		t = pf_task(a.next_pid);
		if (READ_ONCE(t->pid) != a.next_pid)
			return;
		if (t->last_in_ns && e->ts > t->last_in_ns) {
			d = e->ts - t->last_in_ns;
			WRITE_ONCE(t->cycle_ns, t->cycle_ns ?
				   t->cycle_ns - (t->cycle_ns >> 3) + (d >> 3) : d);
		}
		WRITE_ONCE(t->last_in_ns, e->ts);
	}
}

/* The fields of a block read the policy needs, copied out for blk_lat. */
struct pf_blk_lat {
	u64		latency_ns;
	unsigned int	bytes;
};

static void encode_blk_lat(const struct oqueue_type *type,
			   struct oqueue_cbor *c, const void *elem)
{
	const struct pf_blk_lat *b = elem;

	oqueue_cbor_map(c, 2);
	oqueue_cbor_text(c, "latency_ns");
	oqueue_cbor_uint(c, b->latency_ns);
	oqueue_cbor_text(c, "bytes");
	oqueue_cbor_uint(c, b->bytes);
}

static const struct oqueue_type blk_lat_type = {
	.name	= "prefetch_pace_blk_lat",
	.size	= sizeof(struct pf_blk_lat),
	.encode	= encode_blk_lat,
};

static struct oqueue *blk_lat;

/*
 * Inline strong observer of block_rq_complete, in interrupt context: it
 * copies what the deferred observer needs, and drops what it does not.
 */
static void copy_blk_lat(const void *elem, void *data)
{
	struct oqueue_args_block_rq_complete a;
	struct pf_blk_lat b;

	oqueue_decode_block_rq_complete(elem, &a);
	if (a.op != REQ_OP_READ || a.error)
		return;
	b.latency_ns = a.latency_ns;
	b.bytes = a.bytes;
	oqueue_produce(blk_lat, &b);
}

#define PF_LAT_SAMPLES	32

static DEFINE_MUTEX(lat_lock);
static u64 lat_samples[PF_LAT_SAMPLES];
static unsigned int lat_next, lat_n;

static int cmp_u64(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

/* Deferred strong observer of blk_lat: may sleep, order does not matter. */
static void track_blk_latency(const void *elem, void *data)
{
	const struct pf_blk_lat *b = elem;
	u64 sorted[PF_LAT_SAMPLES];
	unsigned int n;

	mutex_lock(&lat_lock);
	lat_samples[lat_next] = b->latency_ns;
	lat_next = (lat_next + 1) % PF_LAT_SAMPLES;
	lat_n = min(lat_n + 1, PF_LAT_SAMPLES);
	n = lat_n;
	memcpy(sorted, lat_samples, sizeof(sorted));
	mutex_unlock(&lat_lock);

	sort(sorted, n, sizeof(sorted[0]), cmp_u64, NULL);
	/* The upper quartile: a read is hidden when its slow ones are. */
	WRITE_ONCE(read_lat_ns, sorted[n * 3 / 4]);
}

static struct oqueue_policy_observer *freq_observer;
static struct delayed_work freq_work;

/*
 * The weak observer of cpufreq_driver_fast_switch(policy, target_freq),
 * polled from the policy's own work: the mean target of the calls since the
 * last poll, against the highest target seen. Nothing is read through
 * @policy, which is long gone, and a poll that saw no call keeps the scale.
 */
static void track_freq(struct work_struct *work)
{
	static u32 max_khz;
	struct oqueue_fn_entry e;
	u64 sum = 0, calls = 0;
	u32 khz;

	/* Nothing while the policy is not active. */
	while (oqueue_policy_weak_observer_next(freq_observer, &e)) {
		khz = e.args[1];
		sum += khz;
		calls++;
		max_khz = max(max_khz, khz);
	}
	if (calls && max_khz)
		WRITE_ONCE(freq_scale16,
			   clamp_t(u64, div64_u64(sum * 16, calls * max_khz),
				   8, 16));
	schedule_delayed_work(&freq_work, msecs_to_jiffies(poll_ms));
}

/*
 * Pages of a window that hides @lat_ns of read at pace @ppc16 per cycle,
 * scaled by the CPU frequency trend.
 */
static unsigned long paced_window(unsigned long ppc16, u64 cycle_ns,
				  u64 lat_ns, unsigned long margin)
{
	unsigned long cycles = 1 + div64_u64(lat_ns + cycle_ns - 1, cycle_ns) +
			       margin;

	return DIV_ROUND_UP(ppc16 * cycles * READ_ONCE(freq_scale16), 16 * 16);
}

/* Replaces get_next_ra_size. */
static unsigned long pace_next_ra_size(struct file_ra_state *ra,
				       unsigned long max)
{
	unsigned long def = oqueue_replaceable_get_next_ra_size(ra, max);
	struct pf_task *t = pf_task(current->pid);
	unsigned long cycles, want;
	u64 cycle_ns, lat;

	nr_decisions++;
	if (READ_ONCE(t->pid) != current->pid)
		return def;
	cycles = READ_ONCE(t->cycles);
	if (READ_ONCE(t->ra) != ra) {
		WRITE_ONCE(t->ra, ra);
		t->last_start = ra->start;
		t->last_cycles = cycles;
		t->ppc16 = 0;
		return def;
	}
	/* Not switched out since the last decision: no pace to go by. */
	if (cycles == t->last_cycles)
		return def;
	if (ra->start > t->last_start) {
		unsigned long ppc16 = (ra->start - t->last_start) * 16 /
				      (cycles - t->last_cycles);

		t->ppc16 = t->ppc16 ? t->ppc16 - (t->ppc16 >> 2) + (ppc16 >> 2) :
				      ppc16;
	}
	t->last_start = ra->start;
	t->last_cycles = cycles;

	cycle_ns = READ_ONCE(t->cycle_ns);
	lat = READ_ONCE(read_lat_ns);
	if (!mode || !t->ppc16 || !cycle_ns || !lat)
		return def;
	want = paced_window(t->ppc16, cycle_ns, lat, margin_cycles);
	want = clamp(want, min_pages, def);
	if (want != def)
		nr_resized++;
	return want;
}

/* Replaces get_init_ra_size. */
static unsigned long pace_init_ra_size(unsigned long size, unsigned long max)
{
	unsigned long def = oqueue_replaceable_get_init_ra_size(size, max);
	struct pf_task *t = pf_task(current->pid);
	unsigned long want = def;
	u64 cycle_ns, lat;

	nr_decisions++;
	if (!mode)
		return def;
	if (READ_ONCE(t->pid) == current->pid && t->ppc16) {
		cycle_ns = READ_ONCE(t->cycle_ns);
		lat = READ_ONCE(read_lat_ns);
		if (cycle_ns && lat)
			want = max3(size, min_pages,
				    paced_window(t->ppc16, cycle_ns, lat,
						 margin_cycles));
	}
	want = min(want, def);
	if (want != def)
		nr_resized++;
	return want;
}

static struct oqueue_policy *policy;

/* Make @fn, in @mode, an observer of @path that belongs to the policy. */
static int observe(const char *path, enum oqueue_observer_mode mode,
		   oqueue_observer_fn fn)
{
	return PTR_ERR_OR_ZERO(oqueue_policy_add_observer(policy, path, mode,
							  fn, NULL));
}

static int __init oqueue_prefetch_pace_init(void)
{
	int err;

	blk_lat = oqueue_create("samples.oqueue.prefetch_pace.blk_lat",
				&blk_lat_type, 0);
	if (IS_ERR(blk_lat))
		return PTR_ERR(blk_lat);

	policy = oqueue_policy_create("prefetch_pace", THIS_MODULE);
	if (IS_ERR(policy)) {
		err = PTR_ERR(policy);
		goto err_queue;
	}
	/* Attached in this order: no sample is produced unobserved. */
	err = observe("samples.oqueue.prefetch_pace.blk_lat",
		      OQUEUE_OBSERVER_DEFERRED, track_blk_latency);
	if (!err)
		err = observe("fn.oqueue_tp_block_rq_complete.entry",
			      OQUEUE_OBSERVER_INLINE, copy_blk_lat);
	if (!err)
		err = observe("fn.oqueue_tp_sched_switch.entry",
			      OQUEUE_OBSERVER_INLINE |
			      OQUEUE_OBSERVER_TIMESTAMPS, count_switch_out);
	if (!err) {
		freq_observer = oqueue_policy_add_weak_observer(policy,
				"fn.cpufreq_driver_fast_switch.entry", false);
		err = PTR_ERR_OR_ZERO(freq_observer);
	}
	if (!err)
		err = oqueue_policy_add(policy, get_init_ra_size,
					pace_init_ra_size);
	if (!err)
		err = oqueue_policy_add(policy, get_next_ra_size,
					pace_next_ra_size);
	if (err)
		goto err_policy;
	INIT_DELAYED_WORK(&freq_work, track_freq);
	schedule_delayed_work(&freq_work, msecs_to_jiffies(poll_ms));
	err = oqueue_policy_activate(policy);
	if (err) {
		cancel_delayed_work_sync(&freq_work);
		goto err_policy;
	}
	return 0;

err_policy:
	oqueue_policy_destroy(policy);
err_queue:
	oqueue_destroy(blk_lat);
	return err;
}

static void __exit oqueue_prefetch_pace_exit(void)
{
	/* The last poll, then the replacements and observers, as one. */
	cancel_delayed_work_sync(&freq_work);
	oqueue_policy_destroy(policy);
	oqueue_destroy(blk_lat);
	pr_info("oqueue_prefetch_pace: %lu decisions, %lu resized\n",
		nr_decisions, nr_resized);
}

module_init(oqueue_prefetch_pace_init);
module_exit(oqueue_prefetch_pace_exit);
MODULE_DESCRIPTION("Pace-aware readahead: two replacements, three observers");
MODULE_LICENSE("GPL");
