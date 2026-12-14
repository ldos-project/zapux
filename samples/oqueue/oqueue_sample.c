// SPDX-License-Identifier: GPL-2.0
/*
 * OQueue example.
 *
 * Every period_ms this module produces a tick into the OQueue
 * "samples.oqueue.ticks", which appears in oqueuefs as samples/oqueue/ticks,
 * and calls oqueue_sample_work(), whose function OQueues allow strong
 * observers because it is marked OQUEUE_STRONG_OBSERVABLE(), and
 * oqueue_sample_static_work(), which produces its entry OQueue itself
 * behind a static branch (OQUEUE_FN_ENTRY()) instead of being probed.
 *
 * It also attaches an inline observer to the sched_wakeup defined OQueue
 * (<linux/oqueue_events.h>) that counts wakeups, and reports the count in
 * each tick.
 *
 * The time until the next tick is a replaceable function defined in this
 * module, sample_period, so another module can take over how often it
 * ticks; each tick then produces the sample_tick defined OQueue, also
 * defined here, with the period chosen.
 */

#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/oqueue.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_events.h>
#include <linux/workqueue.h>

static unsigned int period_ms = 10;
module_param(period_ms, uint, 0644);
MODULE_PARM_DESC(period_ms, "Milliseconds between ticks");

struct oqueue_sample_tick {
	u64	seq;
	u64	jiffies;
	/* Wakeups seen by the inline observer, and of them, to CPU 0. */
	u64	wakeups;
	u64	wakeups_cpu0;
};

static void encode_tick(const struct oqueue_type *type, struct oqueue_cbor *c,
			const void *elem)
{
	const struct oqueue_sample_tick *t = elem;

	oqueue_cbor_map(c, 4);
	oqueue_cbor_text(c, "seq");
	oqueue_cbor_uint(c, t->seq);
	oqueue_cbor_text(c, "jiffies");
	oqueue_cbor_uint(c, t->jiffies);
	oqueue_cbor_text(c, "wakeups");
	oqueue_cbor_uint(c, t->wakeups);
	oqueue_cbor_text(c, "wakeups_cpu0");
	oqueue_cbor_uint(c, t->wakeups_cpu0);
}

static const struct oqueue_type tick_type = {
	.name	= "oqueue_sample_tick",
	.size	= sizeof(struct oqueue_sample_tick),
	.encode	= encode_tick,
};

static struct oqueue *ticks;
static struct delayed_work tick_work;
static u64 seq;

static struct oqueue_callback_observer *wakeup_observer;
static atomic64_t wakeups, wakeups_cpu0;

/* Runs in the waker's context, with scheduler locks held: lock-free only. */
static void count_wakeup(const void *elem, void *data)
{
	struct oqueue_args_sched_wakeup a;

	oqueue_decode_sched_wakeup(elem, &a);
	atomic64_inc(&wakeups);
	if (a.cpu == 0)
		atomic64_inc(&wakeups_cpu0);
}

/* Returns -1 for odd ticks, else the low byte of @seq. */
static noinline int oqueue_sample_work(u64 seq, bool odd)
{
	barrier();
	return odd ? -1 : seq & 0xff;
}
OQUEUE_STRONG_OBSERVABLE(oqueue_sample_work);

void oqueue_sample_static_work(u64 seq);

/* Produces its own entry OQueue while it is observed: no probe. */
OQUEUE_FN_ENTRY_SITE(oqueue_sample_static_work);
__oqueue_noipa noinline void oqueue_sample_static_work(u64 seq)
{
	OQUEUE_FN_ENTRY(oqueue_sample_static_work, u64, seq);
	barrier();
}
OQUEUE_STRONG_OBSERVABLE(oqueue_sample_static_work);

ZAPOS_REPLACEABLE_DECLARE(sample_period, unsigned int, u64, seq,
			  unsigned int, period_ms);
ZAPOS_REPLACEABLE_DEFINE(sample_period, unsigned int, u64, seq,
			 unsigned int, period_ms)
{
	return period_ms;
}

OQUEUE_DECLARE(sample_tick, u64, seq, unsigned int, next_ms);
OQUEUE_DEFINE(sample_tick, u64, seq, unsigned int, next_ms);

static void tick(struct work_struct *work)
{
	struct oqueue_sample_tick t = {
		.seq		= ++seq,
		.jiffies	= jiffies,
		.wakeups	= atomic64_read(&wakeups),
		.wakeups_cpu0	= atomic64_read(&wakeups_cpu0),
	};
	unsigned int next_ms;

	oqueue_produce(ticks, &t);
	oqueue_sample_work(seq, seq & 1);
	oqueue_sample_static_work(seq);
	next_ms = ZAPOS_REPLACE(sample_period, seq, period_ms);
	OQUEUE_PRODUCE(sample_tick, seq, next_ms);
	schedule_delayed_work(&tick_work, msecs_to_jiffies(next_ms));
}

/* Attach @fn as an inline observer of @q, consuming the reference on @q. */
static struct oqueue_callback_observer *attach_inline(struct oqueue *q,
						      oqueue_observer_fn fn)
{
	struct oqueue_callback_observer *io;

	if (IS_ERR(q))
		return ERR_CAST(q);
	io = oqueue_attach_observer(q, OQUEUE_OBSERVER_INLINE, fn, NULL);
	/* The observer holds its own reference. */
	oqueue_put(q);
	return io;
}

static int __init oqueue_sample_init(void)
{
	struct oqueue_callback_observer *io;

	/* Unannotated functions refuse inline (strong) observers. */
	io = attach_inline(oqueue_find("fn.ksys_read.entry"), count_wakeup);
	pr_info("oqueue_sample: inline observer on ksys_read: %d\n",
		PTR_ERR_OR_ZERO(io));
	if (!IS_ERR(io))
		oqueue_detach_observer(io, NULL);

	wakeup_observer = attach_inline(OQUEUE_FIND(sched_wakeup),
					count_wakeup);
	if (IS_ERR(wakeup_observer))
		return PTR_ERR(wakeup_observer);

	ticks = oqueue_create("samples.oqueue.ticks", &tick_type, 0);
	if (IS_ERR(ticks)) {
		oqueue_detach_observer(wakeup_observer, NULL);
		return PTR_ERR(ticks);
	}
	INIT_DELAYED_WORK(&tick_work, tick);
	schedule_delayed_work(&tick_work, 0);
	return 0;
}

static void __exit oqueue_sample_exit(void)
{
	cancel_delayed_work_sync(&tick_work);
	oqueue_destroy(ticks);
	oqueue_detach_observer(wakeup_observer, NULL);
}

module_init(oqueue_sample_init);
module_exit(oqueue_sample_exit);
MODULE_DESCRIPTION("OQueue example");
MODULE_LICENSE("GPL");
