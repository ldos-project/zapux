// SPDX-License-Identifier: GPL-2.0
/* Native callback regression: no BPF or userspace stream is involved. */
#include <linux/bitops.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/irqflags.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/oqueue.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/workqueue.h>

#define TEST_TIMEOUT_MS 5000
#define SNAPSHOTS 4
#define REATTACHES 8

/* Must match the effective, power-of-two strong_ring_len when loaded. */
static unsigned int ring_records = 4096;
module_param(ring_records, uint, 0444);
MODULE_PARM_DESC(ring_records, "Effective strong observer ring capacity (at least 8)");

struct test_element {
	u64 seq;
	u64 value;
	u64 payload[6];
};

static void encode_element(const struct oqueue_type *type,
			   struct oqueue_cbor *c, const void *elem)
{
	const struct test_element *e = elem;

	oqueue_cbor_array(c, 2);
	oqueue_cbor_uint(c, e->seq);
	oqueue_cbor_uint(c, e->value);
}

static const struct oqueue_type element_type = {
	.name = "oqueue_observe_modes_snapshot",
	.size = sizeof(struct test_element),
	.encode = encode_element,
};

enum callback_error {
	BAD_CONTEXT = BIT(0),
	BAD_ORDER = BIT(1),
	BAD_SNAPSHOT = BIT(2),
	BAD_TIMEOUT = BIT(3),
	BAD_AFTER_DETACH = BIT(4),
};

struct callback_context {
	struct completion entered;
	struct completion release;
	struct delayed_work release_work;
	struct task_struct *producer;
	unsigned int producer_cpu;
	u64 calls;
	u64 slept;
	u32 errors;
	bool deferred;
	bool block_first;
	bool released;
	bool detached;
};

static unsigned int assertions;
static unsigned int failures;

static void expect(bool condition, const char *what)
{
	assertions++;
	if (!condition) {
		failures++;
		pr_err("oqueue_observe_modes: FAIL: %s\n", what);
	}
}

static void release_callback(struct work_struct *work)
{
	struct callback_context *c = container_of(to_delayed_work(work),
					struct callback_context, release_work);

	WRITE_ONCE(c->released, true);
	complete(&c->release);
}

static void init_context(struct callback_context *c, bool deferred, bool block)
{
	memset(c, 0, sizeof(*c));
	init_completion(&c->entered);
	init_completion(&c->release);
	INIT_DELAYED_WORK(&c->release_work, release_callback);
	c->deferred = deferred;
	c->block_first = block;
}

static void fill_element(struct test_element *e, u64 seq)
{
	unsigned int i;

	e->seq = seq;
	e->value = seq ^ 0xc0ffee0123456789ULL;
	for (i = 0; i < ARRAY_SIZE(e->payload); i++)
		e->payload[i] = seq + 0x123456789abcdef0ULL + i;
}

static void observe_element(const void *elem, void *data)
{
	struct callback_context *c = data;
	const struct test_element *e = elem;
	bool sleepable = !in_atomic() && !irqs_disabled() &&
			 !rcu_preempt_depth();
	unsigned int i;

	if (IS_ENABLED(CONFIG_DEBUG_LOCK_ALLOC) && rcu_read_lock_held())
		sleepable = false;
	if (READ_ONCE(c->detached))
		c->errors |= BAD_AFTER_DETACH;
	if (c->deferred) {
		if (!sleepable)
			c->errors |= BAD_CONTEXT;
		if (!c->calls && c->block_first) {
			complete(&c->entered);
			if (sleepable && !wait_for_completion_timeout(&c->release,
					msecs_to_jiffies(TEST_TIMEOUT_MS)))
				c->errors |= BAD_TIMEOUT;
		}
		if (sleepable) {
			/* A real sleep, not merely a verifier permission check. */
			msleep(2);
			c->slept++;
		}
	} else if (current != c->producer || !irqs_disabled() ||
		   !in_atomic() || raw_smp_processor_id() != c->producer_cpu) {
		c->errors |= BAD_CONTEXT;
	}

	/* Read only after the gate: the producer has overwritten its buffer. */
	if (e->seq != c->calls)
		c->errors |= BAD_ORDER;
	if (e->value != (e->seq ^ 0xc0ffee0123456789ULL))
		c->errors |= BAD_SNAPSHOT;
	for (i = 0; i < ARRAY_SIZE(e->payload); i++) {
		if (e->payload[i] != e->seq + 0x123456789abcdef0ULL + i)
			c->errors |= BAD_SNAPSHOT;
	}
	c->calls++;
}

static struct oqueue_callback_observer *attach(struct oqueue *q,
					      struct callback_context *c)
{
	struct oqueue_callback_observer *o;

	o = oqueue_attach_observer(q, c->deferred ? OQUEUE_OBSERVER_DEFERRED :
				   OQUEUE_OBSERVER_INLINE, observe_element, c);
	expect(!IS_ERR(o), "attach observer");
	if (IS_ERR(o))
		pr_err("oqueue_observe_modes: attach error %ld\n", PTR_ERR(o));
	return o;
}

static void produce_snapshot(struct oqueue *q, u64 seq)
{
	struct test_element e;

	fill_element(&e, seq);
	oqueue_produce(q, &e);
	memset(&e, 0xa5, sizeof(e));
	/* Make the overwritten stack storage observable to the compiler. */
	barrier_data(&e);
}

static bool wait_entered(struct callback_context *c)
{
	bool entered = wait_for_completion_timeout(&c->entered,
				msecs_to_jiffies(TEST_TIMEOUT_MS));

	expect(entered, "first deferred callback entered before timeout");
	return entered;
}

static void finish(struct oqueue_callback_observer *o,
		   struct callback_context *c, struct oqueue_callback_stats *stats)
{
	/* Detach must wait for the blocked callback, then drain accepted data. */
	if (c->block_first)
		schedule_delayed_work(&c->release_work, msecs_to_jiffies(20));
	oqueue_detach_observer(o, stats);
	cancel_delayed_work_sync(&c->release_work);
	WRITE_ONCE(c->detached, true);
	expect(!c->errors, "callback context, snapshots, ordering and deadlines");
	if (c->block_first)
		expect(READ_ONCE(c->released), "detach waited for callback gate release");
	if (c->deferred) {
		expect(stats->queued == stats->delivered, "all accepted records drained");
		expect(stats->delivered == c->calls, "exactly-once callback accounting");
		expect(c->slept == c->calls, "every deferred callback actually slept");
	}
}

static void check_quiescent(struct oqueue *q, struct callback_context *c)
{
	u64 calls = c->calls;

	if (q)
		produce_snapshot(q, calls);
	msleep(20);
	expect(c->calls == calls && !c->errors, "no callback after detach");
}

static void test_inline(struct oqueue *q)
{
	struct oqueue_callback_stats stats;
	struct oqueue_callback_observer *o;
	struct callback_context c;
	unsigned long flags;
	unsigned int i;

	init_context(&c, false, false);
	o = attach(q, &c);
	if (IS_ERR(o))
		return;
	for (i = 0; i < 16; i++) {
		preempt_disable();
		local_irq_save(flags);
		c.producer = current;
		c.producer_cpu = raw_smp_processor_id();
		produce_snapshot(q, i);
		local_irq_restore(flags);
		preempt_enable();
		expect(c.calls == i + 1, "inline result visible before produce returns");
	}
	finish(o, &c, &stats);
	expect(c.calls == 16, "inline delivered every record");
	check_quiescent(q, &c);
	pr_info("oqueue_observe_modes: INLINE_PASS calls=%llu\n", c.calls);
}

static void test_deferred(struct oqueue *q, bool pressure)
{
	struct oqueue_callback_stats stats;
	struct oqueue_callback_observer *o;
	struct callback_context c;
	unsigned int i, attempts = pressure ? ring_records + 3 : SNAPSHOTS;

	init_context(&c, true, true);
	o = attach(q, &c);
	if (IS_ERR(o))
		return;
	produce_snapshot(q, 0);
	if (!wait_entered(&c)) {
		complete_all(&c.release);
		oqueue_detach_observer(o, NULL);
		return;
	}
	for (i = 1; i < attempts; i++)
		produce_snapshot(q, i);
	expect(oqueue_callback_revoked(o) == pressure,
	       "revocation reflects bounded backlog saturation only");
	finish(o, &c, &stats);
	expect(stats.revoked == pressure, "stable final revocation status");
	if (pressure) {
		/* A revoked observer reads no more: the rest was overwritten. */
		expect(stats.delivered >= 1 && stats.delivered < ring_records,
		       "revoked observer stopped before the overwritten records");
	} else {
		expect(stats.queued == SNAPSHOTS, "all snapshot records accepted");
	}
	check_quiescent(q, &c);
	pr_info("oqueue_observe_modes: %s queued=%llu delivered=%llu revoked=%u slept=%llu\n",
		pressure ? "PRESSURE_PASS" : "DEFERRED_PASS", stats.queued,
		stats.delivered, stats.revoked, c.slept);
}

static void test_reattach(struct oqueue *q)
{
	unsigned int i;

	for (i = 0; i < REATTACHES; i++) {
		struct oqueue_callback_stats stats;
		struct oqueue_callback_observer *o;
		struct callback_context c;

		init_context(&c, true, false);
		o = attach(q, &c);
		if (IS_ERR(o))
			return;
		produce_snapshot(q, 0);
		finish(o, &c, &stats);
		expect(stats.queued == 1 && !stats.revoked, "reattach owns a fresh ring");
		check_quiescent(q, &c);
	}
	pr_info("oqueue_observe_modes: REATTACH_PASS iterations=%u\n", REATTACHES);
}

static void test_destroy(void)
{
	struct oqueue_callback_stats stats;
	struct oqueue_callback_observer *o;
	struct callback_context c;
	struct oqueue *q, *found;
	unsigned int i;

	q = oqueue_create("samples.oqueue.observe_modes_lifetime", &element_type, 8);
	expect(!IS_ERR(q), "create queue for destruction with live observer");
	if (IS_ERR(q))
		return;
	init_context(&c, true, true);
	o = attach(q, &c);
	if (IS_ERR(o)) {
		oqueue_destroy(q);
		return;
	}
	produce_snapshot(q, 0);
	if (!wait_entered(&c)) {
		complete_all(&c.release);
		oqueue_destroy(q);
		oqueue_detach_observer(o, NULL);
		return;
	}
	for (i = 1; i < SNAPSHOTS; i++)
		produce_snapshot(q, i);
	/* Destruction may quiesce callbacks; make their gate independently bounded. */
	schedule_delayed_work(&c.release_work, msecs_to_jiffies(20));
	oqueue_destroy(q);
	found = oqueue_find("samples.oqueue.observe_modes_lifetime");
	expect(IS_ERR(found) && PTR_ERR(found) == -ENOENT, "destroy unpublished queue");
	if (!IS_ERR(found))
		oqueue_put(found);
	/* release_work is already scheduled, so finish must not reschedule it. */
	c.block_first = false;
	finish(o, &c, &stats);
	expect(READ_ONCE(c.released), "destroyed queue retained active callback state");
	expect(stats.queued == SNAPSHOTS, "destroy preserved accepted snapshots");
	check_quiescent(NULL, &c);
	pr_info("oqueue_observe_modes: DESTROY_PASS queued=%llu delivered=%llu\n",
		stats.queued, stats.delivered);
}

static int __init oqueue_observe_modes_init(void)
{
	struct oqueue *q;

	/* Keep erroneous test parameters from causing excessive allocation or work. */
	if (ring_records < 8 || ring_records > 65536 || !is_power_of_2(ring_records))
		return -EINVAL;
	q = oqueue_create("samples.oqueue.observe_modes", &element_type, 8);
	if (IS_ERR(q))
		return PTR_ERR(q);
	/*
	 * Deferred delivery keeps each CPU's order, not one across CPUs: produce
	 * from one CPU so that ordering and per-ring pressure are checked.
	 */
	set_cpus_allowed_ptr(current, cpumask_of(raw_smp_processor_id()));
	test_inline(q);
	test_deferred(q, false);
	test_deferred(q, true);
	test_reattach(q);
	oqueue_destroy(q);
	test_destroy();
	set_cpus_allowed_ptr(current, cpu_possible_mask);
	if (failures) {
		pr_err("OQUEUE_OBSERVERS_FAIL assertions=%u failures=%u\n", assertions, failures);
		return -EINVAL;
	}
	pr_info("OQUEUE_OBSERVERS_PASS assertions=%u failures=0\n", assertions);
	return 0;
}

static void __exit oqueue_observe_modes_exit(void)
{
	/* All queues and observers were synchronously detached during init. */
	pr_info("OQUEUE_OBSERVERS_UNLOADED\n");
}

module_init(oqueue_observe_modes_init);
module_exit(oqueue_observe_modes_exit);
MODULE_DESCRIPTION("Native regression of inline and sleepable deferred OQueue callbacks");
MODULE_LICENSE("GPL");
