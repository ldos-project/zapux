// SPDX-License-Identifier: GPL-2.0
/*
 * Observable Queues (OQueues): queues, observers and the registry.
 *
 * Strong observer rings are bounded MPMC queues in the style of Vyukov: each
 * slot's sequence number says whether it is free for the producer at position
 * pos (seq == pos) or holds the element for position pos (seq == pos + 1).
 * Producers claim positions with a cmpxchg on the tail and never wait; a
 * producer that finds the ring full revokes the observer instead.
 *
 * The weak history is an overwrite ring. A slot's sequence number is the
 * index of the element it holds, OQ_SLOT_EMPTY, or OQ_SLOT_BUSY while a
 * producer writes it. Readers validate the sequence number before and after
 * copying, like a seqcount, and count anything overwritten as missed.
 */

#include <linux/hardirq.h>
#include <linux/log2.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/unaligned.h>
#include <linux/vmalloc.h>
#include <linux/zapos.h>

#include "internal.h"

#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX "oqueue."

static unsigned int strong_ring_len = 4096;
module_param(strong_ring_len, uint, 0644);
MODULE_PARM_DESC(strong_ring_len, "Elements buffered per strong observer before it is revoked");

static unsigned int history_len = 1024;
module_param(history_len, uint, 0644);
MODULE_PARM_DESC(history_len, "Default elements of history kept for weak observers");

#define OQ_SLOT_EMPTY	(-2L)
#define OQ_SLOT_BUSY	(-1L)

static DEFINE_MUTEX(registry_lock);
static LIST_HEAD(registry);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_registry, registry, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_strong_observers, struct oqueue, observers,
	       ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_inline_callbacks, struct oqueue, inline_callbacks,
	       ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_deferred_callbacks, struct oqueue, deferred_callbacks,
	       ZAPOS_ORDER_FREE);

/* ---- CBOR ---- */

static void cbor_put(struct oqueue_cbor *c, const void *p, size_t n)
{
	if (c->len + n > c->cap) {
		c->overflow = true;
		return;
	}
	memcpy(c->buf + c->len, p, n);
	c->len += n;
}

static void cbor_head(struct oqueue_cbor *c, u8 major, u64 v)
{
	u8 b[9];
	size_t n;

	major <<= 5;
	if (v < 24) {
		b[0] = major | v;
		n = 1;
	} else if (v <= U8_MAX) {
		b[0] = major | 24;
		b[1] = v;
		n = 2;
	} else if (v <= U16_MAX) {
		b[0] = major | 25;
		put_unaligned_be16(v, &b[1]);
		n = 3;
	} else if (v <= U32_MAX) {
		b[0] = major | 26;
		put_unaligned_be32(v, &b[1]);
		n = 5;
	} else {
		b[0] = major | 27;
		put_unaligned_be64(v, &b[1]);
		n = 9;
	}
	cbor_put(c, b, n);
}

void oqueue_cbor_uint(struct oqueue_cbor *c, u64 v)
{
	cbor_head(c, 0, v);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_uint);

void oqueue_cbor_int(struct oqueue_cbor *c, s64 v)
{
	if (v >= 0)
		cbor_head(c, 0, v);
	else
		cbor_head(c, 1, -1 - v);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_int);

void oqueue_cbor_text(struct oqueue_cbor *c, const char *s)
{
	size_t n = strlen(s);

	cbor_head(c, 3, n);
	cbor_put(c, s, n);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_text);

void oqueue_cbor_array(struct oqueue_cbor *c, u64 n)
{
	cbor_head(c, 4, n);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_array);

void oqueue_cbor_map(struct oqueue_cbor *c, u64 n)
{
	cbor_head(c, 5, n);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_map);

void oqueue_cbor_bool(struct oqueue_cbor *c, bool v)
{
	cbor_head(c, 7, v ? 21 : 20);
}
EXPORT_SYMBOL_GPL(oqueue_cbor_bool);

/* ---- Rings ---- */

static atomic_long_t *slot_seq(struct oqueue_ring *r, unsigned long pos)
{
	return r->slots + (pos & r->mask) * r->stride;
}

static void *slot_data(struct oqueue_ring *r, unsigned long pos)
{
	return (void *)slot_seq(r, pos) + sizeof(atomic_long_t);
}

static int ring_init(struct oqueue_ring *r, unsigned int len, size_t elem_size,
		     bool history)
{
	unsigned long i;

	len = roundup_pow_of_two(max(len, 2U));
	r->mask = len - 1;
	r->stride = ALIGN(sizeof(atomic_long_t) + elem_size, sizeof(long));
	r->slots = vmalloc(array_size(len, r->stride));
	if (!r->slots)
		return -ENOMEM;
	for (i = 0; i < len; i++)
		atomic_long_set(slot_seq(r, i), history ? OQ_SLOT_EMPTY : i);
	return 0;
}

static void ring_free(struct oqueue_ring *r)
{
	vfree(r->slots);
	r->slots = NULL;
}

/* ---- Producing ---- */

/* Write element @idx, which the caller claimed from h->head. */
static void history_write(struct oqueue_history *h, long idx,
			  const void *elem, size_t size)
{
	atomic_long_t *seq = slot_seq(&h->ring, idx);
	long old = atomic_long_read(seq);

	/*
	 * Claim the slot unless it is being written or already holds a newer
	 * element (this producer was delayed by a full lap). Either way the
	 * element is lost, which weak observers tolerate.
	 */
	do {
		if (old == OQ_SLOT_BUSY || old >= idx)
			return;
	} while (!atomic_long_try_cmpxchg(seq, &old, OQ_SLOT_BUSY));

	memcpy(slot_data(&h->ring, idx), elem, size);
	atomic_long_set_release(seq, idx);
}

static void history_push(struct oqueue_history *h, const void *elem,
			 size_t size)
{
	history_write(h, atomic_long_fetch_inc(&h->head), elem, size);
}

/*
 * Write element @idx of a per-CPU ring. Only its own CPU writes the ring,
 * with preemption disabled, so local, IRQ-safe operations suffice where the
 * global history needs bus-locked ones: interrupts nested on this CPU are
 * the only other producers.
 */
static void pcpu_write(struct oqueue_history *h, long idx, const void *elem,
		       size_t size)
{
	atomic_long_t *seq = slot_seq(&h->ring, idx);
	long old = atomic_long_read(seq);

	/* As history_write(), against interrupts nested a full lap deep. */
	if (old == OQ_SLOT_BUSY || old >= idx ||
	    cmpxchg_local(&seq->counter, old, OQ_SLOT_BUSY) != old)
		return;
	memcpy(slot_data(&h->ring, idx), elem, size);
	atomic_long_set_release(seq, idx);
}

/* Called with preemption disabled, for this CPU's ring. */
static long pcpu_claim(struct oqueue_history *h)
{
	return local_inc_return(&h->local_head) - 1;
}

/*
 * Return true when the caller should notify its reader, after publication or
 * revocation. A producer already past the revoked check may still reserve a
 * slot; its record is accepted and must be drained too.
 */
static bool strong_ring_push(struct oqueue_ring *r, atomic_long_t *tail,
			     atomic_t *revoked, struct oqueue *q,
			     const void *elem, size_t size)
{
	long pos, seq;

	if (atomic_read(revoked))
		return false;

	pos = atomic_long_read(tail);
	for (;;) {
		seq = atomic_long_read_acquire(slot_seq(r, pos));
		if (seq == pos) {
			if (atomic_long_try_cmpxchg_relaxed(tail, &pos, pos + 1))
				break;
		} else if (seq - pos < 0) {
			/* Full: never block the producer, revoke instead. */
			if (!atomic_xchg(revoked, 1))
				atomic_long_inc(&q->revocations);
			return true;
		} else {
			pos = atomic_long_read(tail);
		}
	}

	memcpy(slot_data(r, pos), elem, size);
	atomic_long_set_release(slot_seq(r, pos), pos + 1);
	return true;
}

/* Is the element at @head published, for the single reader? */
static bool strong_ring_ready(struct oqueue_ring *r, unsigned long head)
{
	return atomic_long_read_acquire(slot_seq(r, head)) == head + 1;
}

/* Single reader: finish copying before the producer can reuse this slot. */
static bool strong_ring_pop(struct oqueue_ring *r, unsigned long *head,
			    void *elem, size_t size)
{
	unsigned long pos = *head;

	if (!strong_ring_ready(r, pos))
		return false;
	memcpy(elem, slot_data(r, pos), size);
	atomic_long_set_release(slot_seq(r, pos), pos + r->mask + 1);
	*head = pos + 1;
	return true;
}

/*
 * Revoke every deferred observer that has not read the element that @idx,
 * on @cpu's ring @r, is about to overwrite, and bound the cursors of the
 * others in r->min. A revoked observer reads no more.
 */
static void deferred_revoke_laggards(struct oqueue *q, unsigned int cpu,
				     struct oqueue_history *r, long idx)
{
	long len = r->ring.mask + 1, min = idx;
	struct oqueue_callback_observer *co;

	list_for_each_entry_rcu(co, &q->deferred_callbacks, node) {
		struct oqueue_callback_deferred *d = co->deferred;
		long c;

		if (atomic_read(&d->revoked))
			continue;
		c = atomic_long_read(&d->cursor[cpu]);
		if (idx - c >= len) {
			if (!atomic_xchg(&d->revoked, 1))
				atomic_long_inc(&q->revocations);
			continue;
		}
		min = min(min, c);
	}
	atomic_long_set(&r->min, min);
}

/*
 * Deferred observers share one ring per CPU: each element is copied once, to
 * its producer's CPU, however many observe it, and producers on different
 * CPUs share no cache line. Workers are notified per OQueue, only once one
 * has gone idle, and lazily (by the next tick) while the backlog is at most
 * half the ring.
 */
static void deferred_produce(struct oqueue *q, const void *elem, size_t size)
{
	struct oqueue_pcpu_rings *rs = rcu_dereference(q->deferred);
	struct oqueue_history *r;
	unsigned int cpu;
	bool high;
	long idx;

	if (!rs)
		return;
	preempt_disable_notrace();
	cpu = smp_processor_id();
	r = per_cpu_ptr(rs->pcpu, cpu);
	idx = pcpu_claim(r);
	if (idx - atomic_long_read(&r->min) > (long)r->ring.mask)
		deferred_revoke_laggards(q, cpu, r, idx);
	pcpu_write(r, idx, elem, size);

	/* r->min may lag the cursors: refresh it before kicking at once. */
	high = idx - atomic_long_read(&r->min) > (long)(r->ring.mask / 2);
	if (high) {
		deferred_revoke_laggards(q, cpu, r, idx);
		high = idx - atomic_long_read(&r->min) >
		       (long)(r->ring.mask / 2);
	}
	preempt_enable_notrace();
	/*
	 * No barrier orders the element before this read of the idle flag: a
	 * worker that went idle as we published re-checks after an RCU grace
	 * period, which this producer's read-side critical section either
	 * ends before or starts after (see callback_work()). A backlog past
	 * half the ring kicks even a busy worker at once.
	 */
	if (atomic_read(&q->deferred_idle) && atomic_xchg(&q->deferred_idle, 0))
		irq_work_queue(high ? &q->deferred_wake : &q->deferred_lazy_wake);
	else if (high)
		irq_work_queue(&q->deferred_wake);
}

static void observer_push(struct oqueue_observer *o, const void *elem,
			  size_t size)
{
	if (!strong_ring_push(&o->ring, &o->tail, &o->revoked, o->q,
			      elem, size))
		return;

	/* Pairs with the smp_mb() in oqueue_observer_prepare_wait(). */
	smp_mb();
	if (atomic_read(&o->waiting))
		irq_work_queue(&o->wake);
}

void oqueue_produce(struct oqueue *q, const void *elem)
{
	struct oqueue_callback_observer *co;
	struct oqueue_pcpu_rings *ph;
	struct oqueue_observer *o;
	struct oqueue_history *h;
	size_t size = q->type->size;

	rcu_read_lock();
	h = rcu_dereference(q->hist);
	if (h)
		history_push(h, elem, size);
	ph = rcu_dereference(q->pcpu_hist);
	if (ph) {
		struct oqueue_history *r;

		preempt_disable_notrace();
		r = per_cpu_ptr(ph->pcpu, smp_processor_id());
		pcpu_write(r, pcpu_claim(r), elem, size);
		preempt_enable_notrace();
		/* Unlike the global history's, the claim is not ordered. */
		smp_mb();
	}
	/*
	 * history_push() incremented a head with a fully ordered atomic, which
	 * orders it before this read. Pairs with the smp_mb() in
	 * oqueue_weak_wait_prepare().
	 */
	if ((h || ph) && atomic_read(&q->weak_waiters))
		irq_work_queue(&q->weak_wake);
	list_for_each_entry_rcu(co, &q->inline_callbacks, node)
		co->fn(elem, co->data);
	if (!list_empty(&q->deferred_callbacks))
		deferred_produce(q, elem, size);
	list_for_each_entry_rcu(o, &q->observers, node)
		observer_push(o, elem, size);
	rcu_read_unlock();
}
EXPORT_SYMBOL_GPL(oqueue_produce);

/* ---- Activation ---- */

static struct oqueue_history *history_alloc(struct oqueue *q)
{
	struct oqueue_history *h;

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return NULL;
	if (ring_init(&h->ring, q->history_len, q->type->size, true)) {
		kfree(h);
		return NULL;
	}
	return h;
}

static void history_free_rcu(struct rcu_head *rcu)
{
	struct oqueue_history *h = container_of(rcu, struct oqueue_history, rcu);

	ring_free(&h->ring);
	kfree(h);
}

static void pcpu_rings_free(struct oqueue_pcpu_rings *rs)
{
	unsigned int cpu;

	if (rs->pcpu) {
		for_each_possible_cpu(cpu)
			ring_free(&per_cpu_ptr(rs->pcpu, cpu)->ring);
		free_percpu(rs->pcpu);
	}
	kfree(rs);
}

static void pcpu_rings_free_rcu(struct rcu_head *rcu)
{
	pcpu_rings_free(container_of(rcu, struct oqueue_pcpu_rings, rcu));
}

/* Overwrite rings of @len elements of @q's type, one per possible CPU. */
static struct oqueue_pcpu_rings *pcpu_rings_alloc(struct oqueue *q,
						  unsigned int len)
{
	struct oqueue_pcpu_rings *rs;
	unsigned int cpu;

	rs = kzalloc(sizeof(*rs), GFP_KERNEL);
	if (!rs)
		return NULL;
	rs->pcpu = alloc_percpu(struct oqueue_history);
	if (!rs->pcpu)
		goto err;
	for_each_possible_cpu(cpu)
		if (ring_init(&per_cpu_ptr(rs->pcpu, cpu)->ring, len,
			      q->type->size, true))
			goto err;
	return rs;
err:
	pcpu_rings_free(rs);
	return NULL;
}

/* Called with q->lock held before adding an observer. */
static int oqueue_get_active(struct oqueue *q)
{
	int ret;

	lockdep_assert_held(&q->lock);
	if (q->dead)
		return -ENODEV;
	if (q->nr_attached++ || !q->ops)
		return 0;

	ret = q->ops->activate(q);
	if (ret)
		q->nr_attached--;
	return ret;
}

/* Called with q->lock held after removing an observer. */
static void oqueue_put_active(struct oqueue *q)
{
	lockdep_assert_held(&q->lock);
	if (--q->nr_attached || !q->ops)
		return;
	q->ops->deactivate(q);
}

/* ---- Strong observers ---- */

static void weak_wake(struct irq_work *work)
{
	struct oqueue *q = container_of(work, struct oqueue, weak_wake);

	wake_up_all(&q->weak_wq);
}

/* Ring length for @q's strong observers: its own, or the global default. */
unsigned int oqueue_strong_len(struct oqueue *q)
{
	return READ_ONCE(q->strong_len) ?: strong_ring_len;
}

static void observer_wake(struct irq_work *work)
{
	struct oqueue_observer *o = container_of(work, struct oqueue_observer,
						 wake);

	wake_up_all(&o->wq);
}

struct oqueue_observer *oqueue_attach_strong(struct oqueue *q)
{
	struct oqueue_observer *o;
	int ret;

	if (q->no_strong)
		return ERR_PTR(-EPERM);

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	ret = ring_init(&o->ring, oqueue_strong_len(q), q->type->size, false);
	if (ret)
		goto err_free;
	o->q = q;
	init_waitqueue_head(&o->wq);
	init_irq_work(&o->wake, observer_wake);

	mutex_lock(&q->lock);
	ret = oqueue_get_active(q);
	if (!ret) {
		/* Its records carry timestamps. */
		WRITE_ONCE(q->ts_other, q->ts_other + 1);
		list_add_tail_rcu(&o->node, &q->observers);
	}
	mutex_unlock(&q->lock);
	if (ret)
		goto err_ring;

	oqueue_get(q);
	return o;

err_ring:
	ring_free(&o->ring);
err_free:
	kfree(o);
	return ERR_PTR(ret);
}
ZAPOS_WRITES(oqueue_strong_observers, oqueue_attach_strong);

void oqueue_detach_strong(struct oqueue_observer *o)
{
	struct oqueue *q = o->q;

	mutex_lock(&q->lock);
	list_del_rcu(&o->node);
	WRITE_ONCE(q->ts_other, q->ts_other - 1);
	oqueue_put_active(q);
	mutex_unlock(&q->lock);

	/* Wait for producers still pushing into o, then for their wakeup. */
	synchronize_rcu();
	irq_work_sync(&o->wake);
	ring_free(&o->ring);
	kfree(o);
	oqueue_put(q);
}
ZAPOS_WRITES(oqueue_strong_observers, oqueue_detach_strong);

/* Finish a stored copy of an element for its reader (oqueue_type.fixup). */
static void elem_fixup(struct oqueue *q, void *elem)
{
	if (q->type->fixup)
		q->type->fixup(q->type, elem);
}

/* Single reader only. */
bool oqueue_observer_pop(struct oqueue_observer *o, void *elem)
{
	if (!strong_ring_pop(&o->ring, &o->head, elem, o->q->type->size))
		return false;
	elem_fixup(o->q, elem);
	return true;
}

bool oqueue_observer_empty(struct oqueue_observer *o)
{
	unsigned long pos = o->head;

	return atomic_long_read_acquire(slot_seq(&o->ring, pos)) != pos + 1;
}

/* ---- Native strong callbacks ---- */

/*
 * Copy the element at @d's cursor on @cpu's ring @r, if it is published, and
 * step past it. Producers revoke an observer before overwriting what it has
 * not read, so an element changing under the copy means it was revoked.
 */
static bool deferred_read(struct oqueue_callback_deferred *d, unsigned int cpu,
			  struct oqueue_history *r, size_t size)
{
	long i = atomic_long_read(&d->cursor[cpu]);
	atomic_long_t *seq = slot_seq(&r->ring, i);

	if (atomic_long_read_acquire(seq) != i)
		return false;
	memcpy(d->elem, slot_data(&r->ring, i), size);
	/* Re-check after the copy, like read_seqcount_retry(). */
	smp_rmb();
	if (atomic_long_read(seq) != i)
		return false;
	/* Producers may overwrite the slot once they see the cursor past it. */
	atomic_long_set_release(&d->cursor[cpu], i + 1);
	return true;
}

/*
 * Drain one CPU's ring before the next, keeping each CPU's order. A revoked
 * observer reads nothing more: what it had not read may be overwritten.
 */
static bool deferred_pop(struct oqueue_callback_deferred *d,
			 struct oqueue_pcpu_rings *rs)
{
	size_t size = d->owner->q->type->size;
	unsigned int i, cpu;

	for (i = 0, cpu = d->next_cpu; i < nr_cpu_ids;
	     i++, cpu = (cpu + 1) % nr_cpu_ids) {
		if (atomic_read(&d->revoked))
			return false;
		if (cpu_possible(cpu) &&
		    deferred_read(d, cpu, per_cpu_ptr(rs->pcpu, cpu), size)) {
			d->next_cpu = cpu;
			return true;
		}
	}
	return false;
}

static bool deferred_ready(struct oqueue_callback_deferred *d,
			   struct oqueue_pcpu_rings *rs)
{
	unsigned int cpu;

	if (atomic_read(&d->revoked))
		return false;
	for_each_possible_cpu(cpu) {
		struct oqueue_history *r = per_cpu_ptr(rs->pcpu, cpu);
		long i = atomic_long_read(&d->cursor[cpu]);

		if (atomic_long_read_acquire(slot_seq(&r->ring, i)) == i)
			return true;
	}
	return false;
}

/*
 * After an RCU grace period, re-check the rings of a worker that went idle.
 * Producers read the idle flag without ordering their element before it, so
 * one may miss the flag and not kick; its read-side critical section then
 * ends within the grace period, so its element is visible here. Further
 * requests made meanwhile need a grace period of their own.
 */
static void deferred_recheck(struct rcu_head *rcu)
{
	struct oqueue_callback_deferred *d =
		container_of(rcu, struct oqueue_callback_deferred, recheck_rcu);
	struct oqueue_pcpu_rings *rs = rcu_dereference_raw(d->owner->q->deferred);

	if (READ_ONCE(d->dying)) {
		/* Last access: detach waits for this to free @d. */
		atomic_set(&d->recheck, 0);
		return;
	}
	if (deferred_ready(d, rs))
		queue_work(system_unbound_wq, &d->work);
	if (atomic_dec_return(&d->recheck) > 0) {
		atomic_set(&d->recheck, 1);
		call_rcu(&d->recheck_rcu, deferred_recheck);
	}
}

static void callback_work(struct work_struct *work)
{
	struct oqueue_callback_deferred *d =
		container_of(work, struct oqueue_callback_deferred, work);
	struct oqueue_callback_observer *o = d->owner;
	struct oqueue *q = o->q;
	/* The rings outlive every observer's work (deferred_put()). */
	struct oqueue_pcpu_rings *rs = rcu_dereference_raw(q->deferred);

	/*
	 * A publication hole is not EOF: the producer filling that slot will
	 * kick after publishing. One work_struct on one workqueue is
	 * non-reentrant, so it is also the cursors' single writer.
	 */
	for (;;) {
		while (deferred_pop(d, rs)) {
			elem_fixup(q, d->elem);
			o->fn(d->elem, o->data);
			d->delivered++;
			cond_resched();
		}
		atomic_set(&q->deferred_idle, 1);
		/*
		 * Idle before the re-check. A flag left set while we keep
		 * draining only costs a spurious kick.
		 */
		smp_mb();
		if (!deferred_ready(d, rs))
			break;
	}
	/* Producers that missed the flag: see deferred_recheck(). */
	if (!READ_ONCE(d->dying) && !atomic_fetch_inc(&d->recheck))
		call_rcu(&d->recheck_rcu, deferred_recheck);
}

/*
 * Kick every deferred observer's work. Producers may be in NMI: only this
 * IRQ bridge touches workqueue locks. queue_work() can requeue running work;
 * if it is already pending, that invocation will see the published slot. Do
 * not add a separate queued/running flag that could lose this handoff.
 */
static void deferred_wake_all(struct oqueue *q)
{
	struct oqueue_callback_observer *co;

	rcu_read_lock();
	list_for_each_entry_rcu(co, &q->deferred_callbacks, node)
		queue_work(system_unbound_wq, &co->deferred->work);
	rcu_read_unlock();
}

static void deferred_wake(struct irq_work *work)
{
	deferred_wake_all(container_of(work, struct oqueue, deferred_wake));
}

static void deferred_lazy_wake(struct irq_work *work)
{
	deferred_wake_all(container_of(work, struct oqueue,
				       deferred_lazy_wake));
}

static void callback_deferred_free(struct oqueue_callback_deferred *d)
{
	kfree(d->cursor);
	kvfree(d->elem);
	kfree(d);
}

/*
 * Called with q->lock held: a deferred observer reading from the next element
 * on each CPU, sharing the OQueue's deferred rings.
 */
static struct oqueue_callback_deferred *
callback_deferred_alloc(struct oqueue *q, struct oqueue_callback_observer *o)
{
	size_t size = q->type->size;
	struct oqueue_callback_deferred *d;
	struct oqueue_pcpu_rings *rs;
	unsigned int cpu;

	lockdep_assert_held(&q->lock);
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return ERR_PTR(-ENOMEM);
	d->owner = o;
	INIT_WORK(&d->work, callback_work);
	d->elem = kvzalloc(size, GFP_KERNEL);
	d->cursor = kcalloc(nr_cpu_ids, sizeof(*d->cursor), GFP_KERNEL);
	if (!d->elem || !d->cursor)
		goto err;
	rs = rcu_dereference_protected(q->deferred, lockdep_is_held(&q->lock));
	if (!rs) {
		rs = pcpu_rings_alloc(q, oqueue_strong_len(q));
		if (!rs)
			goto err;
		rcu_assign_pointer(q->deferred, rs);
	}
	for_each_possible_cpu(cpu)
		atomic_long_set(&d->cursor[cpu],
				atomic_long_read(&per_cpu_ptr(rs->pcpu, cpu)->head));
	return d;

err:
	callback_deferred_free(d);
	return ERR_PTR(-ENOMEM);
}

/*
 * A deferred observer's work has finished for good: the last one frees the
 * rings, after producers that might still push into them.
 */
static void deferred_put(struct oqueue *q)
{
	struct oqueue_pcpu_rings *rs = NULL;

	mutex_lock(&q->lock);
	if (!--q->nr_deferred)
		rs = rcu_replace_pointer(q->deferred, NULL,
					 lockdep_is_held(&q->lock));
	mutex_unlock(&q->lock);
	if (rs)
		call_rcu(&rs->rcu, pcpu_rings_free_rcu);
}

struct oqueue_callback_observer *
oqueue_attach_observer(struct oqueue *q, enum oqueue_observer_mode mode,
		       oqueue_observer_fn fn, void *data)
{
	enum oqueue_observer_mode base = mode & ~OQUEUE_OBSERVER_TIMESTAMPS;
	struct oqueue_callback_observer *o;
	int ret;

	if (!fn || (base != OQUEUE_OBSERVER_INLINE &&
		    base != OQUEUE_OBSERVER_DEFERRED))
		return ERR_PTR(-EINVAL);
	if (READ_ONCE(q->no_strong))
		return ERR_PTR(-EPERM);

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	o->q = q;
	o->fn = fn;
	o->data = data;
	o->timestamps = mode & OQUEUE_OBSERVER_TIMESTAMPS;

	mutex_lock(&q->lock);
	ret = oqueue_get_active(q);
	if (ret)
		goto err_unlock;
	if (base == OQUEUE_OBSERVER_DEFERRED) {
		o->deferred = callback_deferred_alloc(q, o);
		if (IS_ERR(o->deferred)) {
			ret = PTR_ERR(o->deferred);
			oqueue_put_active(q);
			goto err_unlock;
		}
		q->nr_deferred++;
	}
	if (o->timestamps && o->deferred)
		WRITE_ONCE(q->ts_other, q->ts_other + 1);
	else if (o->timestamps)
		WRITE_ONCE(q->ts_inline, q->ts_inline + 1);
	/* Take the observer's reference before publishing it to producers. */
	oqueue_get(q);
	list_add_tail_rcu(&o->node, o->deferred ?
			  &q->deferred_callbacks : &q->inline_callbacks);
	mutex_unlock(&q->lock);
	/* The worker goes idle, raising the OQueue's flag, by running once. */
	if (o->deferred)
		queue_work(system_unbound_wq, &o->deferred->work);
	return o;

err_unlock:
	mutex_unlock(&q->lock);
	kfree(o);
	return ERR_PTR(ret);
}
EXPORT_SYMBOL_GPL(oqueue_attach_observer);
ZAPOS_WRITES(oqueue_inline_callbacks, oqueue_attach_observer);
ZAPOS_WRITES(oqueue_deferred_callbacks, oqueue_attach_observer);

bool oqueue_callback_revoked(struct oqueue_callback_observer *o)
{
	return o->deferred && atomic_read(&o->deferred->revoked);
}
EXPORT_SYMBOL_GPL(oqueue_callback_revoked);

void oqueue_detach_observer(struct oqueue_callback_observer *o,
			     struct oqueue_callback_stats *stats)
{
	struct oqueue_callback_deferred *d = o->deferred;
	struct oqueue *q = o->q;

	/* Invalid self-detach must not deadlock waiting for its own work. */
	if (d && WARN_ON_ONCE(current_work() == &d->work))
		return;

	mutex_lock(&q->lock);
	list_del_rcu(&o->node);
	if (o->timestamps && d)
		WRITE_ONCE(q->ts_other, q->ts_other - 1);
	else if (o->timestamps)
		WRITE_ONCE(q->ts_inline, q->ts_inline - 1);
	oqueue_put_active(q);
	mutex_unlock(&q->lock);

	/* No producer may retain o/d or queue another IRQ notification. */
	synchronize_rcu();
	if (d) {
		/* Their handlers may still have been walking past o. */
		irq_work_sync(&q->deferred_wake);
		irq_work_sync(&q->deferred_lazy_wake);
		/*
		 * No more re-checks. A worker or re-check that read @dying too
		 * early arms one more, which sees it, clears @recheck and does
		 * nothing else.
		 */
		WRITE_ONCE(d->dying, true);
		smp_mb();
		flush_work(&d->work);
		do {
			rcu_barrier();
		} while (atomic_read(&d->recheck));
		/*
		 * Every reservation is now published. Kick once more to ensure
		 * even a worker that stopped at a publication hole drains it.
		 * No IRQ or re-check can requeue work after this flush begins.
		 */
		queue_work(system_unbound_wq, &d->work);
		flush_work(&d->work);
	}
	if (stats) {
		*stats = (struct oqueue_callback_stats) {};
		if (d) {
			/*
			 * The rings keep no per-observer reservations: what a
			 * revoked observer had not read is lost, not queued.
			 */
			stats->queued = d->delivered;
			stats->delivered = d->delivered;
			stats->revoked = atomic_read(&d->revoked);
		}
	}
	if (d) {
		callback_deferred_free(d);
		deferred_put(q);
	}
	kfree(o);
	oqueue_put(q);
}
EXPORT_SYMBOL_GPL(oqueue_detach_observer);
ZAPOS_WRITES(oqueue_inline_callbacks, oqueue_detach_observer);
ZAPOS_WRITES(oqueue_deferred_callbacks, oqueue_detach_observer);

/* ---- Weak observers ---- */

/*
 * Weak observers read the global history or the per-CPU one. An OQueue with
 * activation callbacks (a function OQueue) keeps each only while weak
 * observers of it are attached, as in Asterinas, so producers write no
 * history for strong observers alone. Other OQueues always keep the global
 * one, for oqueue_weak_observe_recent().
 */
int oqueue_attach_weak(struct oqueue *q, struct oqueue_weak_cursor *cur,
		       bool global, bool timestamps)
{
	struct oqueue_pcpu_rings *ph;
	struct oqueue_history *h;
	unsigned int cpu;
	int ret;

	memset(cur, 0, sizeof(*cur));
	cur->timestamps = timestamps;
	if (!global) {
		cur->pcpu = kcalloc(nr_cpu_ids, sizeof(*cur->pcpu), GFP_KERNEL);
		if (!cur->pcpu)
			return -ENOMEM;
	}

	mutex_lock(&q->lock);
	ret = oqueue_get_active(q);
	if (ret)
		goto out;
	ret = -ENOMEM;
	if (global) {
		h = rcu_dereference_protected(q->hist, lockdep_is_held(&q->lock));
		if (!h) {
			h = history_alloc(q);
			if (!h)
				goto err_active;
			rcu_assign_pointer(q->hist, h);
		}
		q->nr_weak_global++;
		/* Start with everything still in the history. */
		cur->next = max_t(long, atomic_long_read(&h->head) -
				  (long)(h->ring.mask + 1), 0);
	} else {
		ph = rcu_dereference_protected(q->pcpu_hist,
					       lockdep_is_held(&q->lock));
		if (!ph) {
			ph = pcpu_rings_alloc(q, q->history_len);
			if (!ph)
				goto err_active;
			rcu_assign_pointer(q->pcpu_hist, ph);
		}
		q->nr_weak_pcpu++;
		for_each_possible_cpu(cpu) {
			h = per_cpu_ptr(ph->pcpu, cpu);
			cur->pcpu[cpu] = max_t(long, atomic_long_read(&h->head) -
					       (long)(h->ring.mask + 1), 0);
		}
	}
	if (timestamps)
		WRITE_ONCE(q->ts_other, q->ts_other + 1);
	ret = 0;
	goto out;
err_active:
	oqueue_put_active(q);
out:
	mutex_unlock(&q->lock);
	if (ret) {
		kfree(cur->pcpu);
		cur->pcpu = NULL;
		return ret;
	}
	oqueue_get(q);
	return 0;
}

void oqueue_detach_weak(struct oqueue *q, struct oqueue_weak_cursor *cur)
{
	struct oqueue_pcpu_rings *ph = NULL;
	struct oqueue_history *h = NULL;

	mutex_lock(&q->lock);
	if (cur->timestamps)
		WRITE_ONCE(q->ts_other, q->ts_other - 1);
	if (cur->pcpu) {
		if (!--q->nr_weak_pcpu)
			ph = rcu_replace_pointer(q->pcpu_hist, NULL,
						 lockdep_is_held(&q->lock));
	} else if (!--q->nr_weak_global && q->ops) {
		h = rcu_replace_pointer(q->hist, NULL, lockdep_is_held(&q->lock));
	}
	oqueue_put_active(q);
	mutex_unlock(&q->lock);
	if (h)
		call_rcu(&h->rcu, history_free_rcu);
	if (ph)
		call_rcu(&ph->rcu, pcpu_rings_free_rcu);
	kfree(cur->pcpu);
	cur->pcpu = NULL;
	oqueue_put(q);
}

/*
 * Copy the element at *@next, or the first after it still in @h, into @elem
 * and step past it. Returns false once caught up with the producers.
 */
static bool history_next(struct oqueue_history *h, unsigned long *next,
			 void *elem, size_t size)
{
	for (;;) {
		unsigned long head = atomic_long_read(&h->head);
		unsigned long len = h->ring.mask + 1;
		unsigned long i = *next;
		atomic_long_t *seq;
		long s1, s2;

		if (i >= head)
			return false;
		if (head - i > len) {
			/* Overwritten. */
			*next = head - len;
			continue;
		}

		seq = slot_seq(&h->ring, i);
		s1 = atomic_long_read_acquire(seq);
		if (s1 < (long)i) {
			/* Not written yet; it is the newest, so wait for it. */
			if (i + 1 == head)
				return false;
			/* Lost to a delayed producer. */
			(*next)++;
			continue;
		}
		memcpy(elem, slot_data(&h->ring, i), size);
		/* Re-check seq after the copy, like read_seqcount_retry(). */
		smp_rmb();
		s2 = atomic_long_read(seq);
		(*next)++;
		if (s1 == (long)i && s2 == (long)i)
			return true;
	}
}

/*
 * Copy the next element after @cur still in its history into @elem. The
 * per-CPU history is read one CPU's elements after another, each CPU's in
 * order. Returns false once caught up with the producers.
 */
bool oqueue_weak_next(struct oqueue *q, struct oqueue_weak_cursor *cur,
		      void *elem)
{
	size_t size = q->type->size;
	struct oqueue_pcpu_rings *ph;
	struct oqueue_history *h;
	unsigned int i, cpu;
	bool found = false;

	rcu_read_lock();
	if (!cur->pcpu) {
		h = rcu_dereference(q->hist);
		cur->last = cur->next;
		if (h)
			found = history_next(h, &cur->next, elem, size);
		if (found)
			cur->last = cur->next - 1;
		goto out;
	}
	ph = rcu_dereference(q->pcpu_hist);
	if (!ph)
		goto out;
	for (i = 0, cpu = cur->cpu; i < nr_cpu_ids;
	     i++, cpu = (cpu + 1) % nr_cpu_ids) {
		if (!cpu_possible(cpu))
			continue;
		if (history_next(per_cpu_ptr(ph->pcpu, cpu), &cur->pcpu[cpu],
				 elem, size)) {
			cur->cpu = cur->last_cpu = cpu;
			cur->last = cur->pcpu[cpu] - 1;
			found = true;
			break;
		}
	}
out:
	rcu_read_unlock();
	if (found)
		elem_fixup(q, elem);
	return found;
}

void oqueue_weak_unread(struct oqueue_weak_cursor *cur)
{
	if (cur->pcpu)
		cur->pcpu[cur->last_cpu] = cur->last;
	else
		cur->next = cur->last;
}

/* The global index of the next element, or per-CPU, the sum of them. */
unsigned long oqueue_weak_pos(const struct oqueue_weak_cursor *cur)
{
	unsigned long pos = 0;
	unsigned int cpu;

	if (!cur->pcpu)
		return cur->next;
	for_each_possible_cpu(cpu)
		pos += cur->pcpu[cpu];
	return pos;
}

void oqueue_weak_seek_end(struct oqueue *q, struct oqueue_weak_cursor *cur,
			  unsigned long n)
{
	struct oqueue_pcpu_rings *ph;
	unsigned int cpu;

	if (!cur->pcpu) {
		unsigned long head = oqueue_weak_newest(q);

		cur->next = head > n ? head - n : 0;
		return;
	}
	rcu_read_lock();
	ph = rcu_dereference(q->pcpu_hist);
	for_each_possible_cpu(cpu) {
		unsigned long head = ph ?
			atomic_long_read(&per_cpu_ptr(ph->pcpu, cpu)->head) : 0;

		cur->pcpu[cpu] = head > n ? head - n : 0;
	}
	rcu_read_unlock();
}

/* Copy element @i of @h into @elem if it is still there. */
static bool history_read(struct oqueue_history *h, unsigned long i,
			 void *elem, size_t size)
{
	atomic_long_t *seq = slot_seq(&h->ring, i);
	long s1, s2;

	s1 = atomic_long_read_acquire(seq);
	if (s1 != (long)i)
		return false;
	memcpy(elem, slot_data(&h->ring, i), size);
	/* Re-check seq after the copy, like read_seqcount_retry(). */
	smp_rmb();
	s2 = atomic_long_read(seq);
	return s2 == (long)i;
}

unsigned int oqueue_weak_observe_recent(struct oqueue *q, unsigned int n,
					void *elems, bool *valid)
{
	size_t size = q->type->size;
	struct oqueue_history *h;
	unsigned int i, nr_valid = 0;
	unsigned long head;

	rcu_read_lock();
	h = rcu_dereference(q->hist);
	head = h ? atomic_long_read(&h->head) : 0;
	for (i = 0; i < n; i++) {
		/* Element n - 1 - i back from the newest. */
		unsigned long back = n - i;

		valid[i] = h && head >= back && back <= h->ring.mask + 1 &&
			   history_read(h, head - back, elems + i * size, size);
		if (valid[i])
			elem_fixup(q, elems + i * size);
		nr_valid += valid[i];
	}
	rcu_read_unlock();
	return nr_valid;
}
EXPORT_SYMBOL_GPL(oqueue_weak_observe_recent);

/*
 * As oqueue_weak_observe_recent(), but only the elements still there,
 * packed @stride bytes apart (at least the element's size), oldest first:
 * returns how many.
 */
unsigned int oqueue_weak_recent_packed(struct oqueue *q, unsigned int n,
				       void *elems, size_t stride)
{
	size_t size = q->type->size;
	struct oqueue_history *h;
	unsigned int i, nr = 0;
	unsigned long head;

	rcu_read_lock();
	h = rcu_dereference(q->hist);
	if (!h)
		goto out;
	head = atomic_long_read(&h->head);
	n = min3((unsigned long)n, head, h->ring.mask + 1);
	for (i = 0; i < n; i++) {
		void *e = elems + nr * stride;

		if (history_read(h, head - (n - i), e, size)) {
			elem_fixup(q, e);
			nr++;
		}
	}
out:
	rcu_read_unlock();
	return nr;
}

/*
 * A weak observer held by kernel code: a cursor into the per-CPU histories
 * of @q, so that producers on different CPUs never share a cache line for
 * it. While it is attached, a function OQueue keeps them.
 */
struct oqueue_weak_observer {
	struct oqueue		*q;
	struct oqueue_weak_cursor cur;
};

struct oqueue_weak_observer *oqueue_attach_weak_observer(struct oqueue *q,
							  bool timestamps)
{
	struct oqueue_weak_observer *w;
	int err;

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return ERR_PTR(-ENOMEM);
	err = oqueue_attach_weak(q, &w->cur, false, timestamps);
	if (err) {
		kfree(w);
		return ERR_PTR(err);
	}
	w->q = q;
	return w;
}
EXPORT_SYMBOL_GPL(oqueue_attach_weak_observer);

bool oqueue_weak_observer_next(struct oqueue_weak_observer *w, void *elem)
{
	return oqueue_weak_next(w->q, &w->cur, elem);
}
EXPORT_SYMBOL_GPL(oqueue_weak_observer_next);

void oqueue_detach_weak_observer(struct oqueue_weak_observer *w)
{
	oqueue_detach_weak(w->q, &w->cur);
	kfree(w);
}
EXPORT_SYMBOL_GPL(oqueue_detach_weak_observer);

/* The index the next element produced will get, in the global history. */
unsigned long oqueue_weak_newest(struct oqueue *q)
{
	struct oqueue_history *h;
	unsigned long head = 0;

	rcu_read_lock();
	h = rcu_dereference(q->hist);
	if (h)
		head = atomic_long_read(&h->head);
	rcu_read_unlock();
	return head;
}

/*
 * Called with q->weak_waiters raised by the caller: is there anything at or
 * after @cur? Producers kick q->weak_wq once weak_waiters is visible.
 */
bool oqueue_weak_wait_prepare(struct oqueue *q,
			      const struct oqueue_weak_cursor *cur)
{
	struct oqueue_pcpu_rings *ph;
	unsigned int cpu;
	bool ready = false;

	/* Pairs with the fully ordered head increment in history_push(). */
	smp_mb();
	if (READ_ONCE(q->dead))
		return true;
	if (!cur->pcpu)
		return oqueue_weak_newest(q) > cur->next;
	rcu_read_lock();
	ph = rcu_dereference(q->pcpu_hist);
	for_each_possible_cpu(cpu) {
		if (ph && atomic_long_read(&per_cpu_ptr(ph->pcpu, cpu)->head) >
			  READ_ONCE(cur->pcpu[cpu])) {
			ready = true;
			break;
		}
	}
	rcu_read_unlock();
	return ready;
}

/* ---- Lifetime and registry ---- */

struct oqueue *__oqueue_alloc(const char *path, const struct oqueue_type *type,
			      const struct oqueue_ops *ops, void *priv,
			      unsigned int hist_len)
{
	struct oqueue *q;

	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q)
		return NULL;
	q->path = kstrdup(path, GFP_KERNEL);
	if (!q->path) {
		kfree(q);
		return NULL;
	}
	q->type = type;
	q->ops = ops;
	q->priv = priv;
	q->history_len = hist_len ?: history_len;
	kref_init(&q->ref);
	mutex_init(&q->lock);
	INIT_LIST_HEAD(&q->observers);
	INIT_LIST_HEAD(&q->inline_callbacks);
	INIT_LIST_HEAD(&q->deferred_callbacks);
	INIT_LIST_HEAD(&q->registry_node);
	init_waitqueue_head(&q->weak_wq);
	init_irq_work(&q->weak_wake, weak_wake);
	init_irq_work(&q->deferred_wake, deferred_wake);
	q->deferred_lazy_wake = IRQ_WORK_INIT_LAZY(deferred_lazy_wake);

	/* Without activation callbacks the history is always kept. */
	if (!ops) {
		struct oqueue_history *h = history_alloc(q);

		if (!h) {
			kfree(q->path);
			kfree(q);
			return NULL;
		}
		RCU_INIT_POINTER(q->hist, h);
	}
	return q;
}

static void oqueue_release(struct kref *ref)
{
	struct oqueue *q = container_of(ref, struct oqueue, ref);
	struct oqueue_history *h = rcu_dereference_protected(q->hist, true);

	irq_work_sync(&q->weak_wake);
	irq_work_sync(&q->deferred_wake);
	irq_work_sync(&q->deferred_lazy_wake);
	if (h) {
		/* oqueue_destroy() has already waited for producers. */
		ring_free(&h->ring);
		kfree(h);
	}
	kfree(q->path);
	kfree(q);
}

void oqueue_get(struct oqueue *q)
{
	kref_get(&q->ref);
}

void oqueue_put(struct oqueue *q)
{
	kref_put(&q->ref, oqueue_release);
}
EXPORT_SYMBOL_GPL(oqueue_put);

struct oqueue *oqueue_find(const char *path)
{
#ifdef CONFIG_OQUEUE_FPROBE
	if (str_has_prefix(path, "fn.")) {
		const char *const *kind;

		for (kind = oqueue_fn_kinds; *kind; kind++) {
			size_t plen = strlen(path), klen = strlen(*kind);
			struct oqueue *q;
			char *sym;

			/* "fn." <sym> "." <kind>; symbols may contain dots. */
			if (plen <= 3 + 1 + klen ||
			    strcmp(path + plen - klen, *kind) ||
			    path[plen - klen - 1] != '.')
				continue;
			sym = kstrndup(path + 3, plen - 3 - 1 - klen,
				       GFP_KERNEL);
			if (!sym)
				return ERR_PTR(-ENOMEM);
			q = oqueue_fn_get(sym, *kind);
			kfree(sym);
			return q;
		}
	}
#endif
	return oqueue_lookup(path) ?: ERR_PTR(-ENOENT);
}
EXPORT_SYMBOL_GPL(oqueue_find);

struct oqueue *oqueue_create(const char *path, const struct oqueue_type *type,
			     unsigned int hist_len)
{
	struct oqueue *q, *other;

	q = __oqueue_alloc(path, type, NULL, NULL, hist_len);
	if (!q)
		return ERR_PTR(-ENOMEM);

	mutex_lock(&registry_lock);
	list_for_each_entry(other, &registry, registry_node) {
		if (!strcmp(other->path, path)) {
			mutex_unlock(&registry_lock);
			oqueue_put(q);
			return ERR_PTR(-EEXIST);
		}
	}
	list_add_tail(&q->registry_node, &registry);
	q->published = true;
	mutex_unlock(&registry_lock);
	return q;
}
EXPORT_SYMBOL_GPL(oqueue_create);
ZAPOS_WRITES(oqueue_registry, oqueue_create);

int oqueue_set_strong_len(struct oqueue *q, unsigned int len)
{
	if (len > OQUEUE_STRONG_LEN_MAX)
		return -EINVAL;
	WRITE_ONCE(q->strong_len, len);
	return 0;
}
EXPORT_SYMBOL_GPL(oqueue_set_strong_len);

/*
 * Unpublish @q and drop the creator's reference. The caller must have stopped
 * producing. Open readers keep @q alive and see EOF.
 */
void oqueue_destroy(struct oqueue *q)
{
	struct oqueue_observer *o;

	if (IS_ERR_OR_NULL(q))
		return;

	mutex_lock(&registry_lock);
	if (q->published) {
		list_del_init(&q->registry_node);
		q->published = false;
	}
	mutex_unlock(&registry_lock);

	mutex_lock(&q->lock);
	q->dead = true;
	list_for_each_entry(o, &q->observers, node)
		wake_up_all(&o->wq);
	wake_up_all(&q->weak_wq);
	mutex_unlock(&q->lock);

	synchronize_rcu();
	oqueue_put(q);
}
EXPORT_SYMBOL_GPL(oqueue_destroy);
ZAPOS_WRITES(oqueue_registry, oqueue_destroy);

struct oqueue *oqueue_lookup(const char *path)
{
	struct oqueue *q;

	mutex_lock(&registry_lock);
	list_for_each_entry(q, &registry, registry_node) {
		if (!strcmp(q->path, path)) {
			oqueue_get(q);
			mutex_unlock(&registry_lock);
			return q;
		}
	}
	mutex_unlock(&registry_lock);
	return NULL;
}

int oqueue_for_each(int (*fn)(struct oqueue *q, void *data), void *data)
{
	struct oqueue *q;
	int ret = 0;

	mutex_lock(&registry_lock);
	list_for_each_entry(q, &registry, registry_node) {
		ret = fn(q, data);
		if (ret)
			break;
	}
	mutex_unlock(&registry_lock);
	return ret;
}
