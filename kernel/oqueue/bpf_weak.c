// SPDX-License-Identifier: GPL-2.0
/*
 * BPF weak observers and BPF threads, through struct_ops.
 *
 * Weak observers: a struct oqueue_bpf_weak_observer map keeps a weak
 * observer of the OQueue at @path (<linux/oqueue.h>): a cursor into its
 * per-CPU histories, or its global one, that BPF programs read through
 * kfuncs on their own cadence. The map has no programs. It is a handle,
 * named by @name, which any OQueue program may read: a replacement's
 * inline code, an observer, a guard, a thread, a policy's own or another
 * policy's. Programs cannot refer to a struct_ops map directly (the
 * verifier refuses it), so they look it up by name with
 * bpf_oqueue_weak_find(), which returns the map's ID; that ID is the
 * handle the other kfuncs take, and userspace sees it as the map's ID too.
 * With @policy, the map is a member of that policy: the observer is
 * attached while the policy warms up or is active, and detached when it
 * stops; without, while the map is registered.
 *
 * Readers never block a producer and never wait for each other: one
 * cursor, one reader at a time, and a reader that finds another reading
 * gets -EBUSY rather than spinning, so that the kfuncs are usable in any
 * context, NMI included, from programs that cannot sleep. Each call reads
 * one element (bpf_oqueue_weak_next()), or a bounded number of the most
 * recent (bpf_oqueue_weak_recent()), so a replacement's work stays
 * bounded. The cursor is the map's: memory of the policy, no ZAPOS set, so
 * the kfuncs write nothing recovery restores and are no side actions.
 *
 * Threads: a struct oqueue_bpf_thread map runs its run() program over and
 * over on a kernel thread of its own (<linux/oqueue_thread.h>), while its
 * policy warms up or is active, or, with no policy, while the map is
 * registered. run() may be sleepable; it returns the milliseconds until the
 * kernel calls it again, or a negative number to stop until its policy
 * starts again. Each call is bounded by the verifier, and by the thread's
 * CPU budget: a call over it kills the thread when it returns and revokes
 * its policy. A guard's thread is the run() of struct oqueue_bpf_guard
 * (bpf.c). Only the programs of these two run on a thread, so only they
 * may call the kfuncs that wait: bpf_oqueue_thread_sleep_ms() and
 * bpf_oqueue_weak_wait(), and bpf_oqueue_thread_should_stop().
 */
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <linux/oqueue.h>
#include <linux/oqueue_guard.h>
#include <linux/oqueue_replace.h>
#include <linux/oqueue_thread.h>
#include <linux/srcu.h>
#include <linux/slab.h>
#include <linux/wait.h>
#include <linux/xarray.h>
#include <linux/zapos.h>

#include "internal.h"
#include "bpf_internal.h"

#define OQUEUE_BPF_PATH_MAX	128
/* The most elements one bpf_oqueue_weak_recent() copies. */
#define OQUEUE_WEAK_RECENT_MAX	1024

/* @mode of struct oqueue_bpf_weak_observer, or'd with OQUEUE_OBSERVER_TIMESTAMPS. */
enum oqueue_weak_mode {
	/* Each CPU's history, in order per CPU (the default). */
	OQUEUE_WEAK_PERCPU	= 0,
	/* The global history, in production order. */
	OQUEUE_WEAK_GLOBAL	= 1,
};

/* The state of one weak observer map. */
struct oqueue_weak_handle {
	u32			id;
	char			name[OQUEUE_POLICY_NAME_LEN];
	struct oqueue		*q;
	bool			global;
	bool			timestamps;
	/*
	 * Bit 0: held by the one reader of the cursor, with preemption
	 * off, and by whoever attaches or detaches it.
	 */
	unsigned long		busy;
	/* Under busy: the cursor may be read. */
	bool			attached;
	/* Its policy warms up or is active (or it has none). */
	bool			live;
	struct oqueue_weak_cursor cur;
	/* oqueue_weak_pos() when attached, and elements returned since. */
	unsigned long		start;
	u64			nread;
	/* Lost while attached before. */
	u64			lost;
	/* Serialises attaching and detaching. */
	struct mutex		lock;
	struct work_struct	detach_work;
	/* Its map is going: waiters stop waiting. */
	bool			dead;
	struct oqueue_policy_observer *member;
};

/*
 * Weak observer maps by ID, under RCU for the kfuncs, and under oq_weak_srcu
 * for bpf_oqueue_weak_wait(), which sleeps.
 */
static DEFINE_XARRAY(oq_weak_handles);
DEFINE_STATIC_SRCU(oq_weak_srcu);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_bpf_weak_handles, oq_weak_handles, ZAPOS_ORDER_FREE);
/* Serialises names. */
static DEFINE_MUTEX(oq_weak_lock);

static void oq_weak_busy_lock(struct oqueue_weak_handle *w)
{
	while (test_and_set_bit_lock(0, &w->busy))
		cpu_relax();
}

static void oq_weak_busy_unlock(struct oqueue_weak_handle *w)
{
	clear_bit_unlock(0, &w->busy);
}

/* Under busy, attached: what the cursor skipped since it was attached. */
static u64 oq_weak_lost_now(struct oqueue_weak_handle *w)
{
	return oqueue_weak_pos(&w->cur) - w->start - w->nread;
}

static int oq_weak_start(void *data)
{
	struct oqueue_weak_handle *w = data;
	int err = 0;

	mutex_lock(&w->lock);
	/* Still attached, if its detach is pending: keep it. */
	if (!w->attached) {
		err = oqueue_attach_weak(w->q, &w->cur, w->global,
					 w->timestamps);
		if (err)
			goto out;
		w->start = oqueue_weak_pos(&w->cur);
		w->nread = 0;
		oq_weak_busy_lock(w);
		w->attached = true;
		oq_weak_busy_unlock(w);
	}
	WRITE_ONCE(w->live, true);
out:
	mutex_unlock(&w->lock);
	return err;
}

/* Under w->lock. */
static void oq_weak_detach(struct oqueue_weak_handle *w)
{
	if (!w->attached)
		return;
	oq_weak_busy_lock(w);
	w->lost += oq_weak_lost_now(w);
	w->attached = false;
	oq_weak_busy_unlock(w);
	oqueue_detach_weak(w->q, &w->cur);
}

static void oq_weak_detach_workfn(struct work_struct *work)
{
	struct oqueue_weak_handle *w =
		container_of(work, struct oqueue_weak_handle, detach_work);

	mutex_lock(&w->lock);
	/* Its policy started again before this ran: it stays. */
	if (!READ_ONCE(w->live))
		oq_weak_detach(w);
	mutex_unlock(&w->lock);
}

/*
 * Part of a policy's transition: no reader gets an element after this, and
 * the history is let go of from a work item (a function OQueue's producer
 * is unregistered when its last weak observer goes).
 */
static void oq_weak_stop(void *data)
{
	struct oqueue_weak_handle *w = data;

	WRITE_ONCE(w->live, false);
	queue_work(system_dfl_wq, &w->detach_work);
}

static const struct oqueue_policy_member_ops oq_weak_member_ops = {
	.start	= oq_weak_start,
	.stop	= oq_weak_stop,
};

/*
 * A BPF weak observer of the OQueue at @path, named @name, which must be
 * unique among them: the handle that programs read it by (see the top of
 * this file). @mode is OQUEUE_WEAK_PERCPU (the default) or
 * OQUEUE_WEAK_GLOBAL, or'd with OQUEUE_OBSERVER_TIMESTAMPS for elements
 * with timestamps. With @policy, it is that policy's member. @elem_size
 * (the size of the OQueue's elements), @handle (the map's ID) and @weak
 * are set by the kernel.
 */
struct oqueue_bpf_weak_observer {
	char name[OQUEUE_POLICY_NAME_LEN];
	char path[OQUEUE_BPF_PATH_MAX];
	u32 mode;
	char policy[OQUEUE_POLICY_NAME_LEN];
	u32 elem_size;
	u32 handle;
	struct oqueue_weak_handle *weak;
};

/* No programs; struct_ops wants stubs all the same. */
static struct oqueue_bpf_weak_observer oq_bpf_weak_stubs;

static bool oq_weak_mode_valid(u32 mode)
{
	enum oqueue_weak_mode m = mode & ~OQUEUE_OBSERVER_TIMESTAMPS;

	return m == OQUEUE_WEAK_PERCPU || m == OQUEUE_WEAK_GLOBAL;
}

static int oq_bpf_weak_init_member(const struct btf_type *t,
				   const struct btf_member *member,
				   void *kdata, const void *udata)
{
	const struct oqueue_bpf_weak_observer *u = udata;
	struct oqueue_bpf_weak_observer *k = kdata;
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oqueue_bpf_weak_observer, name):
	case offsetof(struct oqueue_bpf_weak_observer, policy):
		return oq_bpf_init_name(kdata, udata, moff);
	case offsetof(struct oqueue_bpf_weak_observer, path):
		if (strnlen(u->path, sizeof(u->path)) == sizeof(u->path))
			return -EINVAL;
		strscpy(k->path, u->path);
		return 1;
	case offsetof(struct oqueue_bpf_weak_observer, mode):
		if (!oq_weak_mode_valid(u->mode))
			return -EINVAL;
		k->mode = u->mode;
		return 1;
	default:
		return 0;
	}
}

static int oq_bpf_weak_validate(void *kdata)
{
	struct oqueue_bpf_weak_observer *k = kdata;

	return k->name[0] && k->path[0] && oq_weak_mode_valid(k->mode) ?
	       0 : -EINVAL;
}

static int oq_weak_insert(struct oqueue_weak_handle *w)
{
	struct oqueue_weak_handle *o;
	unsigned long id;
	int err;

	mutex_lock(&oq_weak_lock);
	xa_for_each(&oq_weak_handles, id, o) {
		if (!strcmp(o->name, w->name)) {
			mutex_unlock(&oq_weak_lock);
			return -EEXIST;
		}
	}
	err = xa_insert(&oq_weak_handles, w->id, w, GFP_KERNEL);
	mutex_unlock(&oq_weak_lock);
	return err;
}
ZAPOS_WRITES(oqueue_bpf_weak_handles, oq_weak_insert);

/* No kfunc finds @w after this, and none still uses it unless it holds a ref. */
static void oq_weak_erase(struct oqueue_weak_handle *w)
{
	xa_erase(&oq_weak_handles, w->id);
	synchronize_rcu();
}
ZAPOS_WRITES(oqueue_bpf_weak_handles, oq_weak_erase);

static int oq_bpf_weak_reg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_weak_observer *k = kdata;
	struct oqueue_policy_observer *m;
	struct oqueue_weak_handle *w;
	struct oqueue *q;
	int err;

	err = oq_bpf_weak_validate(k);
	if (err)
		return err;
	q = oqueue_find(k->path);
	if (IS_ERR(q))
		return PTR_ERR(q);
	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w) {
		oqueue_put(q);
		return -ENOMEM;
	}
	w->id = bpf_struct_ops_id(kdata);
	strscpy(w->name, k->name);
	w->q = q;
	w->global = (k->mode & ~OQUEUE_OBSERVER_TIMESTAMPS) == OQUEUE_WEAK_GLOBAL;
	w->timestamps = k->mode & OQUEUE_OBSERVER_TIMESTAMPS;
	mutex_init(&w->lock);
	INIT_WORK(&w->detach_work, oq_weak_detach_workfn);
	k->elem_size = q->type->size;
	k->handle = w->id;
	WRITE_ONCE(k->weak, w);

	err = oq_weak_insert(w);
	if (err)
		goto out_free;
	if (k->policy[0]) {
		m = oq_bpf_member_add(k->policy, kdata, &oq_weak_member_ops, w);
		if (IS_ERR(m)) {
			err = PTR_ERR(m);
			goto out_erase;
		}
		w->member = m;
	} else {
		err = oq_weak_start(w);
		if (err)
			goto out_erase;
	}
	return 0;

out_erase:
	oq_weak_erase(w);
out_free:
	WRITE_ONCE(k->weak, NULL);
	oqueue_put(q);
	kfree(w);
	return err;
}

static void oq_bpf_weak_unreg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_weak_observer *k = kdata;
	struct oqueue_weak_handle *w = k->weak;

	if (w->member)
		oq_bpf_member_remove(k->policy, w->member);
	else
		oq_weak_stop(w);
	oq_weak_erase(w);
	/* Out of bpf_oqueue_weak_wait(), and wait for those still in it. */
	WRITE_ONCE(w->dead, true);
	wake_up_all(&w->q->weak_wq);
	synchronize_srcu(&oq_weak_srcu);
	cancel_work_sync(&w->detach_work);
	mutex_lock(&w->lock);
	oq_weak_detach(w);
	mutex_unlock(&w->lock);
	pr_info("oqueue: weak observer %s path=%s read=%llu lost=%llu\n",
		w->name, k->path, (unsigned long long)w->nread,
		(unsigned long long)w->lost);
	WRITE_ONCE(k->weak, NULL);
	oqueue_put(w->q);
	kfree(w);
}

static int oq_bpf_weak_check_member(const struct btf_type *t,
				    const struct btf_member *member,
				    const struct bpf_prog *prog)
{
	return -EINVAL;
}

static struct bpf_struct_ops oq_bpf_weak_ops = {
	.verifier_ops	= &oq_bpf_verifier_ops,
	.init		= oq_bpf_init,
	.check_member	= oq_bpf_weak_check_member,
	.init_member	= oq_bpf_weak_init_member,
	.validate	= oq_bpf_weak_validate,
	.reg		= oq_bpf_weak_reg,
	.unreg		= oq_bpf_weak_unreg,
	.cfi_stubs	= &oq_bpf_weak_stubs,
	.name		= "oqueue_bpf_weak_observer",
};

/* ---- Threads ---- */

/*
 * A BPF thread: run() is called over and over on a kernel thread of its
 * own, "oq-<name>" (or the policy's name), while the policy named @policy
 * warms up or is active, or, with no @policy, while the map is registered.
 * It returns the milliseconds to the next call (1 to 3600000), or a
 * negative number to stop until its policy starts again. It may be
 * sleepable. @thread and @member are set by the kernel.
 */
struct oqueue_bpf_thread {
	int (*run)(void);
	char name[OQUEUE_POLICY_NAME_LEN];
	char policy[OQUEUE_POLICY_NAME_LEN];
	struct oqueue_thread *thread;
	struct oqueue_policy_observer *member;
};

static int oqueue_bpf_thread__run(void) { return 0; }

static struct oqueue_bpf_thread oq_bpf_thread_stubs = {
	.run	= oqueue_bpf_thread__run,
};

static int oq_bpf_thread_run(void *data)
{
	struct oqueue_bpf_thread *k = data;

	return k->run();
}

/* A policy's thread over budget: the policy goes, as a guard would revoke it. */
static void oq_bpf_thread_overrun(void *data, u64 ns)
{
	struct oqueue_bpf_thread *k = data;
	char reason[OQUEUE_GUARD_REASON_LEN];

	if (!k->policy[0])
		return;
	snprintf(reason, sizeof(reason), "thread %.24s ran %llu ms, over its budget",
		 k->name[0] ? k->name : k->policy, ns / NSEC_PER_MSEC);
	__oqueue_policy_revoke_by_name(k->policy, reason, 0);
}

static int oq_bpf_thread_start(void *data)
{
	oqueue_thread_start(data);
	return 0;
}

static void oq_bpf_thread_stop(void *data)
{
	oqueue_thread_stop(data);
}

static const struct oqueue_policy_member_ops oq_bpf_thread_member_ops = {
	.start	= oq_bpf_thread_start,
	.stop	= oq_bpf_thread_stop,
};

/* run() may sleep: it is called from its thread. */
static int oq_bpf_thread_check_member(const struct btf_type *t,
				      const struct btf_member *member,
				      const struct bpf_prog *prog)
{
	return 0;
}

static int oq_bpf_thread_init_member(const struct btf_type *t,
				     const struct btf_member *member,
				     void *kdata, const void *udata)
{
	u32 moff = __btf_member_bit_offset(t, member) / 8;

	switch (moff) {
	case offsetof(struct oqueue_bpf_thread, name):
	case offsetof(struct oqueue_bpf_thread, policy):
		return oq_bpf_init_name(kdata, udata, moff);
	default:
		return 0;
	}
}

static int oq_bpf_thread_validate(void *kdata)
{
	struct oqueue_bpf_thread *k = kdata;

	return k->run ? oq_bpf_kfuncs_allowed(kdata) : -EINVAL;
}

static int oq_bpf_thread_reg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_thread *k = kdata;
	struct oqueue_policy_observer *m;
	struct oqueue_thread *t;
	int err;

	err = oq_bpf_thread_validate(k);
	if (err)
		return err;
	t = oqueue_thread_create(k->name[0] ? k->name :
				 k->policy[0] ? k->policy : "bpf",
				 oq_bpf_thread_run, oq_bpf_thread_overrun, k);
	if (IS_ERR(t))
		return PTR_ERR(t);
	k->thread = t;
	if (!k->policy[0]) {
		oqueue_thread_start(t);
		return 0;
	}
	m = oq_bpf_member_add(k->policy, kdata, &oq_bpf_thread_member_ops, t);
	if (IS_ERR(m)) {
		oqueue_thread_destroy(t);
		k->thread = NULL;
		return PTR_ERR(m);
	}
	k->member = m;
	return 0;
}

static void oq_bpf_thread_unreg(void *kdata, struct bpf_link *link)
{
	struct oqueue_bpf_thread *k = kdata;

	/* Not started again, then no call after this. */
	if (k->member)
		oq_bpf_member_remove(k->policy, k->member);
	k->member = NULL;
	oqueue_thread_destroy(k->thread);
	k->thread = NULL;
	/* A policy's member is recovered from with its policy. */
	if (!k->policy[0])
		oq_bpf_reset_after(kdata, "thread-detached",
				   k->name[0] ? k->name : "bpf");
}

static struct bpf_struct_ops oq_bpf_thread_ops = {
	.verifier_ops	= &oq_bpf_verifier_ops,
	.init		= oq_bpf_init,
	.check_member	= oq_bpf_thread_check_member,
	.init_member	= oq_bpf_thread_init_member,
	.validate	= oq_bpf_thread_validate,
	.reg		= oq_bpf_thread_reg,
	.unreg		= oq_bpf_thread_unreg,
	.cfi_stubs	= &oq_bpf_thread_stubs,
	.name		= "oqueue_bpf_thread",
};

/* ---- kfuncs ---- */

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_weak_find() - Look a weak observer map up by name
 * @name__str: its @name
 *
 * Any context. The handle stays valid while the map is registered; once a
 * kfunc returns -ENOENT for it, look the name up again.
 *
 * Return: the handle (the map's ID, > 0), or -ENOENT.
 */
__bpf_kfunc int bpf_oqueue_weak_find(const char *name__str)
{
	struct oqueue_weak_handle *w;
	unsigned long id;
	int ret = -ENOENT;

	rcu_read_lock();
	xa_for_each(&oq_weak_handles, id, w) {
		if (!strcmp(w->name, name__str)) {
			ret = w->id;
			break;
		}
	}
	rcu_read_unlock();
	return ret;
}

/**
 * bpf_oqueue_weak_next() - Read the next element of a weak observer
 * @handle: of bpf_oqueue_weak_find()
 * @buf: room for one element, initialized: a function's entry OQueue's is a
 *	struct oqueue_fn_entry, its exit OQueue's a struct
 *	oqueue_fn_exit, another's of its type (the map's @elem_size)
 * @buf__sz: its size
 *
 * Copies the oldest element still in the history after the last one read,
 * and steps past it; elements overwritten before they were read are lost,
 * and counted (bpf_oqueue_weak_lost()). Per-CPU, each CPU's elements come
 * in the order that CPU produced them, one CPU's after another's; global,
 * in production order. Any context, NMI included; never waits.
 *
 * Return: the element's size; 0 once caught up with the producers;
 * -ENOENT for no such handle; -EAGAIN while its policy neither warms up
 * nor is active; -EBUSY while another program reads it; -E2BIG if @buf is
 * smaller than an element.
 */
__bpf_kfunc int bpf_oqueue_weak_next(u32 handle, void *buf, u32 buf__sz)
{
	struct oqueue_weak_handle *w;
	u32 size;
	int ret;

	rcu_read_lock();
	w = xa_load(&oq_weak_handles, handle);
	if (!w) {
		ret = -ENOENT;
		goto out;
	}
	size = w->q->type->size;
	if (buf__sz < size) {
		ret = -E2BIG;
		goto out;
	}
	preempt_disable();
	if (test_and_set_bit_lock(0, &w->busy)) {
		ret = -EBUSY;
	} else {
		if (!READ_ONCE(w->live) || !w->attached) {
			ret = -EAGAIN;
		} else if (oqueue_weak_next(w->q, &w->cur, buf)) {
			w->nread++;
			ret = size;
		} else {
			ret = 0;
		}
		oq_weak_busy_unlock(w);
	}
	preempt_enable();
	if (ret > 0 && buf__sz > size)
		memset(buf + size, 0, buf__sz - size);
out:
	rcu_read_unlock();
	return ret;
}

/**
 * bpf_oqueue_weak_recent() - Copy the most recent elements of a weak observer
 * @handle: of bpf_oqueue_weak_find(), of a map with OQUEUE_WEAK_GLOBAL
 * @buf: room for the elements, initialized
 * @buf__sz: its size
 * @stride: bytes from one element to the next in @buf, at least the
 *	element's size: sizeof(struct oqueue_fn_entry) for an array of them;
 *	the bytes past each element are zeroed
 *
 * The @buf__sz / @stride most recent elements of the OQueue's global
 * history (at most 1024), those not overwritten while being copied, oldest
 * first, without moving the cursor: as Asterinas' weak_observe_recent().
 * Any context, NMI included; never waits.
 *
 * Return: how many it copied; -ENOENT, -EAGAIN as bpf_oqueue_weak_next();
 * -EOPNOTSUPP for a per-CPU observer; -EINVAL for a stride smaller than an
 * element.
 */
__bpf_kfunc int bpf_oqueue_weak_recent(u32 handle, void *buf, u32 buf__sz,
				       u32 stride)
{
	struct oqueue_weak_handle *w;
	unsigned int n, i;
	u32 size;
	int ret;

	rcu_read_lock();
	w = xa_load(&oq_weak_handles, handle);
	if (!w) {
		ret = -ENOENT;
		goto out;
	}
	size = w->q->type->size;
	if (!w->global) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	if (stride < size) {
		ret = -EINVAL;
		goto out;
	}
	if (!READ_ONCE(w->live)) {
		ret = -EAGAIN;
		goto out;
	}
	n = min_t(u32, buf__sz / stride, OQUEUE_WEAK_RECENT_MAX);
	ret = oqueue_weak_recent_packed(w->q, n, buf, stride);
	if (stride > size)
		for (i = 0; i < ret; i++)
			memset(buf + i * stride + size, 0, stride - size);
out:
	rcu_read_unlock();
	return ret;
}

/**
 * bpf_oqueue_weak_lost() - How many elements a weak observer has lost
 * @handle: of bpf_oqueue_weak_find()
 *
 * The elements produced while it was attached that it did not return
 * because they were overwritten before it read them (or lost to a producer
 * that a full lap of the history overtook). Any context, NMI included.
 *
 * Return: the count, or -ENOENT, or -EBUSY while another program reads it.
 */
__bpf_kfunc s64 bpf_oqueue_weak_lost(u32 handle)
{
	struct oqueue_weak_handle *w;
	s64 ret;

	rcu_read_lock();
	w = xa_load(&oq_weak_handles, handle);
	if (!w) {
		ret = -ENOENT;
		goto out;
	}
	preempt_disable();
	if (test_and_set_bit_lock(0, &w->busy)) {
		ret = -EBUSY;
	} else {
		ret = w->lost + (w->attached ? oq_weak_lost_now(w) : 0);
		oq_weak_busy_unlock(w);
	}
	preempt_enable();
out:
	rcu_read_unlock();
	return ret;
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_bpf_weak_ids)
BTF_ID_FLAGS(func, bpf_oqueue_weak_find)
BTF_ID_FLAGS(func, bpf_oqueue_weak_next)
BTF_ID_FLAGS(func, bpf_oqueue_weak_recent)
BTF_ID_FLAGS(func, bpf_oqueue_weak_lost)
BTF_KFUNCS_END(oq_bpf_weak_ids)

static const struct btf_kfunc_id_set oq_bpf_weak_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_bpf_weak_ids,
};

/* Whether @w has anything to read, or its waiter should stop waiting. */
static bool oq_weak_wake(struct oqueue_weak_handle *w)
{
	bool ready = true;

	if (oqueue_thread_should_stop() || READ_ONCE(w->dead) ||
	    !READ_ONCE(w->live))
		return true;
	preempt_disable();
	/* Being read: go and see. */
	if (!test_and_set_bit_lock(0, &w->busy)) {
		ready = !w->attached || oqueue_weak_wait_prepare(w->q, &w->cur);
		oq_weak_busy_unlock(w);
	}
	preempt_enable();
	return ready;
}

__bpf_kfunc_start_defs();

/**
 * bpf_oqueue_weak_wait() - Wait for a weak observer to have elements
 * @handle: of bpf_oqueue_weak_find()
 * @timeout_ms: at most this long (at most 3600000)
 *
 * From a thread's run() only (sleepable): sleeps until the OQueue produces
 * an element the observer has not read, the timeout passes, or the thread
 * is told to stop.
 *
 * Return: 1 if there may be elements, 0 after the timeout, -EINTR if the
 * thread is told to stop, -EAGAIN while the observer's policy neither warms
 * up nor is active (or once its map goes), -ENOENT for no such handle,
 * -EINVAL outside a thread.
 */
__bpf_kfunc int bpf_oqueue_weak_wait(u32 handle, u32 timeout_ms)
{
	struct oqueue_weak_handle *w;
	struct oqueue *q;
	long left;
	int ret, idx;

	if (!oqueue_thread_current())
		return -EINVAL;
	idx = srcu_read_lock(&oq_weak_srcu);
	w = xa_load(&oq_weak_handles, handle);
	if (!w) {
		ret = -ENOENT;
		goto out;
	}
	q = w->q;
	atomic_inc(&q->weak_waiters);
	left = wait_event_interruptible_timeout(q->weak_wq, oq_weak_wake(w),
		msecs_to_jiffies(min(timeout_ms, OQUEUE_THREAD_PERIOD_MAX_MS)));
	atomic_dec(&q->weak_waiters);
	if (oqueue_thread_should_stop())
		ret = -EINTR;
	else if (READ_ONCE(w->dead) || !READ_ONCE(w->live))
		ret = -EAGAIN;
	else
		ret = left > 0;
out:
	srcu_read_unlock(&oq_weak_srcu, idx);
	return ret;
}

/**
 * bpf_oqueue_thread_sleep_ms() - Sleep in a thread's run()
 * @ms: how long, at most 3600000
 *
 * From a thread's run() only (sleepable). Returns early once the thread is
 * told to stop: its policy stopped, or its map is being detached.
 *
 * Return: 0, -EINTR if told to stop, or -EINVAL outside a thread.
 */
__bpf_kfunc int bpf_oqueue_thread_sleep_ms(u32 ms)
{
	return oqueue_thread_sleep_ms(ms);
}

/**
 * bpf_oqueue_thread_should_stop() - Whether the calling thread should stop
 *
 * From a thread's run() only: a run() that loops should stop when this
 * says so; the kernel calls it again when its policy starts again.
 *
 * Return: true once told to stop, and outside a thread.
 */
__bpf_kfunc bool bpf_oqueue_thread_should_stop(void)
{
	return oqueue_thread_should_stop();
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(oq_bpf_thread_ids)
BTF_ID_FLAGS(func, bpf_oqueue_weak_wait, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_oqueue_thread_sleep_ms, KF_SLEEPABLE)
BTF_ID_FLAGS(func, bpf_oqueue_thread_should_stop)
BTF_KFUNCS_END(oq_bpf_thread_ids)

/* The kfuncs that wait are for the programs that run on a thread. */
static int oq_bpf_thread_filter(const struct bpf_prog *prog, u32 kfunc_id)
{
	if (!btf_id_set8_contains(&oq_bpf_thread_ids, kfunc_id))
		return 0;
	return prog->type == BPF_PROG_TYPE_STRUCT_OPS &&
	       (prog->aux->st_ops == &oq_bpf_thread_ops ||
		prog->aux->st_ops == &oq_bpf_guard_ops) ? 0 : -EACCES;
}

static const struct btf_kfunc_id_set oq_bpf_thread_set = {
	.owner	= THIS_MODULE,
	.set	= &oq_bpf_thread_ids,
	.filter	= oq_bpf_thread_filter,
};

static int __init oqueue_bpf_weak_init(void)
{
	int err;

	err = register_bpf_struct_ops(&oq_bpf_weak_ops,
				      oqueue_bpf_weak_observer);
	if (err)
		pr_warn("oqueue: cannot register BPF weak observers: %d\n", err);
	err = register_bpf_struct_ops(&oq_bpf_thread_ops, oqueue_bpf_thread);
	if (err)
		pr_warn("oqueue: cannot register BPF threads: %d\n", err);
	err = register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_bpf_weak_set) ?:
	      register_btf_kfunc_id_set(BPF_PROG_TYPE_STRUCT_OPS,
					&oq_bpf_thread_set);
	if (err)
		pr_warn("oqueue: cannot register the weak observer and thread kfuncs: %d\n",
			err);
	return 0;
}
late_initcall(oqueue_bpf_weak_init);
