// SPDX-License-Identifier: GPL-2.0
/*
 * Observers that are members of a policy; see
 * <linux/oqueue_policy_observer.h>.
 *
 * replace.c calls oqueue_policy_observers_attach() when a policy starts
 * warming up or is activated, and oqueue_policy_observers_detach() when it
 * stops, with its own lock held. Attaching happens there and then, so
 * that an observer that cannot attach fails the transition; detaching
 * only stops the calls into the policy's code, and the observers are
 * detached from a work item, without that lock: detaching a deferred
 * observer waits for its callbacks, which may themselves be waiting for
 * the lock (to propose, say).
 */
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/oqueue_policy_observer.h>
#include <linux/slab.h>
#include <linux/srcu.h>
#include <linux/string.h>
#include <linux/workqueue.h>
#include <linux/zapos.h>

/* The observers of one policy, and whether they are to be called. */
struct pobs_policy {
	struct list_head	node;
	struct oqueue_policy	*p;
	bool			live;
	struct list_head	members;
};

struct oqueue_policy_observer {
	/* On its policy's members, under pobs_lock, as are the rest but live. */
	struct list_head		node;
	char				*path;
	bool				weak;
	bool				timestamps;
	enum oqueue_observer_mode	mode;
	oqueue_observer_fn		fn;
	void				*data;
	/* A member of oqueue_policy_add_member(): no path, no observer. */
	const struct oqueue_policy_member_ops *ops;
	/* Calls go to @fn, and polls to @w; written under pobs_lock. */
	bool				live;
	struct oqueue_callback_observer	*obs;
	struct oqueue_weak_observer __rcu *w;
	struct work_struct		detach_work;
};

/* Taken under replace.c's lock, never the other way around. */
static DEFINE_MUTEX(pobs_lock);
static LIST_HEAD(pobs_policies);
/*
 * ZAPOS: trusted zapux infrastructure, protected: the record of what is
 * attached, observed or pending; no policy may replace its writers.
 */
ZAPOS_PROTECTED_VAR(oqueue_pobs_policies, pobs_policies, ZAPOS_ORDER_FREE);
ZAPOS_PROTECTED(oqueue_pobs_members, struct pobs_policy, members,
	       ZAPOS_ORDER_FREE);
/* Polls of weak observers are its readers. */
DEFINE_STATIC_SRCU(pobs_srcu);

static struct pobs_policy *pobs_find(struct oqueue_policy *p, bool create)
{
	struct pobs_policy *pol;

	lockdep_assert_held(&pobs_lock);
	list_for_each_entry(pol, &pobs_policies, node)
		if (pol->p == p)
			return pol;
	if (!create)
		return NULL;
	pol = kzalloc(sizeof(*pol), GFP_KERNEL);
	if (!pol)
		return NULL;
	pol->p = p;
	INIT_LIST_HEAD(&pol->members);
	list_add(&pol->node, &pobs_policies);
	return pol;
}
ZAPOS_WRITES(oqueue_pobs_policies, pobs_find);

static void notrace pobs_call(const void *elem, void *data)
{
	struct oqueue_policy_observer *o = data;

	if (READ_ONCE(o->live))
		o->fn(elem, o->data);
}

static int pobs_attach_one(struct oqueue_policy_observer *o)
{
	struct oqueue_weak_observer *w;
	struct oqueue *q;
	int err = 0;

	lockdep_assert_held(&pobs_lock);
	if (o->ops) {
		if (o->live)
			return 0;
		err = o->ops->start(o->data);
		if (!err)
			WRITE_ONCE(o->live, true);
		return err;
	}
	q = oqueue_find(o->path);
	if (IS_ERR(q))
		return PTR_ERR(q);
	if (o->weak) {
		/* Still attached, if a detach is pending: keep it. */
		if (!rcu_access_pointer(o->w)) {
			w = oqueue_attach_weak_observer(q, o->timestamps);
			if (IS_ERR(w))
				err = PTR_ERR(w);
			else
				rcu_assign_pointer(o->w, w);
		}
	} else if (!o->obs) {
		struct oqueue_callback_observer *obs;

		obs = oqueue_attach_observer(q, o->mode, pobs_call, o);
		if (IS_ERR(obs))
			err = PTR_ERR(obs);
		else
			o->obs = obs;
	}
	oqueue_put(q);
	if (!err)
		WRITE_ONCE(o->live, true);
	return err;
}

/* Stop the calls into @o; its work item detaches it. */
static void pobs_detach_one(struct oqueue_policy_observer *o)
{
	lockdep_assert_held(&pobs_lock);
	if (o->ops) {
		if (o->live)
			o->ops->stop(o->data);
		WRITE_ONCE(o->live, false);
		return;
	}
	WRITE_ONCE(o->live, false);
	if (o->obs || rcu_access_pointer(o->w))
		queue_work(system_dfl_wq, &o->detach_work);
}

/* Take what @o has attached, to detach it without pobs_lock. */
static void pobs_take(struct oqueue_policy_observer *o,
		      struct oqueue_callback_observer **obs,
		      struct oqueue_weak_observer **w)
{
	lockdep_assert_held(&pobs_lock);
	*obs = o->obs;
	o->obs = NULL;
	*w = rcu_dereference_protected(o->w, lockdep_is_held(&pobs_lock));
	RCU_INIT_POINTER(o->w, NULL);
}

static void pobs_drop(struct oqueue_callback_observer *obs,
		      struct oqueue_weak_observer *w)
{
	struct oqueue_callback_stats stats;

	if (w) {
		/* No poll still reads it. */
		synchronize_srcu(&pobs_srcu);
		oqueue_detach_weak_observer(w);
	}
	if (obs)
		oqueue_detach_observer(obs, &stats);
}

static void pobs_detach_workfn(struct work_struct *work)
{
	struct oqueue_policy_observer *o =
		container_of(work, struct oqueue_policy_observer, detach_work);
	struct oqueue_callback_observer *obs;
	struct oqueue_weak_observer *w;

	mutex_lock(&pobs_lock);
	/* Its policy started again before this ran: it stays. */
	if (READ_ONCE(o->live)) {
		mutex_unlock(&pobs_lock);
		return;
	}
	pobs_take(o, &obs, &w);
	mutex_unlock(&pobs_lock);
	pobs_drop(obs, w);
}

/* Detach and free @o, which is off its policy's members. */
static void pobs_free(struct oqueue_policy_observer *o)
{
	struct oqueue_callback_observer *obs;
	struct oqueue_weak_observer *w;

	mutex_lock(&pobs_lock);
	if (o->ops && o->live)
		o->ops->stop(o->data);
	WRITE_ONCE(o->live, false);
	pobs_take(o, &obs, &w);
	mutex_unlock(&pobs_lock);
	/* A detach that runs already has taken nothing, or has finished. */
	cancel_work_sync(&o->detach_work);
	pobs_drop(obs, w);
	kfree(o->path);
	kfree(o);
}

static struct oqueue_policy_observer *
pobs_add(struct oqueue_policy *p, struct oqueue_policy_observer *o,
	 const char *path)
{
	struct pobs_policy *pol;
	struct oqueue *q;
	int err = 0;

	/* It must exist now; it is found again whenever it attaches. */
	q = oqueue_find(path);
	if (IS_ERR(q)) {
		kfree(o);
		return ERR_CAST(q);
	}
	oqueue_put(q);
	o->path = kstrdup(path, GFP_KERNEL);
	if (!o->path) {
		kfree(o);
		return ERR_PTR(-ENOMEM);
	}
	INIT_WORK(&o->detach_work, pobs_detach_workfn);
	mutex_lock(&pobs_lock);
	pol = pobs_find(p, true);
	if (!pol) {
		err = -ENOMEM;
	} else {
		list_add_tail(&o->node, &pol->members);
		if (pol->live) {
			err = pobs_attach_one(o);
			if (err)
				list_del(&o->node);
		}
	}
	mutex_unlock(&pobs_lock);
	if (err) {
		kfree(o->path);
		kfree(o);
		return ERR_PTR(err);
	}
	return o;
}
ZAPOS_WRITES(oqueue_pobs_members, pobs_add);

/**
 * oqueue_policy_add_observer() - Add a callback observer to a policy
 * @p: the policy
 * @path: the OQueue, as for oqueue_find(); it must exist
 * @mode: as for oqueue_attach_observer()
 * @fn: the callback
 * @data: passed to @fn
 *
 * Process context.
 *
 * Return: the member, or an ERR_PTR: the error of oqueue_find(), or of
 * oqueue_attach_observer() if @p is warming up or active.
 */
struct oqueue_policy_observer *
oqueue_policy_add_observer(struct oqueue_policy *p, const char *path,
			   enum oqueue_observer_mode mode, oqueue_observer_fn fn,
			   void *data)
{
	struct oqueue_policy_observer *o;

	if (!fn)
		return ERR_PTR(-EINVAL);
	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	o->mode = mode;
	o->fn = fn;
	o->data = data;
	return pobs_add(p, o, path);
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_observer);

/**
 * oqueue_policy_add_weak_observer() - Add a weak observer to a policy
 * @p: the policy
 * @path: the OQueue, as for oqueue_find(); it must exist
 * @timestamps: as for oqueue_attach_weak_observer()
 *
 * Process context. Poll it with oqueue_policy_weak_observer_next().
 *
 * Return: the member, or an ERR_PTR.
 */
struct oqueue_policy_observer *
oqueue_policy_add_weak_observer(struct oqueue_policy *p, const char *path,
				bool timestamps)
{
	struct oqueue_policy_observer *o;

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	o->weak = true;
	o->timestamps = timestamps;
	return pobs_add(p, o, path);
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_weak_observer);

/**
 * oqueue_policy_add_member() - Add code that starts and stops with a policy
 * @p: the policy
 * @ops: @ops->start(@data) is called when @p starts to warm up or is
 *	activated, or at once if it is either, and may fail that; and
 *	@ops->stop(@data) when it stops, or when the member is removed while
 *	started. Both in process context, under the policy's locks: they
 *	must not wait for anything that may take them. @stop must not
 *	wait at all: it is part of the policy's transition.
 * @data: passed to them
 *
 * For a member that is no observer: a thread of the policy, a weak
 * observer of its own kind. Remove it with oqueue_policy_remove_observer().
 * Process context.
 *
 * Return: the member, or an ERR_PTR: -ENOMEM, or the error of @start.
 */
struct oqueue_policy_observer *
oqueue_policy_add_member(struct oqueue_policy *p,
			 const struct oqueue_policy_member_ops *ops, void *data)
{
	struct oqueue_policy_observer *o;
	struct pobs_policy *pol;
	int err = 0;

	o = kzalloc(sizeof(*o), GFP_KERNEL);
	if (!o)
		return ERR_PTR(-ENOMEM);
	o->ops = ops;
	o->data = data;
	INIT_WORK(&o->detach_work, pobs_detach_workfn);
	mutex_lock(&pobs_lock);
	pol = pobs_find(p, true);
	if (!pol) {
		err = -ENOMEM;
	} else {
		list_add_tail(&o->node, &pol->members);
		if (pol->live) {
			err = pobs_attach_one(o);
			if (err)
				list_del(&o->node);
		}
	}
	mutex_unlock(&pobs_lock);
	if (err) {
		kfree(o);
		return ERR_PTR(err);
	}
	return o;
}
EXPORT_SYMBOL_GPL(oqueue_policy_add_member);
ZAPOS_WRITES(oqueue_pobs_members, oqueue_policy_add_member);

/**
 * oqueue_policy_weak_observer_next() - The next element of a weak member
 * @o: a weak observer of oqueue_policy_add_weak_observer()
 * @elem: room for one element of its OQueue
 *
 * Any context but NMI.
 *
 * Return: false while its policy is neither warming up nor active, or once
 * caught up with the producers, as oqueue_weak_observer_next().
 */
bool oqueue_policy_weak_observer_next(struct oqueue_policy_observer *o,
				      void *elem)
{
	struct oqueue_weak_observer *w;
	bool ret = false;
	int idx;

	idx = srcu_read_lock(&pobs_srcu);
	w = srcu_dereference(o->w, &pobs_srcu);
	if (w && READ_ONCE(o->live))
		ret = oqueue_weak_observer_next(w, elem);
	srcu_read_unlock(&pobs_srcu, idx);
	return ret;
}
EXPORT_SYMBOL_GPL(oqueue_policy_weak_observer_next);

/**
 * oqueue_policy_remove_observer() - Remove an observer from its policy
 * @o: the member
 *
 * Detaches it, and waits for the calls into it. Process context, not from
 * its own callback.
 */
void oqueue_policy_remove_observer(struct oqueue_policy_observer *o)
{
	mutex_lock(&pobs_lock);
	list_del(&o->node);
	mutex_unlock(&pobs_lock);
	pobs_free(o);
}
EXPORT_SYMBOL_GPL(oqueue_policy_remove_observer);
ZAPOS_WRITES(oqueue_pobs_members, oqueue_policy_remove_observer);

/**
 * oqueue_policy_observers_attach() - Attach a policy's observers
 * @p: the policy, which starts to warm up or is activated
 *
 * All of them, or none. Nothing if they are attached already.
 *
 * Return: 0, or the error of the first that cannot attach.
 */
int oqueue_policy_observers_attach(struct oqueue_policy *p)
{
	struct oqueue_policy_observer *o;
	struct pobs_policy *pol;
	int err = 0;

	mutex_lock(&pobs_lock);
	/* Even without members: one added from now on attaches at once. */
	pol = pobs_find(p, true);
	if (!pol) {
		err = -ENOMEM;
		goto out;
	}
	if (pol->live)
		goto out;
	list_for_each_entry(o, &pol->members, node) {
		err = pobs_attach_one(o);
		if (err) {
			list_for_each_entry_continue_reverse(o, &pol->members,
							     node)
				pobs_detach_one(o);
			goto out;
		}
	}
	pol->live = true;
out:
	mutex_unlock(&pobs_lock);
	return err;
}

/**
 * oqueue_policy_observers_detach() - Stop and detach a policy's observers
 * @p: the policy, which stops warming up or deciding
 *
 * No new call goes into them once this returns; they are detached from a
 * work item.
 */
void oqueue_policy_observers_detach(struct oqueue_policy *p)
{
	struct oqueue_policy_observer *o;
	struct pobs_policy *pol;

	mutex_lock(&pobs_lock);
	pol = pobs_find(p, false);
	if (pol && pol->live) {
		pol->live = false;
		list_for_each_entry(o, &pol->members, node)
			pobs_detach_one(o);
	}
	mutex_unlock(&pobs_lock);
}

/**
 * oqueue_policy_observers_release() - Remove every observer of a policy
 * @p: the policy, being destroyed
 *
 * Waits for the calls into them.
 */
void oqueue_policy_observers_release(struct oqueue_policy *p)
{
	struct oqueue_policy_observer *o, *tmp;
	struct pobs_policy *pol;

	mutex_lock(&pobs_lock);
	pol = pobs_find(p, false);
	if (pol)
		list_del(&pol->node);
	mutex_unlock(&pobs_lock);
	if (!pol)
		return;
	list_for_each_entry_safe(o, tmp, &pol->members, node) {
		list_del(&o->node);
		pobs_free(o);
	}
	kfree(pol);
}
ZAPOS_WRITES(oqueue_pobs_policies, oqueue_policy_observers_release);
ZAPOS_WRITES(oqueue_pobs_members, oqueue_policy_observers_release);
