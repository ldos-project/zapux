/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Observers that are members of a policy (<linux/oqueue_replace.h>).
 *
 * A policy is its replacements, arg-rewriters and observers, installed and
 * removed as a unit. Its observers are attached when it starts to warm up
 * (WARMUP: it may observe, but not yet decide, so that it takes over with
 * warm state) or is activated directly, and detached when it is
 * deactivated, revoked, replaced, or stops warming up:
 *
 *   o = oqueue_policy_add_observer(p, "fn.blk_mq_end_request.entry",
 *				   OQUEUE_OBSERVER_DEFERRED, fn, data);
 *   w = oqueue_policy_add_weak_observer(p, "fn.vfs_read.entry", false);
 *   ...
 *   while (oqueue_policy_weak_observer_next(w, &elem))	the policy's thread
 *	...;
 *   oqueue_policy_remove_observer(o);			or oqueue_policy_destroy()
 *
 * The callback observer runs @fn as oqueue_attach_observer() would, while
 * the policy is warming up or active. A weak observer is polled by the
 * policy's own code: oqueue_policy_weak_observer_next() returns false while
 * the policy is neither, and otherwise as oqueue_weak_observer_next() does;
 * it may be called from any context but NMI. One added while the policy is
 * warming up or active is attached at once.
 *
 * When the policy stops, its observers stop being called at once, and are
 * detached from a workqueue: a callback that was already running may
 * finish after that. oqueue_policy_remove_observer() and
 * oqueue_policy_destroy() wait for every call, so that the observer's code
 * and data can go; the handle is invalid after either.
 *
 * Other members (a thread of the policy, a BPF weak observer) are added
 * with oqueue_policy_add_member(): their start() and stop() are called
 * where an observer would be attached and stopped.
 *
 * BPF: a struct oqueue_bpf_observer map whose @policy names a policy is
 * that policy's member (kernel/oqueue/bpf.c), and so are struct
 * oqueue_bpf_weak_observer and struct oqueue_bpf_thread maps
 * (kernel/oqueue/bpf_weak.c).
 */
#ifndef _LINUX_OQUEUE_POLICY_OBSERVER_H
#define _LINUX_OQUEUE_POLICY_OBSERVER_H

#include <linux/err.h>
#include <linux/oqueue.h>
#include <linux/types.h>

struct oqueue_policy;
struct oqueue_policy_observer;

/* See oqueue_policy_add_member(). */
struct oqueue_policy_member_ops {
	int	(*start)(void *data);
	void	(*stop)(void *data);
};

#ifdef CONFIG_OQUEUE_FPROBE

struct oqueue_policy_observer *
oqueue_policy_add_observer(struct oqueue_policy *p, const char *path,
			   enum oqueue_observer_mode mode, oqueue_observer_fn fn,
			   void *data);
struct oqueue_policy_observer *
oqueue_policy_add_weak_observer(struct oqueue_policy *p, const char *path,
				bool timestamps);
void oqueue_policy_remove_observer(struct oqueue_policy_observer *o);
bool oqueue_policy_weak_observer_next(struct oqueue_policy_observer *o,
				      void *elem);
struct oqueue_policy_observer *
oqueue_policy_add_member(struct oqueue_policy *p,
			 const struct oqueue_policy_member_ops *ops, void *data);

/* From replace.c, under its lock: @p starts or stops warming up or deciding. */
int oqueue_policy_observers_attach(struct oqueue_policy *p);
void oqueue_policy_observers_detach(struct oqueue_policy *p);
/* From oqueue_policy_destroy(), without its lock: remove all of @p's. */
void oqueue_policy_observers_release(struct oqueue_policy *p);

#endif /* CONFIG_OQUEUE_FPROBE */

#endif /* _LINUX_OQUEUE_POLICY_OBSERVER_H */
