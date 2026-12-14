/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _KERNEL_OQUEUE_INTERNAL_H
#define _KERNEL_OQUEUE_INTERNAL_H

#include <linux/oqueue.h>
#include <linux/atomic.h>
#include <linux/irq_work.h>
#include <asm/local.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

struct seq_file;

/*
 * A power-of-two array of slots. Each slot is an atomic sequence number
 * followed by one element; the meaning of the sequence number depends on
 * whether the ring is a strong observer ring or a weak history.
 */
struct oqueue_ring {
	unsigned long	mask;
	size_t		stride;
	void		*slots;
};

/*
 * An overwrite ring of recent elements: an OQueue's global history, or one
 * CPU's part of a per-CPU history or deferred ring. Producers never wait;
 * slot sequence numbers let readers detect elements overwritten under them.
 */
struct oqueue_history {
	/*
	 * Index the next produced element will get. Any CPU produces into
	 * the global history; only its own CPU, with preemption disabled,
	 * into a per-CPU ring, so it uses the local, IRQ-safe operations
	 * without a bus lock. Readers anywhere read either as @head.
	 */
	union {
		atomic_long_t	head;
		local_t		local_head;
	};
	/*
	 * Deferred rings only: no unrevoked observer's cursor on this ring is
	 * below it. Cursors only grow, so a stale value is still a bound.
	 */
	atomic_long_t		min;
	struct oqueue_ring	ring;
	struct rcu_head		rcu;
} ____cacheline_aligned_in_smp;

/* One overwrite ring per possible CPU, freed after an RCU grace period. */
struct oqueue_pcpu_rings {
	struct oqueue_history __percpu *pcpu;
	struct rcu_head		rcu;
};

/*
 * Deferred state is allocated only for sleepable callback observers. All of
 * an OQueue's deferred observers read its per-CPU deferred rings, each with
 * its own cursor per CPU, written by @work.
 */
struct oqueue_callback_deferred {
	/* Per possible CPU: the index of the next element to read. */
	atomic_long_t		*cursor;
	/* Set by a producer about to overwrite an element not yet read. */
	atomic_t		revoked;
	/* The CPU whose ring draining resumes at. */
	unsigned int		next_cpu;
	u64			delivered;
	struct work_struct	work;
	struct oqueue_callback_observer *owner;
	/*
	 * A worker that went idle re-checks its rings once more after an RCU
	 * grace period (producers do not order their element before reading
	 * the idle flag). Set while that re-check is pending; @dying stops
	 * re-checks and their requeues during detach.
	 */
	atomic_t		recheck;
	bool			dying;
	struct rcu_head		recheck_rcu;
	/*
	 * Scratch copy, of the type's view size, lets the worker free a slot
	 * before invoking a callback.
	 */
	void			*elem;
};

struct oqueue_callback_observer {
	/* Entry in q's inline_callbacks or deferred_callbacks, under RCU. */
	struct list_head	node;
	struct oqueue		*q;
	oqueue_observer_fn	fn;
	void			*data;
	struct oqueue_callback_deferred *deferred;
	/* Asked for timestamps: counted in q->ts_inline or q->ts_other. */
	bool			timestamps;
};

/* A revocable strong observer: sees every element, or is revoked. */
struct oqueue_observer {
	/* Entry in q->observers, walked under RCU by producers. */
	struct list_head	node;
	struct oqueue		*q;
	/* Next position a producer will claim. */
	atomic_long_t		tail;
	/* Next position the (single) reader will consume. */
	unsigned long		head;
	/* Set by a producer that found the ring full. */
	atomic_t		revoked;
	/* Set while the reader sleeps or polls, so producers kick @wake. */
	atomic_t		waiting;
	wait_queue_head_t	wq;
	/* Wakeups are deferred: producers may run with any lock held. */
	struct irq_work		wake;
	struct oqueue_ring	ring;
};

struct oqueue {
	/* '.'-separated path, e.g. "fn.vfs_read.entry". */
	char			*path;
	const struct oqueue_type *type;
	const struct oqueue_ops	*ops;
	void			*priv;

	struct kref		ref;
	/* Entry in the global registry, if published. */
	struct list_head	registry_node;
	bool			published;
	/* Set by oqueue_destroy(); readers see EOF afterwards. */
	bool			dead;
	/* Strong observers are not allowed. */
	bool			no_strong;
	/*
	 * Elements buffered per strong observer (and per CPU for the deferred
	 * ring) before it is revoked; 0 uses the oqueue.strong_ring_len
	 * default. Read when an observer attaches or the deferred rings are
	 * allocated, so changes do not affect observers already attached.
	 */
	unsigned int		strong_len;

	/* Serialises attach/detach and activation. */
	struct mutex		lock;
	unsigned int		nr_attached;
	struct list_head	observers;
	struct list_head	inline_callbacks;
	struct list_head	deferred_callbacks;
	/*
	 * The global history, for weak_observe_global and in-kernel readers,
	 * and the per-CPU one, for weak_observe. OQueues with activation
	 * callbacks keep each only while weak observers of its kind are
	 * attached; other OQueues always keep a global one.
	 */
	struct oqueue_history __rcu *hist;
	struct oqueue_pcpu_rings __rcu *pcpu_hist;
	unsigned int		history_len;
	/* Weak observers of each history, under q->lock. */
	unsigned int		nr_weak_global;
	unsigned int		nr_weak_pcpu;

	/* Weak observers waiting in poll() for new elements. */
	atomic_t		weak_waiters;
	wait_queue_head_t	weak_wq;
	struct irq_work		weak_wake;

	/* Strong observers revoked for falling behind. */
	atomic_long_t		revocations;

	/*
	 * Deferred observers, under q->lock, until their work has finished for
	 * good: the per-CPU rings they share live while there are any.
	 */
	unsigned int		nr_deferred;
	struct oqueue_pcpu_rings __rcu *deferred;
	/*
	 * Deferred observers' workers: one went idle, so producers kick them
	 * all, lazily unless a ring's backlog is past half of it.
	 */
	atomic_t		deferred_idle;
	struct irq_work		deferred_wake;
	struct irq_work		deferred_lazy_wake;

	/*
	 * Observers that read element timestamps, under q->lock: inline
	 * callbacks, which see the producer's element, and the others, which
	 * see copies (oqueue_type.fixup can finish their timestamps).
	 */
	unsigned int		ts_inline;
	unsigned int		ts_other;
};

/*
 * A weak observer's position. In the global history, the index of the next
 * element it wants: elements are numbered from 0 in production order, like
 * Asterinas' Cursor. In the per-CPU history, the next index on each CPU;
 * its position is their sum, the elements read or skipped so far.
 */
struct oqueue_weak_cursor {
	unsigned long	next;
	/* Per-CPU history: one per possible CPU, NULL for the global one. */
	unsigned long	*pcpu;
	unsigned int	cpu;
	/* Where the element last returned was, for oqueue_weak_unread(). */
	unsigned int	last_cpu;
	unsigned long	last;
	/* Asked for timestamps: counted in q->ts_other. */
	bool		timestamps;
};

struct oqueue *__oqueue_alloc(const char *path, const struct oqueue_type *type,
			      const struct oqueue_ops *ops, void *priv,
			      unsigned int history_len);
void oqueue_get(struct oqueue *q);

/* Registry of published OQueues, used by oqueuefs. */
struct oqueue *oqueue_lookup(const char *path);
int oqueue_for_each(int (*fn)(struct oqueue *q, void *data), void *data);

unsigned int oqueue_strong_len(struct oqueue *q);
struct oqueue_observer *oqueue_attach_strong(struct oqueue *q);
void oqueue_detach_strong(struct oqueue_observer *o);
bool oqueue_observer_pop(struct oqueue_observer *o, void *elem);
bool oqueue_observer_empty(struct oqueue_observer *o);

/*
 * @global: the global history; otherwise the per-CPU one. @timestamps: the
 * observer reads element timestamps.
 */
int oqueue_attach_weak(struct oqueue *q, struct oqueue_weak_cursor *cur,
		       bool global, bool timestamps);
void oqueue_detach_weak(struct oqueue *q, struct oqueue_weak_cursor *cur);
bool oqueue_weak_next(struct oqueue *q, struct oqueue_weak_cursor *cur,
		      void *elem);
/* Step back over the element oqueue_weak_next() last returned. */
void oqueue_weak_unread(struct oqueue_weak_cursor *cur);
unsigned long oqueue_weak_pos(const struct oqueue_weak_cursor *cur);
/* Move to the @n most recent elements (of each CPU, per-CPU). */
void oqueue_weak_seek_end(struct oqueue *q, struct oqueue_weak_cursor *cur,
			  unsigned long n);
unsigned long oqueue_weak_newest(struct oqueue *q);
unsigned int oqueue_weak_recent_packed(struct oqueue *q, unsigned int n,
				       void *elems, size_t stride);
bool oqueue_weak_wait_prepare(struct oqueue *q,
			      const struct oqueue_weak_cursor *cur);

#ifdef CONFIG_OQUEUE_FPROBE
bool oqueue_fn_traceable(const char *sym);
bool oqueue_fn_strong(const char *sym);
void oqueue_fn_show_strong(struct seq_file *m);
void oqueue_fn_show_replaceables(struct seq_file *m);
void oqueue_fn_show_arg_rewritables(struct seq_file *m);
struct oqueue *oqueue_fn_get(const char *sym, const char *kind);
int oqueue_fn_kind(struct oqueue *q);
/* Every ftrace-able function name, sorted; names point into buf. */
struct oqueue_fn_list {
	unsigned int	nr;
	const char	**names;
	char		*buf;
};
int oqueue_fn_list(struct oqueue_fn_list *l);
extern const char *const oqueue_fn_kinds[];

struct oqueue_replaceable;
struct oqueue_arg_rewritable;
struct oqueue_policy;

/*
 * Of an eBPF replacement, arg-rewriter or policy: the kfuncs its programs
 * call whose regions write a ZAPOS set that recovery restores
 * (zapos_fn_recoverable()), named as bpf_prog_for_each_kfunc() names them.
 * The reset after it is thrown out recovers what they could have written
 * (oqueue_reset_note_kfunc()). One allocation: kfree() frees it; NULL is
 * the empty set. Module code is trusted and has none.
 */
struct oqueue_kfuncs {
	unsigned int	nr;
	const char	*name[];
};

/* Add @name, or (merge) each of @from's, to *@kfp, reallocating it. */
int oqueue_kfuncs_add(struct oqueue_kfuncs **kfp, const char *name);
int oqueue_kfuncs_merge(struct oqueue_kfuncs **kfp,
			const struct oqueue_kfuncs *from);
/* oqueue_reset_note_kfunc() for each. */
void oqueue_kfuncs_note(const struct oqueue_kfuncs *kf);

/*
 * The attaches of eBPF replacements and arg-rewriters (kernel/oqueue/bpf.c):
 * as the __oqueue_*() ones without _kf, and the entry keeps @kf, the
 * kfuncs its program calls. Each takes @kf, freed on failure.
 * __oqueue_replace_replacement_kf() adds @kf to the entry's.
 */
int __oqueue_attach_replacement_kf(struct oqueue_replaceable *c, void *fn,
				struct module *owner, struct oqueue_kfuncs *kf);
int __oqueue_replace_replacement_kf(struct oqueue_replaceable *c, void *old,
				 void *fn, struct oqueue_kfuncs *kf);
int __oqueue_policy_add_kf(struct oqueue_policy *p, struct oqueue_replaceable *c,
			   void *fn, struct oqueue_kfuncs *kf);
int __oqueue_attach_arg_rewriter_kf(struct oqueue_arg_rewritable *m, void *fn,
				    struct module *owner,
				    struct oqueue_kfuncs *kf);
int __oqueue_policy_add_arg_rewriter_kf(struct oqueue_policy *p,
					struct oqueue_arg_rewritable *m,
					void *fn, struct oqueue_kfuncs *kf);
/*
 * Add @kf, the kfuncs of @p's other programs (its policy map's, its
 * observers'), to what @p's throw-out recovers, for as long as @p exists.
 * Takes @kf.
 */
int oqueue_policy_add_kfuncs(struct oqueue_policy *p, struct oqueue_kfuncs *kf);
#endif

#endif /* _KERNEL_OQUEUE_INTERNAL_H */
