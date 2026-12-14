/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Arg-rewriters: code that rewrites the arguments of a function before it runs.
 *
 * A replaceable decides what a function returns; an arg-rewriter changes what the
 * function is called with, for parameters whose value is a tuning knob
 * (a readahead window, a batch size, a limit) and not the identity of an
 * element. A function is arg-rewritable only if it is tagged so: every
 * replaceable is arg-rewritable (see <linux/oqueue_replace.h>), and a function
 * that is not replaceable is made arg-rewritable in place, like ZAPOS_REPLACEABLE_FN():
 *
 *   ZAPOS_ARG_REWRITABLE_FN(static, name, ret, type1, arg1, ...)
 *   {
 *	...						the existing body
 *   }
 *
 * (or ZAPOS_ARG_REWRITABLE_FN_VOID(storage, name, type1, arg1, ...), or
 * _AS(storage, fname, mname, ret, ...), where the arg-rewritable's name is not
 * the function's). Its arguments, as a struct oqueue_rw_<name> with one
 * member per argument, are the "value set" that arg-rewriters see. Where a
 * function has no arguments there is nothing to rewrite.
 *
 * At most one arg-rewriter is attached to an arg-rewritable, as at most one replacement
 * is to a replaceable (a second is refused with -EBUSY). It runs before the
 * function does (and, for a replaceable, before the replacement or the default
 * decides), and sees the arguments as the caller passed them. In effect it
 * is a replacement whose implementation is known to be the composition of a
 * function of the arguments with the original function, and it goes
 * through the same machinery as a replacement's: policies, transitions,
 * epochs and revocation.
 *
 *   void rewrite(struct oqueue_rw_<name> *args);
 *
 *   err = oqueue_attach_arg_rewriter(name, rewrite);
 *   oqueue_detach_arg_rewriter(name, rewrite);		waits for calls in it
 *
 * An arg-rewriter runs in the caller's context with the caller's locks held, in
 * a read-side critical section of the arg-rewritable's SRCU-fast srcu_struct (an
 * arg-rewriter that blocks also blocks its own detaching), and may not sleep
 * unless the caller may. Calls from where RCU is not watching are not
 * rewritten.
 *
 * Guards: up to OQUEUE_FN_GUARDS_MAX per arg-rewritable, attached by whoever
 * answers for the function rather than for the policy, run in the order
 * they were attached:
 *
 *   bool check(const struct oqueue_rw_<name> *orig,
 *	        const struct oqueue_rw_<name> *proposed);
 *
 *   err = oqueue_attach_arg_rewriter_guard(name, check);	-EEXIST if attached
 *   err = oqueue_replace_arg_rewriter_guard(name, check, check2);
 *   oqueue_detach_arg_rewriter_guard(name, check2);
 *
 * @orig is what the caller passed. @proposed is what the arg-rewriter left. A
 * guard runs after the arg-rewriter, with copies of both, so it cannot change
 * either, and judges the whole value set at once: all of the arg-rewriter's
 * changes are taken or none are. If one returns false, the arguments go back
 * to what the caller passed, the rejection is counted, and the arg-rewriter is
 * revoked from a workqueue: detached, with a forced reset of what it
 * influenced (see <linux/oqueue_rebuild.h>), and if it belongs to a
 * policy, so is every other member of the policy. A revoked arg-rewriter's own
 * detach then only forgets it. Without a guard, an arg-rewriter's changes are
 * taken as they are.
 *
 * Policies (<linux/oqueue_replace.h>): an arg-rewriter may be a member of a
 * policy, with oqueue_policy_add_arg_rewriter(), like a replacement. While the
 * policy warms up, the arg-rewritable is routed through a switch of the
 * policy's transition, the way a replaceable is: the old policy's arg-rewriter,
 * or none, runs, and the policy may propose that it is ready
 * (oqueue_propose_ready_arg_rewriter()). Once the transition is committed each
 * CPU crosses to the new policy's arg-rewriter, or none, at its next call, and
 * the cutover is complete when every CPU has passed the transition's
 * epoch: the same epoch as the policy's replacements'. An arg-rewriter that belongs
 * to no policy is attached and revoked on its own.
 *
 * A call of a replaceable runs the arg-rewriter and the replacement through two
 * switches, one after the other, so a call that straddles a commit may be
 * rewritten by the old policy's arg-rewriter and decided by the new policy's
 * replacement. Each part is one policy's, and the later calls of the task
 * are all the new policy's.
 *
 * ZAPOS (<linux/zapos.h>, <linux/zapos_reach.h>): arg-rewriters are not refused
 * on functions that write protected sets, as eBPF replacements are: an arg-rewriter
 * only rewrites the arguments, and the function's own body still runs.
 *
 * A struct oqueue_rw_<name> has one member per argument, of its type, so
 * an argument whose type is const-qualified at the top level cannot be
 * arg-rewritable. BPF arg-rewriters (kernel/oqueue/bpf.c) may write only the members
 * of integer and enum type, never a pointer.
 */
#ifndef _LINUX_OQUEUE_ARG_REWRITE_H
#define _LINUX_OQUEUE_ARG_REWRITE_H

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/jump_label.h>
#include <linux/list.h>
#include <linux/llist.h>
#include <linux/oqueue.h>
#include <linux/oqueue_epoch.h>
#include <linux/oqueue_guard.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/srcu.h>
#ifdef CONFIG_OQUEUE_BPF
#include <linux/bpf_struct_ops_value.h>
#include <linux/cache.h>
#endif

struct module;
struct seq_file;
struct oqueue_replaceable;
struct oqueue_policy;

/* Longest policy name, with its NUL. */
#define OQUEUE_POLICY_NAME_LEN	32

/*
 * One transition from a policy to another (oqueue_policy_warmup()): while
 * it is installed, each replaceable and each arg-rewritable either policy has a
 * replacement or an arg-rewriter of goes through its switch (oqueue_switch_<name>()
 * for a replaceable, the runner oqueue_arg_rewrite_<name>() for an arg-rewritable).
 * While @state is OQUEUE_SWAP_WARMUP, the switch calls the old policy's
 * replacement or arg-rewriter, or the default; once it is OQUEUE_SWAP_ACTIVE, the
 * new policy's replacement or arg-rewriter, or the default, instead. Only the
 * kernel sets @state, with a single store when it commits a proposal;
 * each CPU then crosses to the new side on its own, at its next call (or
 * once @ep has begun), and the cutover is complete once every CPU has
 * passed @ep (see <linux/oqueue_epoch.h>). OQUEUE_SWAP_ABORTED is
 * OQUEUE_SWAP_WARMUP while an aborted transition is removed.
 */
enum {
	OQUEUE_SWAP_WARMUP,
	OQUEUE_SWAP_ACTIVE,
	OQUEUE_SWAP_ABORTED,
};

struct oqueue_swap {
	int				state;
	/* Per-CPU epoch of the cutover. */
	struct oqueue_epoch		*ep;
};

#ifdef CONFIG_OQUEUE_FPROBE

struct oqueue_arg_rewritable {
	const char		*name;
	/* The module that defines the arg-rewritable, NULL if built in. */
	struct module		*mod;
	/* Implied by a replaceable of the same name. */
	bool			replaceable;
	/* Enabled while an arg-rewriter is attached or a transition is installed. */
	struct static_key_false	rewritten;
	/* SRCU-fast; calls into the arg-rewriter and the guard are its readers. */
	struct srcu_struct	*srcu;
	/* The arg-rewriter and its module; under a mutex in replace.c. */
	void			*arg_rewriter;
	struct module		*owner;
	/*
	 * While a policy transition is installed: the transition, and what
	 * the runner calls before and after the commit (NULL: no arg-rewriter).
	 */
	struct oqueue_swap	*swap;
	void			*swap_old;
	void			*swap_new;
	/*
	 * Its guards (struct oqueue_fn_guards, kernel/oqueue/fn_guards.c), or
	 * NULL; calls into them are readers of @srcu.
	 */
	struct oqueue_fn_guards	*guards;
	/* The prototypes of BPF arg-rewriters and guards. */
	void			*arg_rewriter_stub;
	void			*guard_stub;
	/* Arg-rewriter calls, and the rewrites its guards rejected. */
	atomic_long_t		calls;
	atomic_long_t		rejections;
	/* A rejection waiting to revoke @rejected, the arg-rewriter it was of. */
	unsigned long		revoke_pending;
	void			*rejected;
	u64			revoke_start_ns;
	struct llist_node	revoke_node;
	/* Revocations by a rejection. */
	unsigned long		revocations;
};

int __oqueue_attach_arg_rewriter(struct oqueue_arg_rewritable *m, void *fn,
			    struct module *owner);
void __oqueue_detach_arg_rewriter(struct oqueue_arg_rewritable *m, void *fn);
int __oqueue_attach_arg_rewriter_guard(struct oqueue_arg_rewritable *m, void *fn,
			     struct module *owner);
int __oqueue_replace_arg_rewriter_guard(struct oqueue_arg_rewritable *m, void *old,
					void *fn, struct module *owner);
void __oqueue_detach_arg_rewriter_guard(struct oqueue_arg_rewritable *m, void *fn);
int __oqueue_policy_add_arg_rewriter(struct oqueue_policy *p,
				struct oqueue_arg_rewritable *m, void *fn);
void __oqueue_policy_remove_arg_rewriter(struct oqueue_policy *p,
				    struct oqueue_arg_rewritable *m, void *fn);
/* From the runner, in the read-side critical section: @fn was rejected. */
void __oqueue_arg_rewrite_rejected(struct oqueue_arg_rewritable *m, void *fn);
/* Propose that the policy warming up to take over @m is ready. */
int __oqueue_propose_ready_arg_rewritable(struct oqueue_arg_rewritable *m);
void oqueue_arg_rewritable_show(struct oqueue_arg_rewritable *m, struct seq_file *s);
void oqueue_arg_rewritable_show_line(struct oqueue_arg_rewritable *m, struct seq_file *s);
/* Call @fn on each arg-rewritable until it returns non-zero. */
int oqueue_for_each_arg_rewritable(int (*fn)(struct oqueue_arg_rewritable *m, void *data),
			    void *data);

#ifdef CONFIG_OQUEUE_BPF
/*
 * BPF arg-rewriters and guards: each arg-rewritable is also two struct_ops types,
 *
 *   struct oqueue_arg_rewriter_<name> {
 *	void (*rewrite)(struct oqueue_rw_<name> *args);
 *	struct oqueue_arg_rewritable *site;		set by the kernel
 *	char policy[OQUEUE_POLICY_NAME_LEN];	the policy it belongs to, or ""
 *   };
 *   struct oqueue_arg_rewriter_guard_<name> {
 *	bool (*check)(const struct oqueue_rw_<name> *orig,
 *		      const struct oqueue_rw_<name> *proposed);
 *	struct oqueue_arg_rewritable *site;		set by the kernel
 *   };
 */
#define __OQ_RW_BPF_DECLARE(m)						\
	struct oqueue_arg_rewriter_##m {					\
		void (*rewrite)(struct oqueue_rw_##m *args);		\
		struct oqueue_arg_rewritable *site;				\
		char policy[OQUEUE_POLICY_NAME_LEN];			\
	};								\
	struct oqueue_arg_rewriter_guard_##m {					\
		bool (*check)(const struct oqueue_rw_##m *orig,	\
			      const struct oqueue_rw_##m *proposed);	\
		struct oqueue_arg_rewritable *site;				\
	};

#define __OQ_RW_BPF_VALUE(type, m)					\
	struct bpf_struct_ops_##type##_##m {				\
		struct bpf_struct_ops_common_value common;		\
		struct type##_##m data ____cacheline_aligned_in_smp;	\
	};								\
	static struct bpf_struct_ops_##type##_##m *__used		\
		__oqueue_bpf_value_##type##_##m

#define __OQ_RW_BPF_DEFINE(m)						\
	__OQ_RW_BPF_VALUE(oqueue_arg_rewriter, m);				\
	__OQ_RW_BPF_VALUE(oqueue_arg_rewriter_guard, m);				\
	static __oqueue_noipa noinline __used void			\
	oqueue_arg_rewriter_stub_##m(struct oqueue_rw_##m *args)		\
	{								\
		asm volatile("" : : "g"(args));				\
	}								\
	static __oqueue_noipa noinline __used bool			\
	oqueue_arg_rewriter_guard_stub_##m(const struct oqueue_rw_##m *orig,	\
				 const struct oqueue_rw_##m *proposed)	\
	{								\
		asm volatile("" : : "g"(orig), "g"(proposed));		\
		return true;						\
	}
#define __OQ_RW_BPF_STUBS(m)						\
	.arg_rewriter_stub = oqueue_arg_rewriter_stub_##m,			\
	.guard_stub = oqueue_arg_rewriter_guard_stub_##m,
#else
#define __OQ_RW_BPF_DECLARE(m)
#define __OQ_RW_BPF_DEFINE(m)	static_assert(1, "");
#define __OQ_RW_BPF_STUBS(m)
#endif

#define __OQ_RW_INIT(t, a)	.a = a,
#define __OQ_RW_FROM(t, a)	a = __rw.a;

/* "struct oqueue_rw_<m>" and the types and symbols of an arg-rewritable. */
#define __OQ_ARG_REWRITABLE_DECLARE(m, ...)					\
	struct oqueue_rw_##m {						\
		__OQ_MAP(__OQ_FIELD, __OQ_NONE, , ##__VA_ARGS__)	\
	};								\
	typedef void (*oqueue_arg_rewriter_##m##_t)(struct oqueue_rw_##m *args); \
	typedef bool (*oqueue_arg_rewriter_guard_##m##_t)(			\
		const struct oqueue_rw_##m *orig,			\
		const struct oqueue_rw_##m *proposed);			\
	__OQ_RW_BPF_DECLARE(m)						\
	extern struct oqueue_arg_rewritable oqueue_arg_rewritable_desc_##m;		\
	extern struct oqueue_static_site oqueue_rwsite_##m;		\
	void oqueue_arg_rewrite_##m(struct oqueue_rw_##m *args)

/*
 * The descriptor, and oqueue_arg_rewrite_<m>(), which runs the arg-rewriter, then
 * the guard's check of what it left, against what the caller passed, on
 * copies. A rejected arg-rewriter is undone (the arguments go back to what the
 * caller passed) and queued for revoking.
 *
 * While a transition is installed (see struct oqueue_swap) this is its
 * switch for the arg-rewritable: the new policy's arg-rewriter once this CPU has
 * crossed, else the old one's. The acquire orders this call after
 * whatever the task saw before it, as for a replaceable's switch.
 */
#define __OQ_ARG_REWRITABLE_DEFINE(m, is_replaceable, ...)			\
	static_assert(COUNT_ARGS(__VA_ARGS__) % 2 == 0 &&		\
		      COUNT_ARGS(__VA_ARGS__) <= 2 * OQUEUE_FN_NR_ARGS,	\
		      "arg_rewritable " #m ": bad argument list");		\
	DEFINE_STATIC_SRCU_FAST(oqueue_arg_rewrite_srcu_##m);		\
	__OQ_RW_BPF_DEFINE(m)						\
	struct oqueue_arg_rewritable oqueue_arg_rewritable_desc_##m = {		\
		.name		= #m,					\
		.mod		= THIS_MODULE,				\
		.replaceable	= is_replaceable,			\
		.rewritten	= STATIC_KEY_FALSE_INIT,		\
		.srcu		= &oqueue_arg_rewrite_srcu_##m,		\
		__OQ_RW_BPF_STUBS(m)					\
	};								\
	EXPORT_SYMBOL_GPL(oqueue_arg_rewritable_desc_##m);			\
	void oqueue_arg_rewrite_##m(struct oqueue_rw_##m *args)		\
	{								\
		struct oqueue_arg_rewritable *__m = &oqueue_arg_rewritable_desc_##m;	\
		struct srcu_struct *__ssp = __m->srcu;			\
		struct srcu_ctr __percpu *__scp =			\
			srcu_read_lock_fast(__ssp);			\
		struct oqueue_swap *__sw = smp_load_acquire(&__m->swap); \
		const struct oqueue_fn_guards *__gs = READ_ONCE(__m->guards); \
		struct oqueue_rw_##m __orig = *args, __go, __gp;	\
		oqueue_arg_rewriter_##m##_t __f;				\
		int __st = OQUEUE_SWAP_ACTIVE, __cpu = 0;		\
									\
		if (__sw) {						\
			__st = smp_load_acquire(&__sw->state);		\
			if (__st != OQUEUE_SWAP_ACTIVE ||		\
			    !oqueue_epoch_done(__sw->ep))		\
				__st = __oqueue_epoch_enter(__sw->ep,	\
							    __st, &__cpu); \
			__f = __st == OQUEUE_SWAP_ACTIVE ?		\
			      READ_ONCE(__m->swap_new) :		\
			      READ_ONCE(__m->swap_old);			\
		} else {						\
			__f = READ_ONCE(__m->arg_rewriter);			\
		}							\
		if (__f) {						\
			__f(args);					\
			atomic_long_inc(&__m->calls);			\
			for (unsigned int __i = 0; __gs && __i < __gs->nr; __i++) { \
				struct oqueue_fn_guard *__g = __gs->g[__i]; \
				oqueue_arg_rewriter_guard_##m##_t __gf =	\
					READ_ONCE(__g->fn);		\
									\
				__go = __orig;				\
				__gp = *args;				\
				if (likely(__gf(&__go, &__gp)))		\
					continue;			\
				*args = __orig;				\
				atomic_long_inc(&__g->rejections);	\
				__oqueue_arg_rewrite_rejected(__m, __f); \
				break;					\
			}						\
		}							\
		if (__sw && __st != OQUEUE_SWAP_ACTIVE)			\
			__oqueue_epoch_exit(__sw->ep, __cpu);		\
		srcu_read_unlock_fast(__ssp, __scp);			\
	}								\
	EXPORT_SYMBOL_GPL(oqueue_arg_rewrite_##m);				\
	__OQUEUE_STATIC_SITE(oqueue_rwsite_##m, "oqueue_arg_rewritable_" #m,	\
			     false, NULL,				\
			     .arg_rewritable = &oqueue_arg_rewritable_desc_##m)

/*
 * Rewrite the arguments, named @__VA_ARGS__ as type, name pairs, in place:
 * a call costs a static branch that is a nop, until an arg-rewriter is attached.
 */
#define __OQ_ARG_REWRITE(m, ...)						\
do {									\
	if (static_branch_unlikely(&oqueue_arg_rewritable_desc_##m.rewritten) &&	\
	    likely(rcu_is_watching())) {				\
		struct oqueue_rw_##m __rw = {				\
			__OQ_MAP(__OQ_RW_INIT, __OQ_NONE, , ##__VA_ARGS__) \
		};							\
									\
		oqueue_arg_rewrite_##m(&__rw);				\
		__OQ_MAP(__OQ_RW_FROM, __OQ_NONE, , ##__VA_ARGS__)	\
	}								\
} while (0)
#define __OQ_ARG_REWRITE_NONE(m, ...)	do { } while (0)

#define __OQ_RW_RETURN_RET		return
#define __OQ_RW_RETURN_VOID

/* A function made arg-rewritable in place: its body follows. */
#define __OQ_ARG_REWRITABLE_FN(kind, storage, fname, mname, ret, ...)	\
	__OQ_ARG_REWRITABLE_DECLARE(mname, ##__VA_ARGS__);			\
	__OQ_ARG_REWRITABLE_DEFINE(mname, false, ##__VA_ARGS__);		\
	static __always_inline ret					\
	__oqueue_arg_rewritable_body_##mname(__OQ_PARAMS(__VA_ARGS__));	\
	storage ret fname(__OQ_PARAMS(__VA_ARGS__))			\
	{								\
		__OQ_ARG_REWRITE(mname, ##__VA_ARGS__);			\
		__OQ_RW_RETURN_##kind					\
		__oqueue_arg_rewritable_body_##mname(__OQ_ARGS(__VA_ARGS__));	\
	}								\
	static __always_inline ret					\
	__oqueue_arg_rewritable_body_##mname(__OQ_PARAMS(__VA_ARGS__))

#define ZAPOS_ARG_REWRITABLE_FN(storage, name, ret, ...)			\
	__OQ_ARG_REWRITABLE_FN(RET, storage, name, name, ret, ##__VA_ARGS__)
#define ZAPOS_ARG_REWRITABLE_FN_VOID(storage, name, ...)			\
	__OQ_ARG_REWRITABLE_FN(VOID, storage, name, name, void, ##__VA_ARGS__)
#define ZAPOS_ARG_REWRITABLE_FN_AS(storage, fname, mname, ret, ...)		\
	__OQ_ARG_REWRITABLE_FN(RET, storage, fname, mname, ret, ##__VA_ARGS__)
#define ZAPOS_ARG_REWRITABLE_FN_VOID_AS(storage, fname, mname, ...)		\
	__OQ_ARG_REWRITABLE_FN(VOID, storage, fname, mname, void, ##__VA_ARGS__)

#define oqueue_attach_arg_rewriter(name, fn)					\
({									\
	oqueue_arg_rewriter_##name##_t __fn = (fn);				\
	__oqueue_attach_arg_rewriter(&oqueue_arg_rewritable_desc_##name,		\
				(void *)__fn, THIS_MODULE);		\
})

#define oqueue_detach_arg_rewriter(name, fn)					\
do {									\
	oqueue_arg_rewriter_##name##_t __fn = (fn);				\
	__oqueue_detach_arg_rewriter(&oqueue_arg_rewritable_desc_##name,		\
				(void *)__fn);				\
} while (0)

/* An arg-rewriter of policy @p (see <linux/oqueue_replace.h>). */
#define oqueue_policy_add_arg_rewriter(p, name, fn)				\
({									\
	oqueue_arg_rewriter_##name##_t __fn = (fn);				\
	__oqueue_policy_add_arg_rewriter(p, &oqueue_arg_rewritable_desc_##name,	\
				    (void *)__fn);			\
})

#define oqueue_policy_remove_arg_rewriter(p, name, fn)			\
do {									\
	oqueue_arg_rewriter_##name##_t __fn = (fn);				\
	__oqueue_policy_remove_arg_rewriter(p, &oqueue_arg_rewritable_desc_##name,	\
				       (void *)__fn);			\
} while (0)

/*
 * Propose that the policy warming up to take over the arg-rewritable @name is
 * ready, as oqueue_propose_ready() does for a replaceable. Any context.
 */
#define oqueue_propose_ready_arg_rewriter(name)				\
	__oqueue_propose_ready_arg_rewritable(&oqueue_arg_rewritable_desc_##name)

#define oqueue_attach_arg_rewriter_guard(name, fn)				\
({									\
	oqueue_arg_rewriter_guard_##name##_t __fn = (fn);				\
	__oqueue_attach_arg_rewriter_guard(&oqueue_arg_rewritable_desc_##name,		\
				 (void *)__fn, THIS_MODULE);		\
})

#define oqueue_replace_arg_rewriter_guard(name, old, fn)			\
({									\
	oqueue_arg_rewriter_guard_##name##_t __old = (old), __fn = (fn);	\
	__oqueue_replace_arg_rewriter_guard(&oqueue_arg_rewritable_desc_##name, \
				 (void *)__old, (void *)__fn, THIS_MODULE); \
})

#define oqueue_detach_arg_rewriter_guard(name, fn)				\
do {									\
	oqueue_arg_rewriter_guard_##name##_t __fn = (fn);				\
	__oqueue_detach_arg_rewriter_guard(&oqueue_arg_rewritable_desc_##name,		\
				 (void *)__fn);				\
} while (0)

/* Whether an arg-rewriter is attached: a static branch, for callers that skip work. */
#define oqueue_arg_rewritten(name)						\
	static_branch_unlikely(&oqueue_arg_rewritable_desc_##name.rewritten)

#else /* !CONFIG_OQUEUE_FPROBE */

#define __OQ_ARG_REWRITABLE_DECLARE(m, ...)	static_assert(1, "")
#define __OQ_ARG_REWRITABLE_DEFINE(m, c, ...)	static_assert(1, "")
#define __OQ_ARG_REWRITE(m, ...)		do { } while (0)
#define __OQ_ARG_REWRITE_NONE(m, ...)	do { } while (0)

#define ZAPOS_ARG_REWRITABLE_FN(storage, name, ret, ...)			\
	storage ret name(__OQ_PARAMS(__VA_ARGS__))
#define ZAPOS_ARG_REWRITABLE_FN_VOID(storage, name, ...)			\
	storage void name(__OQ_PARAMS(__VA_ARGS__))
#define ZAPOS_ARG_REWRITABLE_FN_AS(storage, fname, mname, ret, ...)		\
	storage ret fname(__OQ_PARAMS(__VA_ARGS__))
#define ZAPOS_ARG_REWRITABLE_FN_VOID_AS(storage, fname, mname, ...)		\
	storage void fname(__OQ_PARAMS(__VA_ARGS__))

#define oqueue_attach_arg_rewriter(name, fn)		({ (void)(fn); -ENODEV; })
#define oqueue_detach_arg_rewriter(name, fn)		do { (void)(fn); } while (0)
#define oqueue_attach_arg_rewriter_guard(name, fn)	({ (void)(fn); -ENODEV; })
#define oqueue_detach_arg_rewriter_guard(name, fn)	do { (void)(fn); } while (0)
#define oqueue_replace_arg_rewriter_guard(name, old, fn)		\
	({ (void)(old); (void)(fn); -ENODEV; })
#define oqueue_arg_rewritten(name)			false

#endif /* CONFIG_OQUEUE_FPROBE */

#endif /* _LINUX_OQUEUE_ARG_REWRITE_H */
