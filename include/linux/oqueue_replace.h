/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Replaceable functions: functions whose calls a module can take over.
 *
 * A new function, called through ZAPOS_REPLACE():
 *
 *   ZAPOS_REPLACEABLE_DECLARE(name, ret, type1, arg1, ...);	in a header
 *   ZAPOS_REPLACEABLE_DEFINE(name, ret, type1, arg1, ...)	in one .c file,
 *   {								followed by the
 *	...							default body
 *   }
 *   r = ZAPOS_REPLACE(name, arg1, ...);			to call it
 *
 * Or an existing function, made replaceable in place: its definition's
 * signature line becomes
 *
 *   ZAPOS_REPLACEABLE_FN(static, name, ret, type1, arg1, ...)
 *   {
 *	...							the existing body
 *   }
 *
 * with the function's storage class (static, static inline, or empty) as
 * the first argument. The function keeps its name, so callers do not
 * change; its body becomes the default. Its replaceable name is the
 * function's name, unless given separately, for static functions whose
 * names clash with another replaceable:
 *
 *   ZAPOS_REPLACEABLE_FN_AS(static, fname, cname, ret, type1, arg1, ...)
 *
 * A static inline function in a header becomes
 *
 *   ZAPOS_REPLACEABLE_INLINE(name, ret, type1, arg1, ...)	in the header
 *   {
 *	...							the existing body
 *   }
 *   ZAPOS_REPLACEABLE_INLINE_DEFINE(name, ret, type1, arg1, ...); in one .c
 *								file that
 *								includes it
 *
 * A function with attributes that must follow its parameter list, such as
 * the lock it must be called with, gives them, in parentheses, to
 *
 *   ZAPOS_REPLACEABLE_FN_ATTRS(storage, name, ret, (attrs), type1, arg1, ...)
 *
 * and they apply to the function, its body and the out-of-line default.
 *
 * Functions that return void use the _VOID form of each macro, without
 * @ret: ZAPOS_REPLACEABLE_FN_VOID(static, name, type1, arg1, ...) and so
 * on. Their exit elements carry no return value, so a void function that
 * decides by writing through its arguments or updating state should
 * produce that decision itself, with OQUEUE_PRODUCE() where it writes it
 * (see <linux/oqueue.h>); a replacement that makes the decision instead
 * should produce the same OQueue.
 *
 * While nobody replaces @name, a call costs static branches that are nops
 * and the default body, which ZAPOS_REPLACEABLE_FN() still inlines. While a
 * replacement is attached, calls go to it through a static call. A replacement
 * is a function with the same prototype; it can return its own value, or
 * call oqueue_replaceable_<name>(), the out-of-line default, to fall
 * through, possibly with different arguments. Only one replacement is
 * attached at a time:
 *
 *   err = oqueue_attach_replacement(name, fn);	-EBUSY if there is one
 *   oqueue_detach_replacement(name, fn);		waits for calls in fn
 *   if (oqueue_replaced(name))			a static branch, for callers
 *						that skip work when unreplaced
 *
 * Every call is also observable, as the function OQueues of the default,
 * fn/oqueue_replaceable_<name>/{entry,exit}, whoever handles it: the exit
 * element carries the replacement's return value. Both are produced at the
 * call, behind static branches, as for OQUEUE_PRODUCE(), and both are
 * strongly observable. oqueuefs lists replaceables in "replaceables".
 *
 * A replacement runs in the caller's context, with the caller's locks held,
 * so the replaceable's documentation must say what replacements may do. Where
 * the caller may sleep, so may the replacement, including by falling through
 * to a default that sleeps: calls into the replacement are read-side
 * critical sections of the replaceable's SRCU-fast srcu_struct, and
 * detaching waits for them with synchronize_srcu(). So a replacement that
 * blocks also blocks its own detaching. Calls from where RCU is not
 * watching get the default. Detach in the module's exit function at the
 * latest; a module that leaves its replacement attached is detached, with a
 * warning, as it unloads.
 *
 * Every replaceable is also arg-rewritable: an arg-rewriter rewrites the arguments of
 * a call before the replacement or the default sees them, and a guard bounds
 * what it may do (see <linux/oqueue_arg_rewrite.h>). At most one attaches.
 *
 * oqueue_replaceable_<name>() is noipa, as for oqueue_tp_<name>() in
 * <linux/oqueue.h>, so that the compiler keeps its prototype and BTF can
 * name and type its arguments even when the default ignores some.
 *
 * Up to OQUEUE_FN_NR_ARGS arguments, as for OQUEUE_DECLARE(), and a return
 * value that fits in a register, or void. Replaceable functions and their
 * replacements may be in built-in code or in modules; a module that defines
 * replaceables cannot be unloaded while one of them is replaced by another
 * module. Replaceable names are global, hence ZAPOS_REPLACEABLE_FN_AS().
 */
#ifndef _LINUX_OQUEUE_REPLACE_H
#define _LINUX_OQUEUE_REPLACE_H

#include <linux/atomic.h>
#include <linux/bug.h>
#include <linux/limits.h>
#include <linux/llist.h>
#include <linux/oqueue.h>
#include <linux/oqueue_epoch.h>
#include <linux/oqueue_arg_rewrite.h>
#include <linux/oqueue_guard.h>
#include <linux/oqueue_policy_observer.h>
#include <linux/srcu.h>
#include <linux/static_call.h>
#ifdef CONFIG_OQUEUE_BPF
#include <linux/bpf_struct_ops_value.h>
#include <linux/cache.h>
#endif

struct module;
struct oqueue_policy;
struct seq_file;

struct oqueue_replaceable {
	const char		*name;
	struct static_call_key	*key;
	void			*tramp;
	/* oqueue_replaceable_<name>() */
	void			*dflt;
	/* Enabled while a replacement is attached. */
	struct static_key_false	replaced;
	/* SRCU-fast; calls into the replacement are its readers. */
	struct srcu_struct	*srcu;
	/* The module that defines the replaceable, NULL if built in. */
	struct module		*mod;
	/* The current replacement and its module; under a mutex in replace.c. */
	void			*replacement;
	struct module		*owner;
	/*
	 * Returns a value, so its guards check decisions; a void
	 * replaceable's guards check each call once it returned.
	 */
	bool			has_ret;
	/*
	 * For replaceables of actions (ZAPOS_REPLACEABLE_*_ACT()), the
	 * number of actions replacements may return; else 0.
	 */
	unsigned int		nr_acts;
	/*
	 * Its guards, which check each call a replacement handles (see
	 * below), all of which must accept it; NULL if none, and @guarded
	 * enabled while there are any (kernel/oqueue/fn_guards.c). Calls
	 * into them are readers of @srcu, like calls into the replacement.
	 */
	struct static_key_false	guarded;
	struct oqueue_fn_guards	*guards;
	/* oqueue_guard_stub_<name>(), the prototype of BPF guards. */
	void			*guard_stub;
	/* Why the last replacement or policy was refused it, for metadata.yaml. */
	char			last_refusal[96];
	/* Calls its guards rejected, and the last decision rejected. */
	atomic_long_t		rejections;
	u64			rejected_value;
	/*
	 * Decisions or proposals the kernel's own checks refused or corrected
	 * (see OQUEUE_KREJECT()): a guard is not what stopped them.
	 */
	atomic_long_t		kernel_rejects;
	/*
	 * Revocations by a guard's rejection, and the time from the rejection
	 * to the revoke work finishing (ns): the last and the longest.
	 */
	unsigned long		revocations;
	u64			revoke_start_ns;
	u64			revoke_last_ns;
	u64			revoke_max_ns;
	/* A rejection waiting to revoke @rejected, the replacement it was of. */
	unsigned long		revoke_pending;
	void			*rejected;
	struct llist_node	revoke_node;
	/* Its replacement's policy acknowledged a request to detach. */
	unsigned long		detach_done_pending;
	/*
	 * While a policy transition is installed: the transition, and what
	 * the switch calls before and after the commit.
	 */
	struct oqueue_swap	*swap;
	void			*swap_old;
	void			*swap_new;
	/* oqueue_switch_<name>() */
	void			*switch_fn;
	/* The arg-rewritable it implies: its arguments are arg-rewritable, too. */
	struct oqueue_arg_rewritable	*rw;
};

int __oqueue_attach_replacement(struct oqueue_replaceable *c, void *fn,
			     struct module *owner);
void __oqueue_detach_replacement(struct oqueue_replaceable *c, void *fn);
/*
 * Replace @c's replacement @old with @fn, with no call in between going to
 * the default; -EBUSY if @old is not the replacement. For BPF replacements,
 * whose struct_ops links can be updated in place.
 */
int __oqueue_replace_replacement(struct oqueue_replaceable *c, void *old,
			      void *fn);

/*
 * Guards: checks of every call a replacement handles, attached separately
 * from the replacement, for those who answer for the replaceable rather than
 * for the policy. A guard is a module's function (trusted native code) or
 * a BPF program (struct oqueue_guard_<name>, below: loaded like any BPF
 * program, it can only reject a call; see <linux/oqueue_guard.h> on
 * trust). A replaceable has up to OQUEUE_FN_GUARDS_MAX, run in the
 * order they were attached, all of which must accept the call:
 *
 *   err = oqueue_attach_guard(name, check);	-EEXIST if attached already
 *   err = oqueue_replace_guard(name, check, check2);	no call goes unchecked
 *   oqueue_detach_guard(name, check2);
 *
 * Decision guards, of a replaceable that returns a value: check is
 * bool (*)(ret decision, type1 arg1, ...). It runs after the replacement,
 * in the same context, on every call a replacement handles, whoever the
 * replacement is; the default is not checked. If it returns false, the
 * call returns the default's value instead, the rejection is counted in
 * metadata.yaml, and the replacement is revoked soon after: it is detached,
 * and so is every other replacement of its policy. A revoked replacement's
 * own detach then only forgets it.
 *
 * Exit guards, of a void replaceable: check is bool (*)(type1 arg1, ...),
 * called the same way once the replacement returned, with the arguments
 * of the call, so it sees what the replacement wrote through pointer
 * arguments (get_scan_count()'s nr[], say) and the state it changed. A
 * rejection cannot undo the call: it is counted, and the replacement is
 * revoked as above.
 */
int __oqueue_attach_guard(struct oqueue_replaceable *c, void *fn,
			  struct module *owner);
int __oqueue_replace_guard(struct oqueue_replaceable *c, void *old, void *fn,
			   struct module *owner);
void __oqueue_detach_guard(struct oqueue_replaceable *c, void *fn);
void __oqueue_rejected(struct oqueue_replaceable *c, struct oqueue_fn_guard *g,
		       u64 decision);
int __oqueue_propose_ready(struct oqueue_replaceable *c);

/*
 * Policies: replacements and arg-rewriters of any replaceables, and
 * observers of any OQueues, attached, replaced and revoked as one. Its
 * observers (<linux/oqueue_policy_observer.h>) are attached while it warms
 * up or is active. A policy is created inactive; replacements added to it are
 * attached when it is activated, all of them or none (-EBUSY if one of
 * their replaceables has a replacement), and added replacements are
 * attached at once while it is active. A guard's rejection revokes the
 * whole policy: it is deactivated, with the reason in oqueuefs's
 * "policies".
 *
 * A policy takes over from another, or from the defaults, in three
 * phases: WARMUP, ACTIVE and DETACH.
 *
 * WARMUP (oqueue_policy_warmup()): the old policy, or the default, still
 * decides. Every replaceable either policy replaces is routed through its
 * switch, oqueue_switch_<name>(), whose branch reads the transition's
 * state, initially false: the new policy's replacements are in place behind
 * it but never called. The new policy observes the old one's decisions
 * and the kernel's state through OQueue observers (the exit OQueue of
 * each replaceable carries its decision), and builds its own state. The
 * guards of the replaceables it replaces are attached already, so its
 * first decision is checked like any later one. When it is ready, it
 * proposes: oqueue_propose_ready(name) from any context (an observer's
 * callback, say), which queues the proposal, or
 * oqueue_policy_propose_ready() from process context, which decides at
 * once.
 *
 * Commit: one budget, OQUEUE_POLICY_TIMEOUT_MS from the start of the
 * commit, bounds everything the decision waits for; the waits overlap
 * rather than add up. The CPUs are asked for readiness, the old policy is
 * asked to detach (see DETACH below) and revoked if it has not
 * acknowledged by the deadline, and the kernel waits, until the deadline,
 * until no CPU is in a call to the old policy that began before the
 * commit (a per-CPU epoch, <linux/oqueue_epoch.h>); then it makes a
 * single store to the transition's state: every later call of every
 * replaceable either policy replaces goes to the new policy, or to the
 * default where it has no replacement, and none goes to the default on
 * the way. The old policy is deactivated once every call already in it
 * has returned (a wait after the decision, as long as those calls take),
 * and the new one's import() runs. If the CPUs are not ready by the
 * deadline the commit aborts (OQUEUE_ABORT_EPOCH): the switches are
 * removed and the new policy is inactive, shown as "aborted" in
 * oqueuefs's "policies"; the old policy goes on deciding, unless it had
 * already acknowledged the request to detach or was revoked meanwhile,
 * when the defaults decide.
 * The new policy warms up again only if it is told to. Until it commits,
 * the new policy can stop warming up with oqueue_policy_end_warmup();
 * deactivating or revoking either policy ends the warmup too.
 * oqueue_policy_replace() warms up and proposes at once.
 *
 * State: a policy may hold only state derived from kernel-owned state,
 * which it can rebuild from it; it must never be the only owner of a
 * kernel object. Where its replacements are a mechanism that keeps kernel
 * objects in its own structures (such as LRU lists),
 * oqueue_policy_set_state() gives it:
 *  import()	take them from the kernel's structures, after it becomes
 *		active (by commit or oqueue_policy_activate()); a failure
 *		revokes it. Its replacements must work before it runs.
 *  export()	give them back, after its replacements are detached, whenever
 *		it stops being active.
 * They are called with the policies' mutex held, from process context.
 * The kernel does not check what they did: after a revocation, the forced
 * reset rebuilds the structures a policy could have written (see
 * <linux/oqueue_rebuild.h>).
 *
 * DETACH: a policy yields to the default policy when another policy
 * commits over it, when an administrator detaches it
 * (oqueue_policy_detach(), oqueuefs "detach <name>"), or when it is
 * revoked. A policy with a detach function (oqueue_policy_set_detach())
 * is called with OQUEUE_DETACH_REQUEST while its replacements are still
 * attached; it acknowledges by returning 0, or by returning
 * OQUEUE_DETACH_PENDING, deciding on, and calling oqueue_detach_done()
 * from one of its replacements, within OQUEUE_POLICY_TIMEOUT_MS of the
 * request (of the commit's start, when a commit asks). If it does not, or
 * a guard rejects one of its decisions meanwhile, it is revoked.
 * Revocation needs no cooperation: every function the policy replaced
 * goes back to its default, its arg-rewriters are removed, and the kernel
 * waits for the calls already in its code to return; until then, no
 * other policy can take the functions it replaced. A revoked policy's
 * detach function is then called once with OQUEUE_DETACH_FORCED, after
 * its replacements are detached, to clean up. The detach function is called
 * with the policies' mutex held, from process context: it must not sleep
 * for long, or call the oqueue_policy_*() functions.
 */
enum oqueue_detach_reason {
	/* Asked to detach; its replacements are still attached. */
	OQUEUE_DETACH_REQUEST,
	/* Already deactivated without acknowledging: revoked or destroyed. */
	OQUEUE_DETACH_FORCED,
};
/* A detach function's return for a REQUEST: acknowledged later. */
#define OQUEUE_DETACH_PENDING	1
/*
 * The one budget of a transition (see above): a commit decides within it,
 * from its start, whatever it waits for (the old policy's acknowledgement,
 * the CPUs); a detaching policy acknowledges within it.
 */
#define OQUEUE_POLICY_TIMEOUT_MS	100
struct oqueue_policy;
typedef int (*oqueue_detach_fn)(struct oqueue_policy *p,
				enum oqueue_detach_reason why, void *data);

/* The outcome of a proposal; see above. */
enum oqueue_commit {
	OQUEUE_COMMITTED,
	/* Queued, from any context: the kernel decides from a workqueue. */
	OQUEUE_COMMIT_QUEUED,
	/* Not every CPU left the old policy in time. */
	OQUEUE_ABORT_EPOCH,
	OQUEUE_NR_COMMIT,
};

struct oqueue_policy_state {
	int	(*import)(struct oqueue_policy *p, void *data);
	int	(*export)(struct oqueue_policy *p, void *data);
};

struct oqueue_policy *oqueue_policy_create(const char *name,
					   struct module *owner);
void oqueue_policy_destroy(struct oqueue_policy *p);
int __oqueue_policy_add(struct oqueue_policy *p, struct oqueue_replaceable *c,
			void *fn);
void __oqueue_policy_remove(struct oqueue_policy *p,
			    struct oqueue_replaceable *c, void *fn);
int oqueue_policy_activate(struct oqueue_policy *p);
void oqueue_policy_deactivate(struct oqueue_policy *p);
bool oqueue_policy_active(struct oqueue_policy *p);
bool oqueue_is_replaced(struct oqueue_replaceable *c);
int oqueue_policy_replace(struct oqueue_policy *old, struct oqueue_policy *p);
/* @old is NULL to take over from the defaults. */
int oqueue_policy_warmup(struct oqueue_policy *old, struct oqueue_policy *p);
/* An enum oqueue_commit, or -EINVAL if @p is not warming up. */
int oqueue_policy_propose_ready(struct oqueue_policy *p);
const char *oqueue_commit_reason(enum oqueue_commit r);
int oqueue_policy_end_warmup(struct oqueue_policy *p);
bool oqueue_policy_warming_up(struct oqueue_policy *p);
/* @fn NULL removes it. */
void oqueue_policy_set_detach(struct oqueue_policy *p, oqueue_detach_fn fn,
			      void *data);
/* @st NULL removes it; either of its functions may be NULL. */
void oqueue_policy_set_state(struct oqueue_policy *p,
			     const struct oqueue_policy_state *st, void *data);
/*
 * 0 once it is inactive: it acknowledged, or it was revoked (the reason
 * in "policies"). A policy still warming up stops.
 */
int oqueue_policy_detach(struct oqueue_policy *p);
int oqueue_policy_detach_by_name(const char *name);
/* From a replacement of @c whose policy is asked to detach; any context. */
void __oqueue_detach_done(struct oqueue_replaceable *c);
void oqueue_policy_show_all(struct seq_file *m);
/* The commit and detach counters, for oqueuefs's "reset". */
void oqueue_policy_show_transitions(struct seq_file *m);
void oqueue_show_replaceable(struct oqueue_replaceable *c, struct seq_file *m);
void oqueue_show_replaceable_line(struct oqueue_replaceable *c,
				 struct seq_file *m);
/*
 * Call @fn on each replaceable function until it returns non-zero. For
 * code that handles replaceables generically, such as tests; replacements of
 * one function use oqueue_attach_replacement().
 */
int oqueue_for_each_replaceable(int (*fn)(struct oqueue_replaceable *c,
					 void *data), void *data);

struct bpf_prog;
#ifdef CONFIG_OQUEUE_BPF
struct oqueue_replaceable *oqueue_bpf_prog_replaceable(const struct bpf_prog *prog);
#else
static inline struct oqueue_replaceable *
oqueue_bpf_prog_replaceable(const struct bpf_prog *prog)
{
	return NULL;
}
#endif

/* Function attributes, given in parentheses: (__must_hold(&x->lock)). */
#define __OQ_UNPAREN(...)	__VA_ARGS__

/* "return" for replaceables of each kind (see below), to call their default. */
#define __OQ_RETURN_RET		return
#define __OQ_RETURN_VOID
#define __OQ_RETURN_ACT		return

#ifdef CONFIG_OQUEUE_BPF
/*
 * BPF replacements: each replaceable is also a BPF struct_ops type,
 *
 *   struct oqueue_replacement_<name> {
 *	ret (*replace)(type1 arg1, ...);
 *	struct oqueue_replaceable *replaceable;	set by the kernel
 *	char policy[OQUEUE_POLICY_NAME_LEN];
 *   };
 *
 * whose replace() is attached as the replacement while the struct_ops map is
 * registered (see kernel/oqueue/bpf.c), or joins the policy it names. The
 * value type that the struct_ops map holds is defined, and emitted into
 * BTF, with the replaceable's descriptor.
 */
#define __OQ_BPF_REPLACEMENT_DECLARE(kind, cname, ret, ...)		\
	struct oqueue_replacement_##cname {				\
		ret (*replace)(__OQ_PARAMS(__VA_ARGS__));		\
		struct oqueue_replaceable *replaceable;			\
		char policy[OQUEUE_POLICY_NAME_LEN];			\
	};

/* A struct_ops value type, and BTF for it. */
#define __OQ_BPF_VALUE(type, cname)					\
	struct bpf_struct_ops_##type##_##cname {			\
		struct bpf_struct_ops_common_value common;		\
		struct type##_##cname data ____cacheline_aligned_in_smp; \
	};								\
	static struct bpf_struct_ops_##type##_##cname *__used		\
		__oqueue_bpf_value_##type##_##cname

#define __OQ_BPF_REPLACEMENT_DEFINE(kind, cname, ret, ...)			\
	__OQ_BPF_VALUE(oqueue_replacement, cname)

/*
 * BPF guards, a struct_ops type per replaceable:
 *
 *   struct oqueue_guard_<name> {
 *	bool (*check)(ret decision, type1 arg1, ...);	returns a value
 *	bool (*check)(type1 arg1, ...);			void
 *	struct oqueue_replaceable *replaceable;	set by the kernel
 *   };
 *
 * oqueue_guard_stub_<name>() is its struct_ops stub, which names its
 * arguments in BTF.
 */
#define __OQ_BPF_GUARD_DECLARE_RET(cname, ret, ...)			\
	struct oqueue_guard_##cname {					\
		bool (*check)(__OQ_PARAMS(ret, decision, ##__VA_ARGS__)); \
		struct oqueue_replaceable *replaceable;			\
	};
#define __OQ_BPF_GUARD_DECLARE_VOID(cname, ret, ...)			\
	struct oqueue_guard_##cname {					\
		bool (*check)(__OQ_PARAMS(__VA_ARGS__));		\
		struct oqueue_replaceable *replaceable;			\
	};

#define __OQ_BPF_GUARD_DEFINE_RET(cname, ret, ...)			\
	__OQ_BPF_VALUE(oqueue_guard, cname);				\
	static __oqueue_noipa noinline __used bool			\
	oqueue_guard_stub_##cname(__OQ_PARAMS(ret, decision, ##__VA_ARGS__)) \
	{								\
		__OQ_MAP(__OQ_USE, __OQ_NONE, , ret, decision, ##__VA_ARGS__) \
		return true;						\
	}
#define __OQ_BPF_GUARD_DEFINE_VOID(cname, ret, ...)			\
	__OQ_BPF_VALUE(oqueue_guard, cname);				\
	static __oqueue_noipa noinline __used bool			\
	oqueue_guard_stub_##cname(__OQ_PARAMS(__VA_ARGS__))		\
	{								\
		__OQ_MAP(__OQ_USE, __OQ_NONE, , ##__VA_ARGS__)		\
		return true;						\
	}
#define __OQ_BPF_GUARD_STUB_RET(cname)	oqueue_guard_stub_##cname
#define __OQ_BPF_GUARD_STUB_VOID(cname)	oqueue_guard_stub_##cname
#define __OQ_BPF_GUARD_DECLARE_ACT	__OQ_BPF_GUARD_DECLARE_RET
#define __OQ_BPF_GUARD_DEFINE_ACT	__OQ_BPF_GUARD_DEFINE_RET
#define __OQ_BPF_GUARD_STUB_ACT		__OQ_BPF_GUARD_STUB_RET
#else
#define __OQ_BPF_REPLACEMENT_DECLARE(kind, cname, ret, ...)
#define __OQ_BPF_REPLACEMENT_DEFINE(kind, cname, ret, ...)	static_assert(1, "")

#define __OQ_BPF_GUARD_DECLARE_RET(cname, ret, ...)
#define __OQ_BPF_GUARD_DECLARE_VOID(cname, ret, ...)
#define __OQ_BPF_GUARD_DEFINE_RET(cname, ret, ...)	static_assert(1, "")
#define __OQ_BPF_GUARD_DEFINE_VOID(cname, ret, ...)	static_assert(1, "")
#define __OQ_BPF_GUARD_STUB_RET(cname)	NULL
#define __OQ_BPF_GUARD_STUB_VOID(cname)	NULL
#define __OQ_BPF_GUARD_DECLARE_ACT	__OQ_BPF_GUARD_DECLARE_RET
#define __OQ_BPF_GUARD_DEFINE_ACT	__OQ_BPF_GUARD_DEFINE_RET
#define __OQ_BPF_GUARD_STUB_ACT		__OQ_BPF_GUARD_STUB_RET
#endif
#define __OQ_HAS_RET_RET	true
#define __OQ_HAS_RET_VOID	false
#define __OQ_HAS_RET_ACT	true
#define __OQ_NR_ACTS_RET(cname)		0
#define __OQ_NR_ACTS_VOID(cname)	0
#define __OQ_NR_ACTS_ACT(cname)		OQUEUE_NR_ACTS_##cname

/* "ret __r;" for replaceables that return a value. */
#define __OQ_DECL_R_RET(ret)		ret __r
#define __OQ_DECL_R_VOID(ret)		do { } while (0)
#define __OQ_ASSIGN_R_RET		__r =
#define __OQ_ASSIGN_R_VOID
#define __OQ_RETURN_R_RET		return __r
#define __OQ_RETURN_R_VOID		return
#define __OQ_DECL_R_ACT			__OQ_DECL_R_RET
#define __OQ_ASSIGN_R_ACT		__OQ_ASSIGN_R_RET
#define __OQ_RETURN_R_ACT		__OQ_RETURN_R_RET

/*
 * oqueue_switch_<name>(), see struct oqueue_swap: the new policy's
 * replacement once this CPU has crossed, else the old one's. The acquire
 * orders this call after whatever the task saw before it, so a task that
 * has had a call go to the new policy never has a later one go to the old:
 * by then the state is active or the epoch has begun, and this CPU
 * crosses. Once the epoch is done and the state active, no per-CPU
 * bookkeeping is left.
 */
#define __OQ_SWITCH(kind, cname, ret, attrs, ...)			\
	static noinline ret						\
	oqueue_switch_##cname(__OQ_PARAMS(__VA_ARGS__)) __OQ_UNPAREN attrs \
	{								\
		struct oqueue_replaceable *__c = &oqueue_replaceable_desc_##cname; \
		struct oqueue_swap *__s = READ_ONCE(__c->swap);		\
		int __st = smp_load_acquire(&__s->state);		\
		int __cpu = 0;						\
		oqueue_replacement_##cname##_t __f;			\
		__OQ_DECL_R_##kind(ret);				\
									\
		if (__st != OQUEUE_SWAP_ACTIVE ||			\
		    !oqueue_epoch_done(__s->ep))			\
			__st = __oqueue_epoch_enter(__s->ep, __st, &__cpu);	\
		if (__st == OQUEUE_SWAP_ACTIVE) {			\
			__f = READ_ONCE(__c->swap_new);			\
			__OQ_ASSIGN_R_##kind __f(__OQ_ARGS(__VA_ARGS__)); \
			__OQ_RETURN_R_##kind;				\
		}							\
		__f = READ_ONCE(__c->swap_old);				\
		__OQ_ASSIGN_R_##kind __f(__OQ_ARGS(__VA_ARGS__));	\
		__oqueue_epoch_exit(__s->ep, __cpu);			\
		__OQ_RETURN_R_##kind;					\
	}

#ifdef CONFIG_OQUEUE_FPROBE
/*
 * Count a decision or proposal for replaceable @cname that the kernel's own
 * checks refused or corrected, as opposed to a guard's rejection.
 */
#define OQUEUE_KREJECT(cname)						\
	atomic_long_inc(&oqueue_replaceable_desc_##cname.kernel_rejects)

/* Produce the entry element of a call to @cname, and time it for the exit. */
#define __OQ_REPLACE_ENTER(cname, ...)					\
do {									\
	if (static_branch_unlikely(&oqueue_site_##cname##_entry.key)) {	\
		u64 __a[OQUEUE_FN_NR_ARGS] = {				\
			__OQ_MAP(__OQ_U64, __OQ_COMMA, 0, ##__VA_ARGS__) \
		};							\
									\
		__oqueue_static_entry(&oqueue_site_##cname##_entry,	\
				      _THIS_IP_, __a);			\
	}								\
	if (static_branch_unlikely(&oqueue_site_##cname##_exit.key))	\
		__t = __oqueue_static_now();				\
} while (0)

/* Produce the exit element of a call to @cname that returned @r. */
#define __OQ_REPLACE_LEAVE(cname, r)					\
do {									\
	if (static_branch_unlikely(&oqueue_site_##cname##_exit.key))	\
		__oqueue_static_exit(&oqueue_site_##cname##_exit,	\
				     _THIS_IP_, r, __t);		\
} while (0)

/*
 * Whether to call @cname's replacement: one is attached, and RCU is watching,
 * which SRCU-fast readers need. Calls from where RCU is not watching (the
 * idle loop, early entry code) get the default.
 */
#define __OQ_REPLACED(cname)						\
	(static_branch_unlikely(&oqueue_replaceable_desc_##cname.replaced) && \
	 likely(rcu_is_watching()))

/*
 * Call @cname's replacement, then its exit guards, if it has any, in its
 * SRCU read-side critical section, which keeps both from going.
 */
#define __OQ_CALL_REPLACEMENT_VOID(cname, ...)				\
do {									\
	struct srcu_struct *__ssp = oqueue_replaceable_desc_##cname.srcu; \
	struct srcu_ctr __percpu *__scp = srcu_read_lock_fast(__ssp);	\
									\
	static_call(oqueue_replace_##cname)(__OQ_ARGS(__VA_ARGS__));	\
	if (static_branch_unlikely(&oqueue_replaceable_desc_##cname.guarded)) \
		__oqueue_guard_##cname(__OQ_ARGS(__VA_ARGS__));		\
	srcu_read_unlock_fast(__ssp, __scp);				\
} while (0)

/*
 * Call @cname's replacement for its value, then the guards, if it has any,
 * in the same read-side critical section, which keeps them from going.
 */
#define __OQ_CALL_REPLACEMENT_RET(cname, ...)				\
do {									\
	struct srcu_struct *__ssp = oqueue_replaceable_desc_##cname.srcu; \
	struct srcu_ctr __percpu *__scp = srcu_read_lock_fast(__ssp);	\
									\
	__r = static_call(oqueue_replace_##cname)(__OQ_ARGS(__VA_ARGS__)); \
	if (static_branch_unlikely(&oqueue_replaceable_desc_##cname.guarded)) \
		__r = __oqueue_guard_##cname(__OQ_ARGS(int, __r, ##__VA_ARGS__)); \
	srcu_read_unlock_fast(__ssp, __scp);				\
} while (0)

/*
 * The body of a call to @cname: rewrite the arguments, produce, then
 * replacement or @dflt, produce. One for each kind of replaceable: RET returns
 * a value, VOID does not. @rw is __OQ_ARG_REWRITE, or for replaceables of actions
 * __OQ_ARG_REWRITE_NONE: their function rewrites, so that the action is applied
 * to the arguments the replacement saw.
 */
#define __OQ_REPLACE_BODY_RET_(rw, cname, ret, dflt, ...)		\
{									\
	u64 __t = 0;							\
	ret __r;							\
									\
	rw(cname, ##__VA_ARGS__);					\
	__OQ_REPLACE_ENTER(cname, ##__VA_ARGS__);			\
	if (__OQ_REPLACED(cname))					\
		__OQ_CALL_REPLACEMENT_RET(cname, ##__VA_ARGS__);		\
	else								\
		__r = dflt(__OQ_ARGS(__VA_ARGS__));			\
	__OQ_REPLACE_LEAVE(cname, (u64)(unsigned long)__r);		\
	return __r;							\
}

#define __OQ_REPLACE_BODY_RET(cname, ret, dflt, ...)			\
	__OQ_REPLACE_BODY_RET_(__OQ_ARG_REWRITE, cname, ret, dflt, ##__VA_ARGS__)
#define __OQ_REPLACE_BODY_ACT(cname, ret, dflt, ...)			\
	__OQ_REPLACE_BODY_RET_(__OQ_ARG_REWRITE_NONE, cname, ret, dflt, ##__VA_ARGS__)

#define __OQ_REPLACE_BODY_VOID(cname, ret, dflt, ...)			\
{									\
	u64 __t = 0;							\
									\
	__OQ_ARG_REWRITE(cname, ##__VA_ARGS__);				\
	__OQ_REPLACE_ENTER(cname, ##__VA_ARGS__);			\
	if (__OQ_REPLACED(cname))					\
		__OQ_CALL_REPLACEMENT_VOID(cname, ##__VA_ARGS__);	\
	else								\
		dflt(__OQ_ARGS(__VA_ARGS__));				\
	__OQ_REPLACE_LEAVE(cname, 0);					\
}

/*
 * The guards' check of a replacement's @decision: the decision if every
 * guard passes it, else the default's.
 */
#define __OQ_GUARD_DECLARE_RET(cname, ret, attrs, ...)			\
	typedef bool (*oqueue_guard_##cname##_t)(			\
		__OQ_PARAMS(ret, decision, ##__VA_ARGS__));		\
	static __always_inline ret					\
	__oqueue_guard_##cname(__OQ_PARAMS(ret, decision, ##__VA_ARGS__)) \
		__OQ_UNPAREN attrs					\
	{								\
		const struct oqueue_fn_guards *__gs =			\
			READ_ONCE(oqueue_replaceable_desc_##cname.guards); \
		unsigned int __i;					\
									\
		for (__i = 0; __gs && __i < __gs->nr; __i++) {		\
			struct oqueue_fn_guard *__g = __gs->g[__i];	\
			oqueue_guard_##cname##_t __f = READ_ONCE(__g->fn); \
									\
			if (likely(__f(__OQ_ARGS(ret, decision, ##__VA_ARGS__)))) \
				continue;				\
			__oqueue_rejected(&oqueue_replaceable_desc_##cname, \
					  __g, (u64)(unsigned long)decision); \
			return oqueue_replaceable_##cname(__OQ_ARGS(__VA_ARGS__)); \
		}							\
		return decision;					\
	}
/* The exit guards' check of a call the replacement has made. */
#define __OQ_GUARD_DECLARE_VOID(cname, ret, attrs, ...)			\
	typedef bool (*oqueue_guard_##cname##_t)(__OQ_PARAMS(__VA_ARGS__)); \
	static __always_inline void					\
	__oqueue_guard_##cname(__OQ_PARAMS(__VA_ARGS__)) __OQ_UNPAREN attrs \
	{								\
		const struct oqueue_fn_guards *__gs =			\
			READ_ONCE(oqueue_replaceable_desc_##cname.guards); \
		unsigned int __i;					\
									\
		for (__i = 0; __gs && __i < __gs->nr; __i++) {		\
			struct oqueue_fn_guard *__g = __gs->g[__i];	\
			oqueue_guard_##cname##_t __f = READ_ONCE(__g->fn); \
									\
			if (likely(__f(__OQ_ARGS(__VA_ARGS__))))	\
				continue;				\
			__oqueue_rejected(&oqueue_replaceable_desc_##cname, \
					  __g, 0);			\
			return;						\
		}							\
	}
#define __OQ_GUARD_DECLARE_ACT		__OQ_GUARD_DECLARE_RET

#define __OQ_REPLACEABLE_DECLARE(kind, cname, ret, attrs, ...)		\
	ret oqueue_replaceable_##cname(__OQ_PARAMS(__VA_ARGS__))		\
		__OQ_UNPAREN attrs;					\
	typedef ret (*oqueue_replacement_##cname##_t)(__OQ_PARAMS(__VA_ARGS__)); \
	DECLARE_STATIC_CALL(oqueue_replace_##cname, oqueue_replaceable_##cname); \
	__OQ_BPF_REPLACEMENT_DECLARE(kind, cname, ret, ##__VA_ARGS__)	\
	__OQ_ARG_REWRITABLE_DECLARE(cname, ##__VA_ARGS__);			\
	__OQ_BPF_GUARD_DECLARE_##kind(cname, ret, ##__VA_ARGS__)	\
	extern struct oqueue_replaceable oqueue_replaceable_desc_##cname;	\
	extern struct oqueue_static_site oqueue_site_##cname##_entry;	\
	extern struct oqueue_static_site oqueue_site_##cname##_exit;	\
	__OQ_GUARD_DECLARE_##kind(cname, ret, attrs, ##__VA_ARGS__)	\
	static __always_inline ret					\
	__oqueue_replace_##cname(__OQ_PARAMS(__VA_ARGS__))		\
		__OQ_UNPAREN attrs					\
	__OQ_REPLACE_BODY_##kind(cname, ret, oqueue_replaceable_##cname,	\
				 ##__VA_ARGS__)

/* Everything but the default body and the call. */
#define __ZAPOS_REPLACEABLE_COMMON(kind, cname, ret, attrs, ...)	\
	static_assert(COUNT_ARGS(__VA_ARGS__) % 2 == 0 &&		\
		      COUNT_ARGS(__VA_ARGS__) <= 2 * OQUEUE_FN_NR_ARGS,	\
		      "replaceable " #cname ": bad argument list");	\
	__OQ_ARG_REWRITABLE_DEFINE(cname, true, ##__VA_ARGS__);		\
	DEFINE_STATIC_CALL(oqueue_replace_##cname, oqueue_replaceable_##cname); \
	DEFINE_STATIC_SRCU_FAST(oqueue_replace_srcu_##cname);		\
	__OQ_BPF_GUARD_DEFINE_##kind(cname, ret, ##__VA_ARGS__);	\
	__OQ_BPF_REPLACEMENT_DEFINE(kind, cname, ret, ##__VA_ARGS__);	\
	__OQ_SWITCH(kind, cname, ret, attrs, ##__VA_ARGS__)		\
	struct oqueue_replaceable oqueue_replaceable_desc_##cname = {	\
		.name	= #cname,					\
		.key	= &STATIC_CALL_KEY(oqueue_replace_##cname),	\
		.tramp	= STATIC_CALL_TRAMP_ADDR(oqueue_replace_##cname), \
		.dflt	= oqueue_replaceable_##cname,			\
		.replaced = STATIC_KEY_FALSE_INIT,			\
		.srcu	= &oqueue_replace_srcu_##cname,			\
		.mod	= THIS_MODULE,					\
		.has_ret = __OQ_HAS_RET_##kind,				\
		.nr_acts = __OQ_NR_ACTS_##kind(cname),			\
		.guarded = STATIC_KEY_FALSE_INIT,			\
		.guard_stub = __OQ_BPF_GUARD_STUB_##kind(cname),	\
		.switch_fn = oqueue_switch_##cname,			\
		.rw	= &oqueue_arg_rewritable_desc_##cname,			\
	};								\
	EXPORT_SYMBOL_GPL(oqueue_replaceable_desc_##cname);		\
	__OQUEUE_STATIC_SITE(oqueue_site_##cname##_entry,		\
			     "oqueue_replaceable_" #cname, false,	\
			     &oqueue_replaceable_desc_##cname);		\
	__OQUEUE_STATIC_SITE(oqueue_site_##cname##_exit,		\
			     "oqueue_replaceable_" #cname, true,		\
			     &oqueue_replaceable_desc_##cname);		\
	OQUEUE_STRONG_OBSERVABLE(oqueue_replaceable_##cname);		\
	EXPORT_SYMBOL_GPL(oqueue_replaceable_##cname)

/*
 * An existing function made replaceable in place, in three parts: the
 * function @fname itself, which calls the replacement or the body; the
 * out-of-line default, which calls the body; and the head of the body,
 * which the function's existing body follows.
 */
#define __OQ_REPLACEABLE_HEAD(kind, storage, fname, cname, ret, attrs, ...)\
	__OQ_REPLACEABLE_DECLARE(kind, cname, ret, attrs, ##__VA_ARGS__); \
	static __always_inline ret					\
	__oqueue_replaceable_body_##cname(__OQ_PARAMS(__VA_ARGS__))	\
		__OQ_UNPAREN attrs;					\
	storage ret fname(__OQ_PARAMS(__VA_ARGS__)) __OQ_UNPAREN attrs	\
	__OQ_REPLACE_BODY_##kind(cname, ret,				\
				 __oqueue_replaceable_body_##cname,	\
				 ##__VA_ARGS__)

#define __OQ_REPLACEABLE_DEFAULT(kind, cname, ret, attrs, ...)		\
	__ZAPOS_REPLACEABLE_COMMON(kind, cname, ret, attrs, ##__VA_ARGS__); \
	__oqueue_noipa noinline						\
	ret oqueue_replaceable_##cname(__OQ_PARAMS(__VA_ARGS__))		\
		__OQ_UNPAREN attrs					\
	{								\
		__OQ_RETURN_##kind					\
		__oqueue_replaceable_body_##cname(__OQ_ARGS(__VA_ARGS__)); \
	}

#define __OQ_REPLACEABLE_BODY(cname, ret, attrs, ...)			\
	static __always_inline ret					\
	__oqueue_replaceable_body_##cname(__OQ_PARAMS(__VA_ARGS__))	\
		__OQ_UNPAREN attrs

#define __OQ_REPLACEABLE_FN(kind, storage, fname, cname, ret, attrs, ...)\
	__OQ_REPLACEABLE_HEAD(kind, storage, fname, cname, ret, attrs,	\
			     ##__VA_ARGS__)				\
	__OQ_REPLACEABLE_DEFAULT(kind, cname, ret, attrs, ##__VA_ARGS__) \
	__OQ_REPLACEABLE_BODY(cname, ret, attrs, ##__VA_ARGS__)

#define __OQ_REPLACEABLE_DEFINE(kind, cname, ret, ...)			\
	__ZAPOS_REPLACEABLE_COMMON(kind, cname, ret, (), ##__VA_ARGS__); \
	__oqueue_noipa noinline						\
	ret oqueue_replaceable_##cname(__OQ_PARAMS(__VA_ARGS__))

#define ZAPOS_REPLACEABLE_DEFINE(cname, ret, ...)			\
	__OQ_REPLACEABLE_DEFINE(RET, cname, ret, ##__VA_ARGS__)

#define ZAPOS_REPLACEABLE_INLINE_DEFINE(name, ret, ...)			\
	__OQ_REPLACEABLE_DEFAULT(RET, name, ret, (), ##__VA_ARGS__)

#define ZAPOS_REPLACEABLE_INLINE_DEFINE_VOID(name, ...)			\
	__OQ_REPLACEABLE_DEFAULT(VOID, name, void, (), ##__VA_ARGS__)

#define oqueue_attach_replacement(name, fn)				\
({									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	__oqueue_attach_replacement(&oqueue_replaceable_desc_##name,	\
				 (void *)__fn, THIS_MODULE);		\
})

#define oqueue_detach_replacement(name, fn)				\
do {									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	__oqueue_detach_replacement(&oqueue_replaceable_desc_##name,	\
				 (void *)__fn);				\
} while (0)

#define oqueue_replaced(name)						\
	static_branch_unlikely(&oqueue_replaceable_desc_##name.replaced)

#define oqueue_attach_guard(name, fn)					\
({									\
	oqueue_guard_##name##_t __fn = (fn);				\
	__oqueue_attach_guard(&oqueue_replaceable_desc_##name,		\
			      (void *)__fn, THIS_MODULE);		\
})

#define oqueue_replace_guard(name, old, fn)				\
({									\
	oqueue_guard_##name##_t __old = (old), __fn = (fn);		\
	__oqueue_replace_guard(&oqueue_replaceable_desc_##name,		\
			       (void *)__old, (void *)__fn, THIS_MODULE); \
})

#define oqueue_detach_guard(name, fn)					\
do {									\
	oqueue_guard_##name##_t __fn = (fn);				\
	__oqueue_detach_guard(&oqueue_replaceable_desc_##name, (void *)__fn); \
} while (0)

/* A replacement of policy @p. */
#define oqueue_policy_add(p, name, fn)					\
({									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	__oqueue_policy_add(p, &oqueue_replaceable_desc_##name, (void *)__fn); \
})

/*
 * Propose that the policy warming up to take over @name, as a member of
 * its own or because the old policy has one, is ready (see
 * oqueue_policy_propose_ready()). Any context, such as one of its
 * observers' callbacks; the kernel commits, or aborts, soon after, from a
 * workqueue. OQUEUE_COMMIT_QUEUED, -EALREADY if a proposal is queued
 * already, or -EINVAL if no policy is warming up to take over @name.
 */
#define oqueue_propose_ready(name)					\
	__oqueue_propose_ready(&oqueue_replaceable_desc_##name)

/*
 * From a replacement of @name, of a policy that is asked to detach: it
 * acknowledges (see oqueue_policy_detach()). Any context; nothing if it is
 * not asked.
 */
#define oqueue_detach_done(name)					\
	__oqueue_detach_done(&oqueue_replaceable_desc_##name)

#define oqueue_policy_remove(p, name, fn)				\
do {									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	__oqueue_policy_remove(p, &oqueue_replaceable_desc_##name,	\
			       (void *)__fn);				\
} while (0)
#else
#define __OQ_REPLACEABLE_DECLARE(kind, name, ret, attrs, ...)		\
	ret oqueue_replaceable_##name(__OQ_PARAMS(__VA_ARGS__))		\
		__OQ_UNPAREN attrs;					\
	typedef ret (*oqueue_replacement_##name##_t)(__OQ_PARAMS(__VA_ARGS__)); \
	static __always_inline ret					\
	__oqueue_replace_##name(__OQ_PARAMS(__VA_ARGS__))		\
		__OQ_UNPAREN attrs					\
	{								\
		__OQ_RETURN_##kind					\
		oqueue_replaceable_##name(__OQ_ARGS(__VA_ARGS__));	\
	}

#define ZAPOS_REPLACEABLE_DEFINE(name, ret, ...)			\
	ret oqueue_replaceable_##name(__OQ_PARAMS(__VA_ARGS__))

#define __OQ_REPLACEABLE_HEAD(kind, storage, fname, cname, ret, attrs, ...) \
	storage ret fname(__OQ_PARAMS(__VA_ARGS__)) __OQ_UNPAREN attrs

#define __OQ_REPLACEABLE_BODY(cname, ret, attrs, ...)

#define __OQ_REPLACEABLE_FN(kind, storage, fname, cname, ret, attrs, ...) \
	storage ret fname(__OQ_PARAMS(__VA_ARGS__)) __OQ_UNPAREN attrs

#define ZAPOS_REPLACEABLE_INLINE_DEFINE(name, ret, ...)	static_assert(1, "")
#define ZAPOS_REPLACEABLE_INLINE_DEFINE_VOID(name, ...)	static_assert(1, "")

#define oqueue_attach_replacement(name, fn)				\
({									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	(void)__fn;							\
	-ENODEV;							\
})

#define oqueue_detach_replacement(name, fn)				\
do {									\
	oqueue_replacement_##name##_t __fn = (fn);				\
	(void)__fn;							\
} while (0)

#define oqueue_replaced(name)	false
#define OQUEUE_KREJECT(cname)	do { } while (0)
#endif

#define ZAPOS_REPLACEABLE_DECLARE(cname, ret, ...)			\
	__OQ_REPLACEABLE_DECLARE(RET, cname, ret, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_DECLARE_VOID(cname, ...)			\
	__OQ_REPLACEABLE_DECLARE(VOID, cname, void, (), ##__VA_ARGS__)
#ifdef CONFIG_OQUEUE_FPROBE
#define ZAPOS_REPLACEABLE_DEFINE_VOID(cname, ...)			\
	__OQ_REPLACEABLE_DEFINE(VOID, cname, void, ##__VA_ARGS__)
#else
#define ZAPOS_REPLACEABLE_DEFINE_VOID(cname, ...)			\
	ZAPOS_REPLACEABLE_DEFINE(cname, void, ##__VA_ARGS__)
#endif

#define ZAPOS_REPLACEABLE_FN(storage, name, ret, ...)			\
	__OQ_REPLACEABLE_FN(RET, storage, name, name, ret, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_FN_VOID(storage, name, ...)			\
	__OQ_REPLACEABLE_FN(VOID, storage, name, name, void, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_FN_AS(storage, fname, cname, ret, ...)	\
	__OQ_REPLACEABLE_FN(RET, storage, fname, cname, ret, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_FN_VOID_AS(storage, fname, cname, ...)	\
	__OQ_REPLACEABLE_FN(VOID, storage, fname, cname, void, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_FN_ATTRS(storage, name, ret, attrs, ...)	\
	__OQ_REPLACEABLE_FN(RET, storage, name, name, ret, attrs, ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_FN_VOID_ATTRS(storage, name, attrs, ...)	\
	__OQ_REPLACEABLE_FN(VOID, storage, name, name, void, attrs,	\
			   ##__VA_ARGS__)

#define ZAPOS_REPLACEABLE_INLINE(name, ret, ...)			\
	__OQ_REPLACEABLE_HEAD(RET, static inline, name, name, ret, (),	\
			     ##__VA_ARGS__)				\
	__OQ_REPLACEABLE_BODY(name, ret, (), ##__VA_ARGS__)
#define ZAPOS_REPLACEABLE_INLINE_VOID(name, ...)			\
	__OQ_REPLACEABLE_HEAD(VOID, static inline, name, name, void, (), \
			     ##__VA_ARGS__)				\
	__OQ_REPLACEABLE_BODY(name, void, (), ##__VA_ARGS__)

/*
 * Replaceables of actions: a void function whose job is a change to kernel
 * state that the kernel must make exactly once, in one of a fixed set of
 * ways, such as adding a folio to the head or the tail of an LRU list.
 * Replacements return the action, and the kernel applies it, with its own
 * locks and invariants; so replacements that cannot change kernel state,
 * such as BPF programs, can still choose how it changes.
 *
 * The subsystem declares the actions, as int values from 0, before the
 * replaceable, and a function that applies them, after it:
 *
 *   enum { OQUEUE_ACT_<name>_..., ..., OQUEUE_NR_ACTS_<name> };
 *   ZAPOS_REPLACEABLE_ALWAYS_INLINE_ACT(name, type1, arg1, ...)
 *   {
 *	...					the existing body, which makes
 *	return OQUEUE_ACT_DONE;			the change itself
 *   }
 *   static __always_inline void oqueue_apply_<name>(int act, type1 arg1, ...)
 *   { ... }
 *
 * and ZAPOS_REPLACEABLE_INLINE_DEFINE_ACT(name, type1, arg1, ...); in one
 * .c file. Action 0, OQUEUE_ACT_DEFAULT, must make the change the default
 * makes. The function <name>() keeps its void prototype: it calls the
 * replacement, or the default, for an action and applies it, unless it is
 * OQUEUE_ACT_DONE, which the default and the replacements that made the change
 * themselves return. BPF replacements may return only actions, which the
 * verifier checks, and cannot call the default; module replacements may
 * return OQUEUE_ACT_DONE. Guards check, and observers see, the action. An
 * action out of range is a bug, and gets OQUEUE_ACT_DEFAULT.
 *
 * ZAPOS_REPLACEABLE_FN_ACT(storage, name, type1, arg1, ...) makes an
 * existing function in a .c file replaceable in the same way.
 */
#define OQUEUE_ACT_DEFAULT	0
#define OQUEUE_ACT_DONE		INT_MAX

#define __OQ_ACT_FN(storage, cname, ...)				\
	static __always_inline void					\
	oqueue_apply_##cname(int act, __OQ_PARAMS(__VA_ARGS__));	\
	storage void cname(__OQ_PARAMS(__VA_ARGS__))			\
	{								\
		int __a;						\
									\
		__OQ_ARG_REWRITE(cname, ##__VA_ARGS__);			\
		__a = __oqueue_act_##cname(__OQ_ARGS(__VA_ARGS__));	\
									\
		if (__a == OQUEUE_ACT_DONE)				\
			return;						\
		if (WARN_ON_ONCE((unsigned int)__a >=			\
				 OQUEUE_NR_ACTS_##cname)) {		\
			OQUEUE_KREJECT(cname);				\
			__a = OQUEUE_ACT_DEFAULT;			\
		}							\
		oqueue_apply_##cname(__a, __OQ_ARGS(__VA_ARGS__));	\
	}

#define ZAPOS_REPLACEABLE_ALWAYS_INLINE_ACT(name, ...)			\
	__OQ_REPLACEABLE_HEAD(ACT, static __always_inline,		\
			     __oqueue_act_##name, name, int, (),	\
			     ##__VA_ARGS__)				\
	__OQ_ACT_FN(static __always_inline, name, ##__VA_ARGS__)	\
	__OQ_REPLACEABLE_BODY(name, int, (), ##__VA_ARGS__)

#define ZAPOS_REPLACEABLE_INLINE_DEFINE_ACT(name, ...)			\
	__OQ_REPLACEABLE_DEFAULT(ACT, name, int, (), ##__VA_ARGS__)

#define ZAPOS_REPLACEABLE_FN_ACT(storage, name, ...)			\
	__OQ_REPLACEABLE_HEAD(ACT, static __always_inline,		\
			     __oqueue_act_##name, name, int, (),	\
			     ##__VA_ARGS__)				\
	__OQ_ACT_FN(storage, name, ##__VA_ARGS__)			\
	__OQ_REPLACEABLE_DEFAULT(ACT, name, int, (), ##__VA_ARGS__)	\
	__OQ_REPLACEABLE_BODY(name, int, (), ##__VA_ARGS__)

#define ZAPOS_REPLACE(name, ...)	__oqueue_replace_##name(__VA_ARGS__)

#endif /* _LINUX_OQUEUE_REPLACE_H */
