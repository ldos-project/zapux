/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Guards of policies: code that checks what a policy does and can revoke
 * the whole policy.
 *
 * Trust: a module guard is native code, part of the trusted tier: it can
 * write any kernel memory, and like any module it needs a person's approval
 * before it is loaded. An eBPF guard (a struct_ops map, kernel/oqueue/bpf.c)
 * is loaded like any BPF program, by whoever may load one, and can only
 * reject a call or revoke a policy; an agent may propose and load one. Have
 * a person review the guards that bound an experiment, above all those whose
 * revocations protect an important policy or workload. See
 * Documentation/trace/oqueue.rst, "Trust boundary".
 *
 * A guard is not part of the policy it guards: it is installed by function
 * or by name, before the policy or while it runs, stays installed while
 * policies come and go, and outlives the replacement of one by another.
 * An eBPF guard lives as long as its struct_ops link: it goes when the
 * loader closes the link (or exits) unless the link is pinned in bpffs.
 * Revoking goes through the policy's revocation path: its members are
 * detached from a workqueue, and the forced reset rebuilds what it could
 * have written (see <linux/oqueue_rebuild.h>). There are four kinds:
 *
 *  - Decision guards of a replaceable that returns a value, and exit
 *    guards of a void replaceable, attached by whoever answers for the
 *    function (oqueue_attach_guard(); see <linux/oqueue_replace.h>): a
 *    decision guard checks each decision a replacement makes, and its
 *    rejection makes the call return the default's value; an exit guard
 *    checks each call a replacement handled after it returned, with the
 *    call's arguments (and so what it wrote through them), and cannot undo
 *    it. Either rejection revokes the policy whose member made the call.
 *
 *  - Arg-rewriter guards (oqueue_attach_arg_rewriter_guard(); see
 *    <linux/oqueue_arg_rewrite.h>), which check each rewrite.
 *
 *  - Observer guards: an observer of any OQueue (inline or deferred, see
 *    oqueue_attach_observer()) that belongs to a guard of a policy name
 *    rather than to a policy. It keeps whatever state it likes and calls
 *    oqueue_guard_revoke() when that state says the policy has gone wrong
 *    across decisions, e.g. a runnable task has waited too long.
 *
 *  - Periodic guards: a function the kernel calls every @period_ms from a
 *    workqueue, in process context, where it may sleep and walk kernel
 *    state, and calls oqueue_guard_revoke() as well.
 *
 *  - Guard threads: a function the kernel calls over and over on a kernel
 *    thread of the guard's own (<linux/oqueue_thread.h>), which may sleep,
 *    wait for an OQueue's history to grow, and calls oqueue_guard_revoke()
 *    too. Each call is held to a CPU budget; a call over it kills the
 *    thread, which then guards nothing.
 *
 * A function has any number of guards (up to OQUEUE_FN_GUARDS_MAX), all of
 * which must accept a call, in the order they were attached; one can be
 * replaced by another with no call in between left unchecked
 * (oqueue_replace_guard(), or updating a BPF guard's link).
 *
 * A guard of a policy name is one struct oqueue_guard, with any number of
 * observers, periodic functions and threads:
 *
 *   g = oqueue_policy_add_guard("prefetch_pace", THIS_MODULE);
 *   err = oqueue_policy_add_guard_observer(g, "fn.blk_mq_start_request.entry",
 *					    OQUEUE_OBSERVER_INLINE, fn, data);
 *   err = oqueue_policy_add_guard_timer(g, 100, check, data);
 *   err = oqueue_policy_add_guard_thread(g, watch, data);
 *   ...
 *   oqueue_policy_remove_guard(g);	detaches them, waits for their calls
 *
 * The name OQUEUE_GUARD_ANY_POLICY ("*") guards every policy: such a guard
 * revokes every policy that is active or warming up.
 *
 * oqueue_guard_revoke() may be called from any context, NMI included, by
 * the guard's own code (its observers, timers, or anything else its owner
 * runs): it revokes every policy of the guard's name that is active or
 * warming up, and does nothing while none is. oqueue_policy_revoke()
 * revokes one policy from process context.
 *
 * BPF guards of policy names are struct oqueue_bpf_guard maps
 * (kernel/oqueue/bpf.c): an observer, a periodic, sleepable tick() program
 * and a run() program on a thread of the guard's own, of a policy name, the
 * only programs that may call the kfunc bpf_oqueue_revoke_policy().
 *
 * Guards are optional unless oqueue.guards_required is set (the module
 * parameter, or oqueuefs's "guards_required"): then an eBPF replacement of
 * a replaceable with no guard is refused, and so is a policy, when it
 * would warm up or activate, that has an eBPF replacement of such a
 * replaceable or that no guard of its name, or of "*", guards.
 *
 * oqueuefs's "guards" lists every guard, one per line:
 *
 *   policy <name> <owner> observers=<n> timers=<n>[ threads=<n>]
 *          revocations=<n>[ # <last>]
 *   decision|exit <replaceable> <owner> rejections=<n> <function>
 *   arg_rewriter <arg-rewritable> <owner> rejections=<n> <function>
 *
 * and what guards each policy:
 *
 *   coverage <policy> policy_guards=<n> unguarded=<member>,...|-
 */
#ifndef _LINUX_OQUEUE_GUARD_H
#define _LINUX_OQUEUE_GUARD_H

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/list.h>
#include <linux/oqueue.h>
#include <linux/types.h>

struct module;
struct oqueue_policy;
struct oqueue_guard;
struct seq_file;

/* The longest reason a guard gives, with its NUL. */
#define OQUEUE_GUARD_REASON_LEN		64
/* The shortest and longest period of a periodic guard. */
#define OQUEUE_GUARD_PERIOD_MIN_MS	1
#define OQUEUE_GUARD_PERIOD_MAX_MS	3600000
/* The policy name of a guard of every policy. */
#define OQUEUE_GUARD_ANY_POLICY		"*"
/* The most guards one function has. */
#define OQUEUE_FN_GUARDS_MAX		8

typedef void (*oqueue_guard_timer_fn)(struct oqueue_guard *g, void *data);
/* Milliseconds to the next call, or negative to end the calls. */
typedef int (*oqueue_guard_thread_fn)(struct oqueue_guard *g, void *data);

enum oqueue_fn_guard_kind {
	/* Of a replaceable that returns a value: checks its decision. */
	OQUEUE_GUARD_DECISION,
	/* Of a void replaceable: checks each call once it returned. */
	OQUEUE_GUARD_EXIT,
	/* Of an arg-rewritable: checks each rewrite. */
	OQUEUE_GUARD_ARG_REWRITER,
};

/*
 * One guard of a function (kernel/oqueue/fn_guards.c). The generated code
 * of the function reads @fn once per call and counts @rejections; the rest
 * is under fn_guards.c's mutex.
 */
struct oqueue_fn_guard {
	void				*fn;
	atomic_long_t			rejections;
	/* NULL for an eBPF guard. */
	struct module			*owner;
	/* The function's module, pinned while the guard is attached. */
	struct module			*pinned;
	enum oqueue_fn_guard_kind	kind;
	/* The struct oqueue_replaceable or struct oqueue_arg_rewritable. */
	void				*target;
	struct list_head		node;
};

/*
 * The guards of a function, in the order they were attached. Replaced
 * whole when one is attached or detached; calls into them are readers of
 * the function's SRCU-fast srcu_struct, which the old array outlives.
 */
struct oqueue_fn_guards {
	unsigned int			nr;
	struct oqueue_fn_guard		*g[];
};

#ifdef CONFIG_OQUEUE_FPROBE

struct oqueue_guard *oqueue_policy_add_guard(const char *policy,
					     struct module *owner);
void oqueue_policy_remove_guard(struct oqueue_guard *g);
int oqueue_policy_add_guard_observer(struct oqueue_guard *g, const char *path,
				     enum oqueue_observer_mode mode,
				     oqueue_observer_fn fn, void *data);
int oqueue_policy_add_guard_timer(struct oqueue_guard *g,
				  unsigned int period_ms,
				  oqueue_guard_timer_fn fn, void *data);
int oqueue_policy_add_guard_thread(struct oqueue_guard *g,
				   oqueue_guard_thread_fn fn, void *data);
void oqueue_guard_revoke(struct oqueue_guard *g, const char *reason);
int oqueue_policy_revoke(struct oqueue_policy *p, const char *reason);
void oqueue_guard_show_all(struct seq_file *m);
/* For guard.c: revoke the policies named @name that are active or warm up. */
int __oqueue_policy_revoke_by_name(const char *name, const char *reason,
				   u64 since);
/* The guards of the policy name @name, or of every policy, installed now. */
unsigned int oqueue_policy_guard_count(const char *name);

/* oqueue.guards_required; see above. */
extern bool oqueue_guards_required;
/* For oqueuefs: the guards of functions, and the guards of each policy. */
void oqueue_fn_guards_show_all(struct seq_file *m);
void oqueue_fn_guards_show(struct oqueue_fn_guards **set, const char *key,
			   struct seq_file *m);
void oqueue_policy_coverage_show(struct seq_file *m);

#else

static inline struct oqueue_guard *
oqueue_policy_add_guard(const char *policy, struct module *owner)
{
	return ERR_PTR(-ENODEV);
}
static inline void oqueue_policy_remove_guard(struct oqueue_guard *g) { }
static inline int oqueue_policy_add_guard_observer(struct oqueue_guard *g,
		const char *path, enum oqueue_observer_mode mode,
		oqueue_observer_fn fn, void *data)
{
	return -ENODEV;
}
static inline int oqueue_policy_add_guard_timer(struct oqueue_guard *g,
		unsigned int period_ms, oqueue_guard_timer_fn fn, void *data)
{
	return -ENODEV;
}
static inline int oqueue_policy_add_guard_thread(struct oqueue_guard *g,
		oqueue_guard_thread_fn fn, void *data)
{
	return -ENODEV;
}
static inline void oqueue_guard_revoke(struct oqueue_guard *g,
				       const char *reason) { }

#endif /* CONFIG_OQUEUE_FPROBE */

#endif /* _LINUX_OQUEUE_GUARD_H */
