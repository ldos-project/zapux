/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ZAPOS tags: every kernel structure a policy could influence, its class,
 * its order and the functions that write it. See
 * Documentation/trace/oqueue.rst, "ZAPOS tags".
 *
 * A structure is declared once, in the .c file that owns it, with one of
 * three classes, which say how it is restored after a policy is revoked:
 *
 *   ZAPOS_PROTECTED(name, type, member, order);
 *	written only by code no policy may replace: a function that writes
 *	it, directly or through its callees, is not replaceable by an eBPF
 *	policy (<linux/zapos_reach.h>). Needs no recovery.
 *   ZAPOS_RECONSTRUCTIBLE(name, type, member, order, rebuild);
 *	a policy's replacement may write it; after a revocation the kernel
 *	calls @rebuild, void (*)(void), which rebuilds every instance from
 *	state the kernel trusts.
 *   ZAPOS_CACHE(name, type, member, order, purge);
 *	losing it costs performance only; after a revocation the kernel
 *	calls @purge, void (*)(void), which drops every instance's contents.
 *
 * @type.@member is the field that holds the structure (a list head, a
 * tree root, an array). Structures with no single container field
 * (allocators, bitmaps, refcounted objects, global variables) use the
 * _VAR forms, which name the symbol instead:
 *
 *   ZAPOS_PROTECTED_VAR(name, symbol, order);
 *   ZAPOS_RECONSTRUCTIBLE_VAR(name, symbol, order, rebuild);
 *   ZAPOS_CACHE_VAR(name, symbol, order, purge);
 *
 * @name is globally unique, <area>_<short> (mm_lru, sched_rq). A rebuild
 * or purge function runs in process context (the forced reset's
 * workqueue), at any time, and leaves no lookup path to a freed object.
 *
 * @order says how the order of the elements is restored:
 *
 *   ZAPOS_ORDER_FREE		default code does not depend on the order
 *				(free lists): a policy may reorder it freely
 *   ZAPOS_ORDER_DERIVED(resort)	default code depends on the order, but it
 *				follows from state the kernel trusts (an LRU
 *				list's from per-folio fields, a priority, a
 *				deadline): a policy may reorder it, and
 *				recovery calls @resort, void (*)(void), which
 *				sorts every instance again
 *   ZAPOS_ORDER_SEMANTICORDER	the order is part of the contents (a pipe, a
 *				queue of unflushed writes): no policy may
 *				influence it; an eBPF replacement,
 *				arg-rewriter or action that reaches a writer
 *				of it is refused, whatever its class
 *				(<linux/zapos_reach.h>), and it has no resort
 *				function and is not reconstructible
 *				(checked at boot)
 *
 * Every function that writes a structure (inserts, removes, updates,
 * frees, reorders it) is tagged once per structure, after the function,
 * like EXPORT_SYMBOL():
 *
 *   ZAPOS_WRITES(name, fn);
 *
 * The records cost nothing at runtime: a read-only entry in a section,
 * listed in debugfs zapos/sets and zapos/tags and checked once at boot
 * (zapos/check). The reachability table (<linux/zapos_reach.h>) is built
 * from them.
 *
 * A writer that exists only as a static inline function or a macro in a
 * header, where a record would be repeated in every file that includes
 * it, is tagged after its definition in the header instead:
 *
 *   ZAPOS_WRITES_INLINE(name, fn);
 *
 * which emits nothing: scripts/zapos/reach.py reads it from the source and
 * makes every function that inlines @fn (or uses macro @fn) a writer of
 * @name. It is not in zapos/tags.
 *
 * Recovery: after a revocation, zapos_recover() is called on the
 * structures the revoked policy could have written: those the functions it
 * replaced or rewrote the arguments of can write (zapos_recovery_sets(), from
 * the reachability table), and those the kfuncs its eBPF programs call can
 * write (zapos_kfunc_recovery_sets()). It rebuilds each reconstructible one,
 * re-sorts each ZAPOS_ORDER_DERIVED one and purges each cache; protected
 * ones need nothing.
 *
 * Decision-derived values (the read-site rule): a replaceable's decision is
 * read where it is used, once per operation, and never stored in kernel
 * memory, with two exceptions, both in a registry recovery consults:
 *
 *   ZAPOS_DERIVED(type, member, recompute)	a kernel-computed cache of a
 *		decision-influenced value; @recompute (void (*)(void))
 *		recomputes every instance from kernel-owned inputs
 *   ZAPOS_CONFIG(name, setter, rederive)	a configuration value chosen
 *		once; a policy supplies it only through @setter, which
 *		clamps it, and @rederive (void (*)(void)) recomputes the
 *		kernel's value
 *
 * In-tree entries are static; modules and livepatches register their own
 * at runtime with zapos_derived_register()/zapos_config_register() (from
 * module init or a livepatch's pre_patch callback) and unregister them
 * before their code goes (module exit, a livepatch's post_unpatch).
 * zapos_recompute_all(), zapos_rederive_all(), zapos_resort_all() and
 * zapos_recover() call their entries in process context, under the
 * registry's mutex: an entry being unregistered is not running and will
 * not run once unregister returns.
 */
#ifndef _LINUX_ZAPOS_H
#define _LINUX_ZAPOS_H

#include <linux/build_bug.h>
#include <linux/compiler.h>
#include <linux/list.h>
#include <linux/stddef.h>
#include <linux/types.h>

struct module;

enum zapos_class {
	ZAPOS_CLS_PROTECTED,
	ZAPOS_CLS_RECONSTRUCTIBLE,
	ZAPOS_CLS_CACHE,
	ZAPOS_NR_CLASSES,
};

enum zapos_order {
	ZAPOS_ORD_FREE,
	ZAPOS_ORD_DERIVED,
	ZAPOS_ORD_SEMANTICORDER,
};

/* The order modes: designated initialisers of struct zapos_set. */
#define ZAPOS_ORDER_FREE		.order = ZAPOS_ORD_FREE
#define ZAPOS_ORDER_DERIVED(_resort)					\
	.order = ZAPOS_ORD_DERIVED, .resort = _resort,			\
	.resort_name = #_resort
#define ZAPOS_ORDER_SEMANTICORDER	.order = ZAPOS_ORD_SEMANTICORDER

struct zapos_set {
	const char	*name;
	const char	*field;		/* "type.member", or the symbol */
	const char	*file;
	/* Reconstructible: rebuilds; cache: purges; protected: NULL. */
	void		(*recover)(void);
	const char	*recover_name;
	/* ZAPOS_ORDER_DERIVED: sorts every instance by its key again. */
	void		(*resort)(void);
	const char	*resort_name;
	unsigned int	line;
	u8		cls;		/* enum zapos_class */
	u8		order;		/* enum zapos_order */
} __aligned(8);

struct zapos_tag {
	const char	*set;
	const char	*fn;
	const char	*file;
	unsigned int	line;
} __aligned(8);

struct zapos_derived {
	const char		*name;	/* "type.member" */
	void			(*recompute)(void);
	/* Runtime entries only: */
	struct module		*owner;
	struct list_head	node;
	unsigned long		calls;
};

struct zapos_config {
	const char		*name;
	const char		*setter;
	void			(*rederive)(void);
	/* Runtime entries only: */
	struct module		*owner;
	struct list_head	node;
	unsigned long		calls;
};

/*
 * Records exist with CONFIG_ZAPOS only (they name the rebuild and purge
 * functions, built with it); the compile-time checks hold either way.
 */
#ifdef CONFIG_ZAPOS
#define __ZAPOS_RECORD(type, sec, ...)					\
	static const type __UNIQUE_ID(zapos) __used			\
	__section(sec) __aligned(8) = __VA_ARGS__
#else
#define __ZAPOS_RECORD(type, sec, ...)	static_assert(1, "")
#endif

/* The order mode last: ZAPOS_ORDER_DERIVED() expands to several fields. */
#define __ZAPOS_SET(_name, _field, _cls, _fn, _fn_name, ...)		\
	__ZAPOS_RECORD(struct zapos_set, "_zapos_sets", {			\
		.name = #_name, .field = _field,			\
		.file = __FILE__, .line = __LINE__, .cls = (_cls),	\
		.recover = _fn, .recover_name = _fn_name, __VA_ARGS__ })

/* offsetof(), so that a flexible array member may hold the set. */
#define __ZAPOS_FIELD(_name, _type, _member)				\
	static_assert(offsetof(_type, _member) < sizeof(_type) + 1,	\
		      "ZAPOS set " #_name ": no such field")
#define __ZAPOS_SYMBOL(_name, _sym)					\
	static_assert(__same_type(&(_sym), &(_sym)),			\
		      "ZAPOS set " #_name ": no such symbol")
#define __ZAPOS_RECOVER_FN(_name, _fn)					\
	static_assert(__same_type(&_fn, void (*)(void)),		\
		      "ZAPOS set " #_name ": " #_fn " is not void (void)")

#define ZAPOS_PROTECTED(_name, _type, _member, _ord)			\
	__ZAPOS_FIELD(_name, _type, _member);				\
	__ZAPOS_SET(_name, #_type "." #_member, ZAPOS_CLS_PROTECTED,	\
		   NULL, NULL, _ord)
#define ZAPOS_RECONSTRUCTIBLE(_name, _type, _member, _ord, _rebuild)	\
	__ZAPOS_FIELD(_name, _type, _member);				\
	__ZAPOS_RECOVER_FN(_name, _rebuild);				\
	__ZAPOS_SET(_name, #_type "." #_member,				\
		   ZAPOS_CLS_RECONSTRUCTIBLE, _rebuild, #_rebuild, _ord)
#define ZAPOS_CACHE(_name, _type, _member, _ord, _purge)		\
	__ZAPOS_FIELD(_name, _type, _member);				\
	__ZAPOS_RECOVER_FN(_name, _purge);				\
	__ZAPOS_SET(_name, #_type "." #_member, ZAPOS_CLS_CACHE,		\
		   _purge, #_purge, _ord)

#define ZAPOS_PROTECTED_VAR(_name, _sym, _ord)				\
	__ZAPOS_SYMBOL(_name, _sym);					\
	__ZAPOS_SET(_name, #_sym, ZAPOS_CLS_PROTECTED, NULL, NULL, _ord)
#define ZAPOS_RECONSTRUCTIBLE_VAR(_name, _sym, _ord, _rebuild)		\
	__ZAPOS_SYMBOL(_name, _sym);					\
	__ZAPOS_RECOVER_FN(_name, _rebuild);				\
	__ZAPOS_SET(_name, #_sym, ZAPOS_CLS_RECONSTRUCTIBLE,		\
		   _rebuild, #_rebuild, _ord)
#define ZAPOS_CACHE_VAR(_name, _sym, _ord, _purge)			\
	__ZAPOS_SYMBOL(_name, _sym);					\
	__ZAPOS_RECOVER_FN(_name, _purge);				\
	__ZAPOS_SET(_name, #_sym, ZAPOS_CLS_CACHE, _purge, #_purge, _ord)

#define ZAPOS_WRITES(_set, _fn)						\
	static_assert(__same_type(&_fn, &_fn), "");			\
	__ZAPOS_RECORD(struct zapos_tag, "_zapos_tags", {			\
		.set = #_set, .fn = #_fn,				\
		.file = __FILE__, .line = __LINE__ })

/* No record; read by scripts/zapos/reach.py from the source text. */
#define ZAPOS_WRITES_INLINE(_set, _fn)	static_assert(1, #_set " " #_fn)

#define ZAPOS_DERIVED(_type, _member, _fn)				\
	static_assert(sizeof(((_type *)0)->_member) > 0,		\
		      "ZAPOS_DERIVED: no such field");			\
	__ZAPOS_RECORD(struct zapos_derived, "_zapos_derived", {		\
		.name = #_type "." #_member, .recompute = _fn })

#define ZAPOS_CONFIG(_name, _setter, _fn)				\
	static_assert(__same_type(&_setter, &_setter), "");		\
	__ZAPOS_RECORD(struct zapos_config, "_zapos_config", {		\
		.name = #_name, .setter = #_setter, .rederive = _fn })

#ifdef CONFIG_ZAPOS
const char *zapos_class_name(enum zapos_class c);
int zapos_derived_register(struct zapos_derived *d);
void zapos_derived_unregister(struct zapos_derived *d);
int zapos_config_register(struct zapos_config *c);
void zapos_config_unregister(struct zapos_config *c);
/* Each returns the number of entries (or ZAPOS_ORDER_DERIVED sets) called. */
unsigned int zapos_recompute_all(void);
unsigned int zapos_rederive_all(void);
unsigned int zapos_resort_all(void);

/* The declared sets, indexed 0..zapos_nr_sets() - 1, for set masks. */
unsigned int zapos_nr_sets(void);
const struct zapos_set *zapos_set_at(unsigned int i);
/*
 * Mark in @mask (zapos_nr_sets() bits) every set that a replacement of, or
 * an arg-rewriter of, @fn (a function or replaceable name) could write;
 * every set if the reachability table does not know @fn.
 */
void zapos_recovery_sets(const char *fn, unsigned long *mask);
/*
 * The same for kfunc @kfunc, which an eBPF policy's program calls: the
 * sets its region writes; every set (logged once) if the table does not
 * know it.
 */
void zapos_kfunc_recovery_sets(const char *kfunc, unsigned long *mask);
/*
 * Whether recovery has work for a set @fn's region writes (one with a
 * rebuild, purge or resort function); true if the table does not know @fn.
 */
bool zapos_fn_recoverable(const char *fn);

/* What zapos_recover() did to one set. */
struct zapos_recovered {
	const struct zapos_set	*set;
	u64			ns;	/* its rebuild/purge and resort */
	bool			recovered;	/* rebuilt or purged */
	bool			resorted;
};

/*
 * Recover every set in @mask (NULL: every set): rebuild a reconstructible set, purge a
 * cache, re-sort a ZAPOS_ORDER_DERIVED set; a protected set with a free or
 * semantic order needs nothing. Each distinct function is called once per
 * recovery, whichever sets share it (one rebuild of the run queues serves
 * all of them): a set whose functions all ran already for another set is
 * recorded with ns 0.
 * Fills @out (up to zapos_nr_sets() entries, may be NULL) with each set
 * acted on and returns their number. Process context; sleeps.
 */
unsigned int zapos_recover(const unsigned long *mask,
			  struct zapos_recovered *out);
#else
static inline int zapos_derived_register(struct zapos_derived *d)
{
	return 0;
}
static inline void zapos_derived_unregister(struct zapos_derived *d) { }
static inline int zapos_config_register(struct zapos_config *c)
{
	return 0;
}
static inline void zapos_config_unregister(struct zapos_config *c) { }
static inline unsigned int zapos_recompute_all(void)
{
	return 0;
}
static inline unsigned int zapos_rederive_all(void)
{
	return 0;
}
static inline unsigned int zapos_resort_all(void)
{
	return 0;
}
static inline bool zapos_fn_recoverable(const char *fn)
{
	return false;
}
#endif

#endif /* _LINUX_ZAPOS_H */
