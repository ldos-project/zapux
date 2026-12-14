/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Observable Queues (OQueues)
 *
 * An OQueue is a typed, named stream of fixed-size elements that a producer
 * publishes and any number of observers may watch without the producer's
 * cooperation. This is the Linux port of the OQueue abstraction from the
 * zaperinas/Asterinas kernel, restricted to observation OQueues
 * (produced by reference; nobody takes elements out). <linux/oqueue_replace.h>
 * lets modules and BPF programs take over calls of curated functions instead.
 *
 * Observers come in two flavours:
 *
 *  - Strong observers see every element until detached or revoked. Buffered
 *    userspace streams own a bounded lock-free ring each, deferred native
 *    callbacks share one per CPU. Overflow revokes the observer instead of
 *    blocking the producer (stream reads drain what was accepted, then see
 *    -ESTALE; revoked callbacks are not called again).
 *    Native inline callbacks need no ring and run in the producer's context.
 *
 *  - Weak observers never affect the producer. An OQueue keeps a fixed-size
 *    history of its most recent elements, per CPU or, on request, global (a
 *    function OQueue only while weak observers of it are attached); a weak
 *    observer reads whatever is still there and learns how many it missed.
 *
 * oqueue_produce() is lock-free and safe from any context, including NMI.
 *
 * OQueues are exposed to userspace by oqueuefs (mount -t oqueue none
 * /sys/kernel/oqueue). With CONFIG_OQUEUE_FPROBE, every ftrace-able kernel
 * function implicitly has an entry and an exit OQueue, under
 * fn/<symbol>/{entry,exit}. These are backed by an fprobe that is only
 * registered while something is observing them. Every function OQueue can be
 * weakly observed; only functions annotated with OQUEUE_STRONG_OBSERVABLE()
 * can be strongly observed.
 */
#ifndef _LINUX_OQUEUE_H
#define _LINUX_OQUEUE_H

#include <linux/args.h>
#include <linux/build_bug.h>
#include <linux/compiler.h>
#include <linux/err.h>
#include <linux/instruction_pointer.h>
#include <linux/export.h>
#include <linux/jump_label.h>
#include <linux/stringify.h>
#include <linux/types.h>

struct oqueue;
struct oqueue_replaceable;
struct oqueue_arg_rewritable;
struct seq_file;

/*
 * A small CBOR (RFC 8949) writer used to encode elements for userspace.
 * Writes past @cap are dropped and flagged in @overflow.
 */
struct oqueue_cbor {
	u8	*buf;
	size_t	len;
	size_t	cap;
	bool	overflow;
};

void oqueue_cbor_uint(struct oqueue_cbor *c, u64 v);
void oqueue_cbor_int(struct oqueue_cbor *c, s64 v);
void oqueue_cbor_text(struct oqueue_cbor *c, const char *s);
void oqueue_cbor_array(struct oqueue_cbor *c, u64 n);
void oqueue_cbor_map(struct oqueue_cbor *c, u64 n);
void oqueue_cbor_bool(struct oqueue_cbor *c, bool v);

/* Describes the elements of an OQueue. */
struct oqueue_type {
	/* Human readable type name, reported in metadata.yaml. */
	const char	*name;
	/* Size in bytes of one element. */
	size_t		size;
	/*
	 * Encode one element as a single CBOR data item. @type is this
	 * structure, so encoders can find per-OQueue data around it.
	 */
	void		(*encode)(const struct oqueue_type *type,
				  struct oqueue_cbor *c, const void *elem);
	/*
	 * Optional: finish a stored copy of an element as readers see it,
	 * e.g. convert a raw timestamp, idempotently. Every copy handed to a
	 * deferred callback or to a reader is finished first; inline callbacks
	 * see the producer's element as it is, so producers with inline
	 * observers produce finished elements.
	 */
	void		(*fixup)(const struct oqueue_type *type, void *elem);
};

/*
 * Optional callbacks for OQueues whose producer should only run while
 * someone is observing (e.g. fprobe-backed function OQueues). activate() is
 * called before the first observer attaches and deactivate() after the last
 * one detaches. Both are called in process context with the OQueue's mutex
 * held. These ops are for in-kernel OQueue providers; oqueue_create() makes
 * OQueues without them.
 */
struct oqueue_ops {
	int	(*activate)(struct oqueue *q);
	void	(*deactivate)(struct oqueue *q);
	/* Optional: append YAML lines to the OQueue's metadata.yaml. */
	void	(*show)(struct oqueue *q, struct seq_file *m);
};

/*
 * Create an OQueue at @path, a '.'-separated name such as "block.bio.submit",
 * and publish it in oqueuefs. @history_len is the number of elements kept for
 * weak observers (rounded up to a power of two; 0 picks the default).
 */
struct oqueue *oqueue_create(const char *path, const struct oqueue_type *type,
			     unsigned int history_len);
/*
 * Set how many elements @q buffers for each strong observer (userspace
 * streams, and the per-CPU ring shared by deferred callbacks) before an
 * observer that has not kept up is revoked. Rounded up to a power of two;
 * 0 restores the oqueue.strong_ring_len default. Applies to observers
 * attached, and deferred rings allocated, after the call. Returns -EINVAL if
 * @len exceeds OQUEUE_STRONG_LEN_MAX.
 */
#define OQUEUE_STRONG_LEN_MAX	(1U << 20)
int oqueue_set_strong_len(struct oqueue *q, unsigned int len);
/* Stop producing first. Callback handles must still be explicitly detached. */
void oqueue_destroy(struct oqueue *q);

/* Publish @elem (of q's type) to every observer of @q. Safe in any context. */
void oqueue_produce(struct oqueue *q, const void *elem);

/*
 * Find an OQueue by path and take a reference on it, or return an ERR_PTR.
 * Function OQueues are "fn.<symbol>.entry" and "fn.<symbol>.exit". May
 * sleep. Drop the reference with oqueue_put().
 */
struct oqueue *oqueue_find(const char *path);
void oqueue_put(struct oqueue *q);

/*
 * Native strong callbacks. Inline callbacks run synchronously in the
 * producer's context, including NMI and with arbitrary locks held: they must
 * not sleep, take locks, allocate, or call anything that might be observed.
 *
 * Deferred callbacks run on a workqueue and may sleep, without queue locks or
 * an RCU read-side critical section held. Producers copy the complete
 * fixed-size element once, into a bounded ring of their CPU
 * (oqueue.strong_ring_len) that every deferred observer of the queue reads
 * with its own cursor, each CPU's elements in order. A producer about to
 * overwrite an element an observer has not read revokes that observer, which
 * is not called again: what it had not read is lost. Workers are woken
 * lazily, by the next tick, unless a ring is past half full.
 * These are byte/scalar snapshots: copying a pointer does not keep its target
 * alive. The callback's element pointer is valid only until it returns.
 *
 * Both modes require a strongly observable queue (-EPERM otherwise).
 * Attach/detach may sleep. Detach must not be called from the observer's own
 * callback; it removes the observer, waits for/drains callbacks, fills optional
 * stable final stats, and frees the observer. No callback runs after it
 * returns. Destroying a queue does not detach its callback observers: their
 * owners must still detach them before freeing callback code or data.
 */
enum oqueue_observer_mode {
	OQUEUE_OBSERVER_INLINE = 0,
	OQUEUE_OBSERVER_DEFERRED = 1,
	/*
	 * Or'd into the mode: the observer reads element timestamps. A
	 * function OQueue's producers read the clock only while an observer
	 * of it has asked; otherwise ts (and an exit's duration) are 0.
	 */
	OQUEUE_OBSERVER_TIMESTAMPS = 1 << 8,
};

typedef void (*oqueue_observer_fn)(const void *elem, void *data);
struct oqueue_callback_observer;

struct oqueue_callback_stats {
	/* Deferred accepted/delivered records; both are zero for inline mode. */
	u64	queued;
	u64	delivered;
	/* Backlog-pressure revocation; always false for inline mode. */
	bool	revoked;
};

struct oqueue_callback_observer *
oqueue_attach_observer(struct oqueue *q, enum oqueue_observer_mode mode,
		       oqueue_observer_fn fn, void *data);
void oqueue_detach_observer(struct oqueue_callback_observer *o,
			     struct oqueue_callback_stats *stats);
/* The caller must keep @o attached/alive while polling. */
bool oqueue_callback_revoked(struct oqueue_callback_observer *o);

/*
 * Weak observation from kernel code, as Asterinas' weak_observe_recent():
 * copy the @n most recent elements still in @q's history into @elems,
 * oldest first. @valid[i] says whether elems[i] was filled; it is not if
 * fewer than @n elements were produced or one was concurrently overwritten.
 * Returns how many are valid. Lock-free, never blocks, any context. OQueues
 * from oqueue_create() always keep a history; function OQueues only while
 * observed.
 */
unsigned int oqueue_weak_observe_recent(struct oqueue *q, unsigned int n,
					void *elems, bool *valid);

/*
 * A weak observer polled by kernel code, on its own cadence. It reads the
 * per-CPU histories of @q from the oldest element still there, each CPU's
 * elements in order, so a slow poller misses elements, and never blocks or
 * shares a cache line between producers. A function OQueue keeps its
 * history only while one is attached. Attach/detach may sleep; pass
 * @timestamps if the elements' timestamps are read. @elem of _next() must
 * hold one element of @q's type: a function OQueue's is
 * struct oqueue_fn_entry. Returns false
 * once caught up with the producers. The observer takes its own reference
 * on @q.
 */
struct oqueue_weak_observer;
struct oqueue_weak_observer *oqueue_attach_weak_observer(struct oqueue *q,
							  bool timestamps);
bool oqueue_weak_observer_next(struct oqueue_weak_observer *w, void *elem);
void oqueue_detach_weak_observer(struct oqueue_weak_observer *w);

/* Elements of function OQueues, as seen by native callbacks. */
#define OQUEUE_FN_NR_ARGS	6

struct oqueue_fn_entry {
	u64	ts;
	/* Return address into the caller. */
	u64	caller;
	u32	cpu;
	u32	pid;
	/* enum oqueue_fn_ctx */
	u8	ctx;
	/* Argument registers, in order. */
	u64	args[OQUEUE_FN_NR_ARGS];
};

struct oqueue_fn_exit {
	u64	ts;
	u64	caller;
	u64	ret;
	u64	duration;
	u32	cpu;
	u32	pid;
	u8	ctx;
};

/* Execution context of the producer of a function OQueue element. */
enum oqueue_fn_ctx {
	OQUEUE_FN_CTX_TASK,
	OQUEUE_FN_CTX_SOFTIRQ,
	OQUEUE_FN_CTX_HARDIRQ,
	OQUEUE_FN_CTX_NMI,
};

/*
 * Allow strong observers on the implicit function OQueues of @fname.
 *
 * Strong observation of a function is opt-in and decided at build time: a
 * developer marks the functions whose every call is worth delivering, next to
 * their definitions. Other functions can only be weakly observed. @fname
 * should not be inline, or calls inlined into callers will not be observed.
 * Works in built-in code and in modules.
 */
#ifdef CONFIG_OQUEUE_FPROBE
#define OQUEUE_STRONG_OBSERVABLE(fname)					\
static unsigned long __used __section("_oqueue_strong_fns")		\
	__oqueue_strong_##fname = (unsigned long)fname
#else
#define OQUEUE_STRONG_OBSERVABLE(fname)
#endif

/*
 * Defined OQueues: OQueues produced at explicit points in kernel code.
 *
 *   OQUEUE_DECLARE(name, type1, arg1, type2, arg2, ...);	in a header
 *   OQUEUE_DEFINE(name, type1, arg1, type2, arg2, ...);	in one .c file
 *   OQUEUE_PRODUCE(name, arg1, arg2, ...);			where it happens
 *
 * OQUEUE_PRODUCE() is a static branch that is a nop until the defined
 * OQueue, fn/oqueue_tp_<name>/entry, is observed. Observing it enables the
 * branch, and the producer then builds the element itself and produces it,
 * with the same layout as an fprobe would: no fprobe, no recursion guard
 * that could drop elements, and the arguments are not even evaluated while
 * nobody observes. OQUEUE_DEFINE() also creates oqueue_tp_<name>(), an
 * out-of-line function that does nothing and is never called; it is only
 * there to give the OQueue its name and, through BTF, its argument names
 * and types. Defined OQueues are always strongly observable. Inline
 * observers can decode elements with oqueue_decode_<name>() into struct
 * oqueue_args_<name>, and OQUEUE_FIND(name) finds the OQueue.
 *
 * Up to OQUEUE_FN_NR_ARGS arguments: integers, enums, bool or pointers.
 * OQUEUE_DEFINE() and OQUEUE_PRODUCE() work in built-in code and in
 * modules.
 *
 * The compiler must not drop oqueue_tp_<name>() or change its prototype:
 * with only noinline, GCC sees an empty body and drops calls, and clang
 * keeps them but stops loading the unused arguments; with an asm body, GCC
 * still clones it (.constprop) for constant arguments. So the body
 * consumes every argument in an asm statement, and GCC's noipa stops it
 * from analysing, cloning or folding the function at all.
 */
#if __has_attribute(__noipa__)
# define __oqueue_noipa		__attribute__((__noipa__))
#else
# define __oqueue_noipa		__noclone
#endif

/* Apply m(type, arg) to each pair, joined by sep(); @zero if there are none. */
#define __OQ_MAP0(m, sep, zero)			zero
#define __OQ_MAP2(m, sep, zero, t, a)		m(t, a)
#define __OQ_MAP4(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP2(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP6(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP4(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP8(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP6(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP10(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP8(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP12(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP10(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP14(m, sep, zero, t, a, ...)	m(t, a) sep() __OQ_MAP12(m, sep, zero, __VA_ARGS__)
#define __OQ_MAP(m, sep, zero, ...)					\
	CONCATENATE(__OQ_MAP, COUNT_ARGS(__VA_ARGS__))(m, sep, zero, ##__VA_ARGS__)

#define __OQ_COMMA()		,
#define __OQ_NONE()
#define __OQ_PARAM(t, a)	t a
#define __OQ_FIELD(t, a)	t a;
#define __OQ_DECODE(t, a)	out->a = (t)(unsigned long)e->args[__i++];
#define __OQ_USE(t, a)		asm volatile("" : : "g"(a));

#define __OQ_ARG(t, a)		a
#define __OQ_U64(t, a)		(u64)(unsigned long)(a)

#define __OQ_PARAMS(...)	__OQ_MAP(__OQ_PARAM, __OQ_COMMA, void, ##__VA_ARGS__)
#define __OQ_ARGS(...)		__OQ_MAP(__OQ_ARG, __OQ_COMMA, , ##__VA_ARGS__)

/*
 * A point in kernel code that produces a function OQueue's elements itself,
 * behind a static branch, instead of through an fprobe. @sym and @exit name
 * the function OQueue. Observing that OQueue enables @key instead of
 * registering an fprobe. Sites are defined in built-in code or in modules,
 * and the sites of a module are bound to their OQueues while it is
 * loaded. Any module can produce them (OQUEUE_PRODUCE(), or call
 * replaceables whose call sites are in headers).
 */
struct oqueue_static_site {
	const char		*sym;
	bool			exit;
	struct static_key_false	key;
	/* The function OQueue, set before @key is first enabled. */
	struct oqueue		*q;
	/* The replaceable function this site is the entry or exit of. */
	struct oqueue_replaceable *replaceable;
	/*
	 * The arg-rewritable this site only lists (see <linux/oqueue_arg_rewrite.h>):
	 * it names no function OQueue, and @replaceable is NULL.
	 */
	struct oqueue_arg_rewritable *arg_rewritable;
};

/* Produce an entry element with @args (OQUEUE_FN_NR_ARGS of them). */
void __oqueue_static_entry(struct oqueue_static_site *s, unsigned long caller,
			   const u64 *args);
/* Produce an exit element for a call that started at @start_ns. */
void __oqueue_static_exit(struct oqueue_static_site *s, unsigned long caller,
			  u64 ret, u64 start_ns);
u64 __oqueue_static_now(void);

#define __OQUEUE_STATIC_SITE(var, symbol, is_exit, cons, ...)		\
	struct oqueue_static_site var = {				\
		.sym	= symbol,					\
		.exit	= is_exit,					\
		.key	= STATIC_KEY_FALSE_INIT,			\
		.replaceable = cons,					\
		__VA_ARGS__						\
	};								\
	EXPORT_SYMBOL_GPL(var);						\
	static struct oqueue_static_site *__used			\
	__section("_oqueue_static_sites") __oqueue_site_ptr_##var = &var

#ifdef CONFIG_OQUEUE_FPROBE
#define OQUEUE_DECLARE(name, ...)					\
	struct oqueue_args_##name {					\
		__OQ_MAP(__OQ_FIELD, __OQ_NONE, , ##__VA_ARGS__)	\
	};								\
	static inline void						\
	oqueue_decode_##name(const struct oqueue_fn_entry *e,		\
			     struct oqueue_args_##name *out)		\
	{								\
		unsigned int __i = 0;					\
									\
		__OQ_MAP(__OQ_DECODE, __OQ_NONE, , ##__VA_ARGS__)	\
		(void)__i; (void)e; (void)out;				\
	}								\
	extern struct oqueue_static_site oqueue_site_##name;		\
	static __always_inline void					\
	__oqueue_produce_##name(__OQ_PARAMS(__VA_ARGS__))		\
	{								\
		u64 __a[OQUEUE_FN_NR_ARGS] = {				\
			__OQ_MAP(__OQ_U64, __OQ_COMMA, 0, ##__VA_ARGS__) \
		};							\
									\
		__oqueue_static_entry(&oqueue_site_##name, _THIS_IP_, __a); \
	}								\
	void oqueue_tp_##name(__OQ_PARAMS(__VA_ARGS__))

#define OQUEUE_DEFINE(name, ...)					\
	static_assert(COUNT_ARGS(__VA_ARGS__) % 2 == 0 &&		\
		      COUNT_ARGS(__VA_ARGS__) <= 2 * OQUEUE_FN_NR_ARGS,	\
		      "OQUEUE_DEFINE(" #name "): bad argument list");	\
	__oqueue_noipa noinline __used __visible			\
	void oqueue_tp_##name(__OQ_PARAMS(__VA_ARGS__))			\
	{								\
		__OQ_MAP(__OQ_USE, __OQ_NONE, , ##__VA_ARGS__)		\
		barrier();						\
	}								\
	OQUEUE_STRONG_OBSERVABLE(oqueue_tp_##name);			\
	__OQUEUE_STATIC_SITE(oqueue_site_##name,			\
			     "oqueue_tp_" #name, false, NULL)

#define OQUEUE_FIND(name)						\
	oqueue_find("fn.oqueue_tp_" __stringify(name) ".entry")

#define OQUEUE_PRODUCE(name, ...)					\
do {									\
	if (static_branch_unlikely(&oqueue_site_##name.key))		\
		__oqueue_produce_##name(__VA_ARGS__);			\
} while (0)

/*
 * Produce strongly observable function @fname's entry OQueue from its own
 * first statement, behind a static branch, instead of through an fprobe:
 *
 *	OQUEUE_FN_ENTRY_SITE(vfs_read);
 *	ssize_t vfs_read(struct file *file, char __user *buf, ...)
 *	{
 *		OQUEUE_FN_ENTRY(vfs_read, struct file *, file,
 *				char __user *, buf, ...);
 *		...
 *	}
 *	OQUEUE_STRONG_OBSERVABLE(vfs_read);
 *
 * The arguments are (type, name) pairs, as for OQUEUE_DEFINE().
 */
#define OQUEUE_FN_ENTRY_SITE(fname)					\
	__OQUEUE_STATIC_SITE(oqueue_entry_site_##fname, #fname, false,	\
			     NULL)

#define OQUEUE_FN_ENTRY(fname, ...)					\
do {									\
	extern struct oqueue_static_site oqueue_entry_site_##fname;	\
	if (static_branch_unlikely(&oqueue_entry_site_##fname.key)) {	\
		u64 __a[OQUEUE_FN_NR_ARGS] = {				\
			__OQ_MAP(__OQ_U64, __OQ_COMMA, 0, ##__VA_ARGS__) \
		};							\
									\
		__oqueue_static_entry(&oqueue_entry_site_##fname,	\
				      _RET_IP_, __a);			\
	}								\
} while (0)
#else
#define OQUEUE_DECLARE(name, ...)					\
	static inline void oqueue_tp_##name(__OQ_PARAMS(__VA_ARGS__)) { } \
	static inline void oqueue_tp_##name(__OQ_PARAMS(__VA_ARGS__))

#define OQUEUE_DEFINE(name, ...)					\
	static_assert(1, "")

#define OQUEUE_FIND(name)	ERR_PTR(-ENODEV)

#define OQUEUE_PRODUCE(name, ...)	oqueue_tp_##name(__VA_ARGS__)

#define OQUEUE_FN_ENTRY_SITE(fname)	static_assert(1, "")
#define OQUEUE_FN_ENTRY(fname, ...)	do { } while (0)
#endif

#endif /* _LINUX_OQUEUE_H */
