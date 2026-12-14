/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ZAPOS reachability: which ZAPOS sets (<linux/zapos.h>) a function writes,
 * directly or through its callees, and whether an eBPF policy may replace
 * it. See Documentation/trace/oqueue.rst, "ZAPOS tags".
 *
 * The answers come from a table that scripts/zapos/reach.py computes from
 * the compiled kernel's call graph (GCC -fcallgraph-info) and the
 * ZAPOS_WRITES tags, and that link-vmlinux.sh links into vmlinux
 * (CONFIG_ZAPOS_REACH). The table covers the functions built into vmlinux,
 * by name (static functions of the same name and GCC clones are merged).
 *
 * A function "reaches" a refused set if its region (every function it can
 * call, cut at infrastructure such as allocation and printk) holds a
 * ZAPOS_WRITES of a ZAPOS_PROTECTED set or of a ZAPOS_ORDER_SEMANTICORDER set
 * (any class: no policy may influence its order), or a collection or
 * allocator write in drivers/, sound/, arch/, crypto/ or lib/ (protected by
 * default), or an indirect or static call scripts/zapos/reach.py could not
 * resolve and scripts/zapos/indirect.txt does not review (the pseudo-set
 * unresolved_indirect: it fails closed). The default of a replaceable of
 * actions (ZAPOS_REPLACEABLE_*_ACT) never does: an eBPF replacement only
 * picks the action, and default code applies it.
 *
 * The order rule: an eBPF arg-rewriter of an arg-rewritable (every
 * replaceable is one), and the action an eBPF replacement of a replaceable
 * of actions returns, may not reach a SEMANTICORDER set (nor an unresolved
 * call) through the functions the arguments or the action flow into,
 * unless scripts/zapos/order-allow.txt excuses the pair. The table holds
 * reach.py's verdict for every arg-rewritable and replaceable of actions
 * built into vmlinux.
 */
#ifndef _LINUX_ZAPOS_REACH_H
#define _LINUX_ZAPOS_REACH_H

#include <linux/errno.h>
#include <linux/sprintf.h>
#include <linux/types.h>

struct oqueue_replaceable;
struct oqueue_arg_rewritable;
struct zapos_set;

#ifdef CONFIG_ZAPOS
/*
 * Whether @fn's region writes a refused set (protected or
 * SEMANTICORDER). True also for a function the table does not know (in a
 * module, or no table was built): the kernel cannot show that it does not.
 */
bool zapos_fn_reaches_protected(const char *fn);
/*
 * Every set (any class) @fn's region writes: fills @out with up to @max of
 * them and returns how many there are, or -ENOENT if the table does not
 * know @fn.
 */
int zapos_fn_reached_sets(const char *fn, const struct zapos_set **out,
			 int max);
/* The same for the function a replacement of @c replaces, its default. */
int zapos_replaceable_reached_sets(const struct oqueue_replaceable *c,
				 const struct zapos_set **out, int max);
/*
 * The refused set at the end of @fn's shortest call path to a writer of
 * one, or NULL if @fn's region writes none or the table does not know @fn;
 * @site is set to the unresolved call ("file:line") that path ends at if
 * the set is unresolved_indirect, else NULL.
 */
const char *zapos_fn_protected_witness(const char *fn, const char **site);
/*
 * Set @set described for a log line, into @buf: "protected set X",
 * "protected SEMANTICORDER set X" or "SEMANTICORDER set X (cache)".
 */
const char *zapos_set_desc(const char *set, char *buf, size_t size);
/*
 * 0, or -EPERM if @fn, a replacement of @c that is neither kernel nor module
 * code (an eBPF program), may not replace @c's default because that
 * reaches a refused set, or, for a replaceable of actions, because its
 * action reaches a SEMANTICORDER set. Logs the set and a call path to its
 * writer.
 */
int zapos_replaceable_allowed(struct oqueue_replaceable *c, void *fn);
/*
 * 0, or -EPERM if @fn, an arg-rewriter of @m that is neither kernel nor
 * module code, may not rewrite @m's arguments: the order rule refuses it
 * (or the table does not know @m). Logs the set and a call path.
 */
int zapos_arg_rewriter_allowed(struct oqueue_arg_rewritable *m, void *fn);
#else
static inline bool zapos_fn_reaches_protected(const char *fn)
{
	return true;
}
static inline int zapos_fn_reached_sets(const char *fn,
				       const struct zapos_set **out, int max)
{
	return -ENOENT;
}
static inline int zapos_replaceable_reached_sets(const struct oqueue_replaceable *c,
					       const struct zapos_set **out,
					       int max)
{
	return -ENOENT;
}
static inline const char *zapos_fn_protected_witness(const char *fn,
						    const char **site)
{
	*site = NULL;
	return NULL;
}
static inline const char *zapos_set_desc(const char *set, char *buf,
					size_t size)
{
	snprintf(buf, size, "set %s", set);
	return buf;
}
static inline int zapos_replaceable_allowed(struct oqueue_replaceable *c,
					  void *fn)
{
	return 0;
}
static inline int zapos_arg_rewriter_allowed(struct oqueue_arg_rewritable *m,
					    void *fn)
{
	return 0;
}
#endif

#endif /* _LINUX_ZAPOS_REACH_H */
