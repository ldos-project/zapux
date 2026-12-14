/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Purging what a policy left behind and rebuilding the defaults' state from
 * the kernel's own objects, after a forced detach.
 *
 * CONFIG_OQUEUE_REBUILD: the rebuild steps themselves (the LRU lists in
 * batches and every open file's readahead state, mm/oqueue_reset.c; every
 * task's scheduling class, kernel/sched/oq_rebuild.c), used by the forced
 * reset (CONFIG_OQUEUE_FORCED_RESET, kernel/oqueue/reset.c), which runs
 * them after every throw-out.
 */
#ifndef _LINUX_OQUEUE_REBUILD_H
#define _LINUX_OQUEUE_REBUILD_H

#include <linux/types.h>

/* What one rebuild did and how long it held its locks. */
struct oqueue_rebuild_stats {
	u64 objs;		/* folios, tasks or files rebuilt */
	u64 pages;		/* pages of those folios */
	u64 total_ns;		/* the whole call */
	u64 max_hold_ns;	/* longest single critical section */
	u64 holds;		/* critical sections */
};

#ifdef CONFIG_OQUEUE_REBUILD
/*
 * mm/oqueue_reset.c: the recovery functions of the ZAPOS sets mm_lru and
 * mm_file_ra (<linux/zapos.h>): every lruvec's lists rebuilt,
 * oqueue_rebuild_batch folios per hold of its lru_lock (oqueuefs "reset":
 * "batch N"), unless MGLRU is on or a policy owns the lists, and every open
 * file's readahead state reset. Each records what it did in
 * oqueue_rebuild_last, for the forced reset's report.
 */
struct oqueue_rebuild_last {
	/* "rebuilt", "owned" (by a policy's lists) or "mglru". */
	const char *lru;
	struct oqueue_rebuild_stats lru_st, ra_st;
};
extern unsigned int oqueue_rebuild_batch;
extern struct oqueue_rebuild_last oqueue_rebuild_last;
#endif

void mm_lru_rebuild(void);
void mm_file_ra_purge(void);

struct seq_file;

#ifdef CONFIG_OQUEUE_FORCED_RESET
/*
 * kernel/oqueue/reset.c. A policy, or a replacement of none, was thrown out
 * (@why, a short word; @name, the policy or replaceable): its replacements are
 * detached and quiesced (since @quiesced_ns) and its export() has
 * run, after the throw-out began at @trigger_ns (0: unknown); all
 * ktime_get_mono_fast_ns(). Schedule the reset; one requested while a
 * reset runs makes it run once more after. Process context; may be called
 * with the policies' mutex held.
 */
void oqueue_reset_request(const char *why, const char *name, u64 trigger_ns,
			  u64 quiesced_ns);
/*
 * Before oqueue_reset_request(): @fn, a replaceable or arg-rewritable
 * function the thrown-out replacement, arg-rewriter or policy replaced or rewrote
 * the arguments of (one call per function), so the reset recovers the
 * ZAPOS sets @fn could have written (zapos_recovery_sets()). Process
 * context.
 */
void oqueue_reset_note(const char *fn);
/*
 * Before oqueue_reset_request(): @name, a kfunc that an eBPF program of the
 * thrown-out replacement, arg-rewriter or policy calls (one call per kfunc),
 * so the reset recovers the ZAPOS sets its region writes
 * (zapos_kfunc_recovery_sets()); every set if the reachability table does
 * not know it. Process context.
 */
void oqueue_reset_note_kfunc(const char *name);
/*
 * Around an attach, an activation, a warmup or a commit: wait for a reset
 * that is queued or runs, and keep the
 * next from starting until exit. Not with the policies' mutex held.
 */
void oqueue_reset_gate_enter(void);
void oqueue_reset_gate_exit(void);
/* oqueuefs "reset": its state, and its settings written as commands. */
void oqueue_reset_show(struct seq_file *m);
int oqueue_reset_write(char *cmd);
#else
static inline void oqueue_reset_request(const char *why, const char *name,
					u64 trigger_ns, u64 quiesced_ns) { }
static inline void oqueue_reset_note(const char *fn) { }
static inline void oqueue_reset_note_kfunc(const char *name) { }
static inline void oqueue_reset_gate_enter(void) { }
static inline void oqueue_reset_gate_exit(void) { }
#endif

#endif /* _LINUX_OQUEUE_REBUILD_H */
