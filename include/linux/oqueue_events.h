/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Defined OQueues produced by core kernel code; see OQUEUE_DECLARE() in
 * <linux/oqueue.h>. Each appears in oqueuefs as fn/oqueue_tp_<name>/entry.
 * The producer's CPU, PID and context are in every element, so they are not
 * repeated as arguments.
 *
 * kernel/oqueue/events.c defines OQUEUE_CREATE_EVENTS before including this
 * file, to define the trampolines.
 */
#ifndef _LINUX_OQUEUE_EVENTS_H
#define _LINUX_OQUEUE_EVENTS_H

#include <linux/oqueue.h>
#include <linux/types.h>

struct bdi_writeback;
struct file_ra_state;
struct lruvec;
struct mem_cgroup;
struct zone;

#ifdef OQUEUE_CREATE_EVENTS
#define OQUEUE_EVENT(name, ...)						\
	OQUEUE_DECLARE(name, ##__VA_ARGS__);				\
	OQUEUE_DEFINE(name, ##__VA_ARGS__)
#else
#define OQUEUE_EVENT(name, ...)	OQUEUE_DECLARE(name, ##__VA_ARGS__)
#endif

/* @p was woken onto @cpu; the producer is the waker. */
OQUEUE_EVENT(sched_wakeup, pid_t, pid, int, cpu, int, prio);
/* A new task @pid starts on @cpu; the producer is the parent. */
OQUEUE_EVENT(sched_wakeup_new, pid_t, pid, int, cpu);
/*
 * A context switch on the producer's CPU. @prev_state is 0 if @prev stays
 * runnable (preempted or yielded), TASK_DEAD if it exited, else it blocked.
 */
OQUEUE_EVENT(sched_switch, pid_t, prev_pid, pid_t, next_pid, bool, preempt,
	     unsigned int, prev_state, int, prev_prio, int, next_prio);

/* The producer blocks on the PI futex at @uaddr, owned by @owner. */
OQUEUE_EVENT(futex_pi_block, unsigned long, uaddr, pid_t, owner,
	     int, owner_prio, int, waiter_prio);
/*
 * The producer stopped waiting on the PI futex at @uaddr: @ret is 0 if it
 * got the lock, else -ETIMEDOUT, -EINTR or -EDEADLK.
 */
OQUEUE_EVENT(futex_pi_wait_end, unsigned long, uaddr, u64, waited_ns,
	     int, ret);
/* The producer handed the PI futex at @uaddr to waiter @to. */
OQUEUE_EVENT(futex_pi_handoff, unsigned long, uaddr, pid_t, to, int, to_prio);

/*
 * A block request on @dev completed: @op is REQ_OP_*, @error an errno, and
 * @latency_ns the time since the request was allocated.
 */
OQUEUE_EVENT(block_rq_complete, dev_t, dev, u64, sector, unsigned int, bytes,
	     unsigned int, op, int, error, u64, latency_ns);

/*
 * Reclaim of @lruvec at @priority will scan @nr folios of the LRU list
 * @lru (enum lru_list), as get_scan_count() decided with @balance (enum
 * scan_balance in mm/vmscan.c: SCAN_EQUAL, SCAN_FRACT, SCAN_ANON or
 * SCAN_FILE).
 */
OQUEUE_EVENT(lru_scan_count, struct lruvec *, lruvec, int, priority,
	     int, balance, int, lru, unsigned long, nr);

/*
 * domain_dirty_limits() set the dirty throttling threshold @thresh and the
 * background writeback threshold @bg_thresh, in pages, for a writeback
 * domain with @avail pages available; @memcg is false for the global
 * domain.
 */
OQUEUE_EVENT(dirty_limits, bool, memcg, unsigned long, avail,
	     unsigned long, thresh, unsigned long, bg_thresh);

/*
 * wb_position_ratio() set the dirty rate scale of @wb to @pos_ratio, in
 * units of 1 << RATELIMIT_CALC_SHIFT, from its domain's @dirty pages
 * against @limit and the @wb_dirty pages of @wb.
 */
OQUEUE_EVENT(wb_pos_ratio, struct bdi_writeback *, wb, unsigned long, dirty,
	     unsigned long, limit, unsigned long, wb_dirty, long long, pos_ratio);

/*
 * A read error shrank the readahead size of the file whose state is @ra to
 * @ra_pages.
 */
OQUEUE_EVENT(ra_shrink_eio, struct file_ra_state *, ra,
	     unsigned int, ra_pages);

/*
 * schedutil set the IO wait boost of @cpu to @boost, in units of
 * SCHED_CAPACITY_SCALE, as a task woke up there after IO.
 */
OQUEUE_EVENT(sugov_iowait_boost, int, cpu, unsigned int, boost);

/*
 * wb_dirty_limits() set the dirty threshold @wb_thresh and the background
 * threshold @wb_bg_thresh, in pages, of @wb, which has @wb_dirty dirty and
 * writeback pages.
 */
OQUEUE_EVENT(wb_limits, struct bdi_writeback *, wb, unsigned long, wb_thresh,
	     unsigned long, wb_bg_thresh, unsigned long, wb_dirty);

/*
 * wb_update_write_bandwidth() estimated @wb's write bandwidth as @bw, and
 * its smoothed average as @avg, in pages per second.
 */
OQUEUE_EVENT(wb_write_bandwidth, struct bdi_writeback *, wb, unsigned long, bw,
	     unsigned long, avg);

/*
 * wb_update_dirty_ratelimit() set @wb's dirty rate limit to @ratelimit,
 * moving towards @balanced, in pages per second.
 */
OQUEUE_EVENT(wb_dirty_ratelimit, struct bdi_writeback *, wb,
	     unsigned long, ratelimit, unsigned long, balanced);

/*
 * The running task @curr on @cpu is rescheduled so that it can be pushed
 * away for @pid, of the same RT priority or deadline (@dl), which no
 * other CPU can take.
 */
OQUEUE_EVENT(preempt_equal, int, cpu, pid_t, curr, pid_t, pid, bool, dl);

/* Reclaim at priority @prio signals critical memory pressure on @memcg. */
OQUEUE_EVENT(vmpressure_critical, struct mem_cgroup *, memcg, int, prio);

/*
 * __setup_per_zone_wmarks() set @zone's min, low, high and promotion
 * watermarks, in pages.
 */
OQUEUE_EVENT(zone_wmarks, struct zone *, zone, unsigned long, min,
	     unsigned long, low, unsigned long, high, unsigned long, promo);

/*
 * ext4's allocator took the free extent of @len clusters at @start in
 * group @group as its best so far, for a goal of @goal_len clusters.
 */
OQUEUE_EVENT(ext4_mb_best_extent, unsigned int, group, int, start, int, len,
	     int, goal_len);

#undef OQUEUE_EVENT

#endif /* _LINUX_OQUEUE_EVENTS_H */
