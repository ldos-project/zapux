/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef OQUEUE_APP_SIGNAL_H
#define OQUEUE_APP_SIGNAL_H

#include <linux/types.h>

#define OQ_APP_SIGNAL_VERSION 1U
#define OQ_APP_SIGNAL_IDLE 0U
#define OQ_APP_SIGNAL_LATENCY 1U
#define OQ_APP_SIGNAL_BACKGROUND 2U

/*
 * /dev/oqueue_app_signal: one native-endian, fixed-width 40-byte record/write.
 * Each open is owned by its opening thread (initial-namespace TID plus
 * task start_boottime cookie); a passed/inherited fd cannot signal for it.
 * seq starts above zero and strictly increases per open, without wrapping.
 * SLO/lease are bounded by 1 second; latency is bounded by 60 seconds.
 * Active phases need nonzero SLO/lease; IDLE needs zero SLO/lease and may
 * report a final latency. Kernel identity and absolute expiry are not inputs.
 * Only one open per identity is allowed (-EBUSY); at most 1024 identities
 * can be registered (-ENOSPC). Allocation failure returns -ENOMEM.
 * A write from another identity returns -EPERM; malformed records return
 * -EINVAL and copy faults -EFAULT. Rejections do not consume seq or emit.
 * Successful writes return 40. Final close emits IDLE for the original key.
 * Output: fn.oqueue_tp_app_signal.entry has unsigned int tid, u64 cookie,
 * unsigned int phase, u64 slo_ns, u64 latency_ns, u64 expires_ns. expires_ns
 * uses CLOCK_MONOTONIC (ktime_get_ns) plus lease_ns; IDLE expiry is zero.
 */
struct oq_app_signal {
	__u32 version;
	__u32 phase;
	__u64 seq;
	__u64 slo_ns;
	__u64 latency_ns;
	__u64 lease_ns;
};

#endif /* OQUEUE_APP_SIGNAL_H */
