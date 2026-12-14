/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The kfuncs of BPF weak observers (struct oqueue_bpf_weak_observer) and
 * threads (struct oqueue_bpf_thread, and a guard's run()), which vmlinux.h
 * does not declare; see Documentation/trace/oqueue.rst, "BPF weak
 * observers and threads".
 */
#ifndef __OQUEUE_WEAK_BPF_H
#define __OQUEUE_WEAK_BPF_H

/* Any OQueue struct_ops program, any context. */
extern int bpf_oqueue_weak_find(const char *name__str) __ksym;
extern int bpf_oqueue_weak_next(u32 handle, void *buf, u32 buf__sz) __ksym;
extern int bpf_oqueue_weak_recent(u32 handle, void *buf, u32 buf__sz,
				  u32 stride) __ksym;
extern s64 bpf_oqueue_weak_lost(u32 handle) __ksym;

/* A thread's run() only. */
extern int bpf_oqueue_weak_wait(u32 handle, u32 timeout_ms) __ksym;
extern int bpf_oqueue_thread_sleep_ms(u32 ms) __ksym;
extern bool bpf_oqueue_thread_should_stop(void) __ksym;

#ifndef ENOENT
#define ENOENT		2
#define EINTR		4
#define EAGAIN		11
#define EBUSY		16
#define E2BIG		7
#endif

#endif /* __OQUEUE_WEAK_BPF_H */
