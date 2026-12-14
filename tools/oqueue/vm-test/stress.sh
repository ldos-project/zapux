#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Concurrency stress for function OQueues: producers on all CPUs, observer
# attach/detach churn, revocation, irq contexts. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
up() { cut -d. -f1 /proc/uptime; }
wait_until() { while [ $(up) -lt $1 ]; do sleep 1; done; }
step() { echo; echo "=== $* ==="; }

step "duplicate-name functions with >1 ftrace-able instance"
n=0; for f in $(cat /dups.txt); do
  i=$(grep instances $OQ/fn/$f/entry/metadata.yaml 2>/dev/null | cut -d' ' -f2)
  [ -n "$i" ] && [ "$i" -gt 1 ] && { echo "$f instances=$i"; n=$((n+1)); [ $n -ge 3 ] && break; }
done

step "irq contexts"
for f in __sysvec_apic_timer_interrupt run_timer_softirq; do
  exec 3< $OQ/fn/$f/entry/weak_observe; wait_until $(( $(up) + 1 ))
  oqcat -n 1 - <&3 | sed "s/^/$f: /"; exec 3<&-
done

step "stress: load on all CPUs + attach/detach churn + concurrent observers"
touch /run.flag; echo "start $(cat /proc/uptime)"
for i in 1 2 3 4; do (while [ -e /run.flag ]; do ls -R /proc/sys >/dev/null 2>&1; dd if=/proc/version of=/dev/null 2>/dev/null; done) & done
# long-lived concurrent readers (strong ones may get revoked; that's fine)
for f in handle_mm_fault vfs_write; do for k in entry exit; do
  (while [ -e /run.flag ]; do oqcat $OQ/fn/$f/$k/strong_observe >/dev/null 2>&1; done) &
done; done
for f in _raw_spin_lock kmem_cache_free; do for k in entry exit; do
  (while [ -e /run.flag ]; do oqcat $OQ/fn/$f/$k/weak_observe >/dev/null 2>&1; done) &
done; done
# defined OQueues produced with scheduler and futex locks held
for f in oqueue_tp_sched_switch oqueue_tp_sched_wakeup; do
  (while [ -e /run.flag ]; do oqcat $OQ/fn/$f/entry/strong_observe >/dev/null 2>&1; done) &
done
(while [ -e /run.flag ]; do pi_contend 20 1 >/dev/null; done) &
# inline observer churn: the sample module observes sched_wakeup inline
[ -f /oqueue_sample.ko ] && (for i in $(seq 40); do insmod /oqueue_sample.ko period_ms=1; rmmod oqueue_sample; done; echo churn-inline done) &
# churn: open/close strong and weak observers repeatedly
(for i in $(seq 300); do oqcat -n 50 $OQ/fn/handle_mm_fault/entry/strong_observe >/dev/null 2>&1; done; echo churn-strong done) &
(for i in $(seq 300); do oqcat $OQ/fn/kmem_cache_free/exit/weak_observe >/dev/null 2>&1; done; echo churn-weak done) &
(for i in $(seq 100); do oqcat -n 5 $OQ/fn/vfs_read/exit/strong_observe >/dev/null 2>&1 & oqcat -n 5 $OQ/fn/vfs_read/entry/strong_observe >/dev/null 2>&1; wait; done; echo churn-vfs done) &
END=$(( $(up) + 25 )); wait_until $END; echo "end $(cat /proc/uptime)"
step "state"
for f in handle_mm_fault vfs_write _raw_spin_lock kmem_cache_free vfs_read oqueue_tp_sched_switch oqueue_tp_sched_wakeup; do for k in entry exit; do
  echo "$f/$k: $(grep -e attached -e revocations -e nmissed $OQ/fn/$f/$k/metadata.yaml | tr '\n' ' ')"
done; done
rm /run.flag; pkill pi_contend 2>/dev/null; END=$(( $(up) + 20 )); while [ -n "$(pidof oqcat)" ] && [ $(up) -lt $END ]; do kill -9 $(pidof oqcat) 2>/dev/null; sleep 1; done; echo "remaining oqcat: $(pidof oqcat) at $(cat /proc/uptime)"; for p in $(pidof oqcat); do echo "$p: $(grep State /proc/$p/status)"; cat /proc/$p/stack; done
step "after killing readers"
for f in handle_mm_fault vfs_write _raw_spin_lock kmem_cache_free vfs_read oqueue_tp_sched_switch oqueue_tp_sched_wakeup; do for k in entry exit; do
  echo "$f/$k: $(grep -e attached -e fprobe_registered $OQ/fn/$f/$k/metadata.yaml | tr '\n' ' ')"
done; done
step "dmesg"
dmesg | grep -i -E "bug|warn|kasan|lockdep|circular|possible|rcu.*stall|soft lockup|hung|refcount|Call Trace" | head -30
echo OQUEUE_STRESS_DONE
poweroff -f
