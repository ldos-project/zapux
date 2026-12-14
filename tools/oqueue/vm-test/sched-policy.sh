#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# shellcheck shell=dash
# Runtime CFS replacement attachment and per-decision guard fallback. Run via run.sh
# with SMP=1 and APPEND=schedstats=enable so wait ages are available.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
echo 1 > /proc/sys/kernel/sched_schedstats || {
	echo "FAIL: scheduler wait statistics unavailable"; poweroff -f;
}

step() { echo; echo "=== $* ==="; }

step "default scheduler baseline"
grep sched_pick_fair_task $OQ/replaceables
# Keep B running under EEVDF as the baseline before module attachment.
/bin/busybox sh -c 'while :; do :; done' >/dev/null 2>&1 &
B=$!
sleep 1

grep -q 'sched_pick_fair_task -' $OQ/replaceables || {
	echo "FAIL: baseline unexpectedly has a replacement"; poweroff -f;
}

step "attach C policy while workload runs"
insmod /oqueue_sched_policy.ko target_tgid=0 guard_tgid=0 max_wait_ms=1 || {
	echo "FAIL: module attach"; poweroff -f;
}
grep sched_pick_fair_task $OQ/replaceables
sleep 1

step "workload change: add A and protect B"
/bin/busybox sh -c 'while :; do :; done' >/dev/null 2>&1 &
A=$!
echo "$A" > /sys/module/oqueue_sched_policy/parameters/target_tgid
echo "$B" > /sys/module/oqueue_sched_policy/parameters/guard_tgid
sleep 2
if grep -q 'sched_pick_fair_task -' $OQ/replaceables; then
	FALLBACK=1
else
	FALLBACK=0
fi

step "unload after policy/guard run"
kill $A $B 2>/dev/null
wait $A 2>/dev/null; wait $B 2>/dev/null
rmmod oqueue_sched_policy || { echo "FAIL: module detach"; poweroff -f; }
LINE=$(dmesg | grep 'oqueue_sched_policy: preferred=' | tail -1)
echo "$LINE"
[ "$FALLBACK" = 1 ] || {
	echo "FAIL: wait guard did not restore EEVDF"; poweroff -f;
}
echo "$LINE" | grep -q 'overrides=[1-9]' || {
	echo "FAIL: policy never overrode EEVDF"; poweroff -f;
}
echo "$LINE" | grep -q 'guard_candidates=[1-9]' || {
	echo "FAIL: guard did not see its protected task"; poweroff -f;
}
echo "$LINE" | grep -q 'max_guard_wait_ns=[1-9]' || {
	echo "FAIL: scheduler wait age was unavailable"; poweroff -f;
}
echo "$LINE" | grep -q 'guard_rejects=[1-9]' || {
	echo "FAIL: wait guard never fell back"; poweroff -f;
}
grep -q 'sched_pick_fair_task -' $OQ/replaceables || {
	echo "FAIL: detach did not restore the default"; poweroff -f;
}

echo OQUEUE_SCHED_POLICY_DONE
poweroff -f
