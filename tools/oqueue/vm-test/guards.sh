#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Guards of policies (<linux/oqueue_guard.h>, Documentation/trace/oqueue.rst
# "Guards of policies") and observers of policies ("Observers of a
# policy"): BPF guard maps of the policy "double", installed before it,
# observe ra_window and revoke it from a sleepable tick() when a run of its
# decisions enlarges the window, and revoke the next policy of that name
# too; a periodic guard alone; the verifier refuses the revoke kfunc
# outside guard maps; a module guard (oqueue_guard_watchdog) revokes on
# runnable tasks' waits; and a policy's observer is attached while the
# policy warms up, before it decides, and not while it is inactive.
# Needs tools/oqueue/bpf and the samples built. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" /tmp/out | tail -1; }
# The scratch disk is rotational and reports no optimal I/O size, so its
# readahead is twice its largest request (8 MiB): one read would be a
# couple of windows. The guards count windows, so use the 128 KiB default.
echo 128 > /sys/block/vda/queue/read_ahead_kb
reads() {
	for i in 1 2 3 4 5 6; do
		echo 3 > /proc/sys/vm/drop_caches
		dd if=/dev/vda of=/dev/null bs=4k count=2048 2>/dev/null
		sleep 0.3
	done
}

step "BPF guards of a policy, installed before it"
oqbpf -t 12 /pguard.bpf.o > /tmp/guard 2>&1 &
G=$!
sleep 0.5
cat $OQ/guards
check "[ \$(grep -c '^policy double bpf observers=1 timers=[01] revocations=0\$' $OQ/guards) = 2 ]" \
	"two guards of double, no policy yet"
check "grep -q '^policy double bpf observers=1 timers=1 ' $OQ/guards" "one has a tick"

step "the guard revokes the policy on a run of enlarged windows"
oqbpf -t 4 /policy_double.bpf.o > /tmp/out 2>&1 &
P=$!
sleep 0.5
check "grep -q '^double active ' $OQ/policies" "double active"
reads
cat $OQ/policies
check "grep -q '^double revoked .* # guard: more than 8 enlarged windows in 100 ms\$' $OQ/policies" \
	"double revoked by its guard"
check "dmesg | grep -q 'policy double revoked: guard: more than 8 enlarged'" "logged"
check "grep -q '^ra_window -\$' $OQ/replaceables" "its replacement detached"
check "grep -q '^policy double bpf observers=1 timers=1 revocations=1 # more than 8' $OQ/guards" \
	"the guard counted it"
wait $P

step "the guard outlives the policy, and guards the next of its name"
check "grep -q '^policy double bpf observers=1 timers=1 ' $OQ/guards" "still installed"
oqbpf -t 4 /policy_double.bpf.o > /tmp/out 2>&1 &
P=$!
sleep 0.5
reads
check "grep -q '^double revoked ' $OQ/policies" "the second double revoked too"
check "grep -q '^policy double bpf observers=1 timers=1 revocations=2 ' $OQ/guards" \
	"two revocations"
wait $P
wait $G; mv /tmp/guard /tmp/out; cat /tmp/out
check '[ "$(var revokes)" -ge 2 ] && [ "$(var revoke_errs)" = 0 ]' \
	"the kfunc found its guard each time"
check '[ "$(var entries)" -gt 0 ] && [ "$(var enlarged)" -gt 0 ]' \
	"the observers saw the decisions"
check "! grep -q double $OQ/guards" "the guards went with their maps"

step "a periodic guard alone"
oqbpf -t 3 /policy_double.bpf.o > /tmp/out 2>&1 &
P=$!
sleep 0.5
oqbpf -t 2 /pguard_tick.bpf.o > /tmp/tick 2>&1 &
sleep 1
check "grep -q '^double revoked .* # guard: third tick\$' $OQ/policies" \
	"revoked on the third tick"
wait
mv /tmp/tick /tmp/out; cat /tmp/out
check '[ "$(var revokes)" = 1 ] && [ "$(var ticks)" -ge 3 ]' "one revocation"

step "only guards may revoke"
check '! oqbpf -t 0 /bad_revoke.bpf.o > /tmp/out 2>&1' "an observer's call refused"
grep -m1 -i 'revoke\|calling kernel function' /tmp/out

step "a module guard: a runnable task waited too long"
insmod /oqueue_guard_watchdog.ko policy=double max_wait_ms=0
check "grep -q '^policy double oqueue_guard_watchdog observers=2 timers=1 ' $OQ/guards" \
	"installed"
oqbpf -t 2 /policy_double.bpf.o > /tmp/out 2>&1 &
sleep 1
check "grep -q '^double revoked .* # guard: a runnable task waited ' $OQ/policies" \
	"double revoked"
wait
rmmod oqueue_guard_watchdog
check "! grep -q oqueue_guard_watchdog $OQ/guards" "removed with the module"

step "a policy's observer attaches when the policy warms up"
oqbpf -t 2 /polobs.bpf.o > /tmp/out 2>&1 &
sleep 0.5
check "grep -q '^polobs warmup ra_window # from defaults\$' $OQ/policies" \
	"polobs warming up"
reads
wait; cat /tmp/out
check '[ "$(var wakeups)" -gt 0 ]' "its observer ran during warm-up"
check '[ "$(var ra_calls)" = 0 ]' "its replacement never decided"
check "! grep -q polobs $OQ/policies" "gone with its maps"

step "and not while the policy is inactive"
oqbpf -t 1 /polobs_nopolicy.bpf.o > /tmp/out 2>&1
cat /tmp/out
check '[ "$(var wakeups)" = 0 ]' "no wakeup observed"

step "dmesg"; dmesg | grep -iE "oqueue|bpf|BUG|WARN" | tail -20
echo; echo "FAILS=$FAILS"
poweroff -f
