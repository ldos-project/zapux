#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# BPF weak observers and threads (Documentation/trace/oqueue.rst "BPF weak
# observers and threads"): a policy that warms up on a weak observer and a
# thread of its own, and takes over when the thread has seen enough; a
# thread that waits for elements; a thread over its CPU budget killed and
# its policy revoked; a stop that ends a sleeping thread's call at once; a
# weak observer's handle read inline by a replacement and by a thread of
# another object; the verifier refusing a thread's kfunc elsewhere; and a
# guard that runs on its own thread, which revokes, and which cannot hold
# up another guard's revocation when it overruns. Needs tools/oqueue/bpf
# built. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
P=/sys/module/oqueue/parameters
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" /tmp/out | tail -1; }
# Milliseconds since boot.
ms() { awk '{ printf "%d\n", $1 * 1000 }' /proc/uptime; }
echo 128 > /sys/block/vda/queue/read_ahead_kb
reads() {
	for i in 1 2 3 4 5 6; do
		echo 3 > /proc/sys/vm/drop_caches
		dd if=/dev/vda of=/dev/null bs=4k count=2048 2>/dev/null
		sleep 0.3
	done
}

step "a policy warms up on a weak observer and its thread"
oqbpf -t 4 /weak_thread.bpf.o > /tmp/out 2>&1 &
B=$!
sleep 0.5
ps > /tmp/ps
check "grep -q '\[oq-wkthr\]' /tmp/ps" "its thread runs"
reads
cat $OQ/policies
check "grep -q '^wkthr active ' $OQ/policies" "wkthr took over after its warmup"
wait $B; cat /tmp/out
check '[ "$(var elems)" -ge 64 ] && [ "$(var runs)" -gt 10 ]' \
	"the thread read vfs_read()'s calls"
check '[ "$(var propose_rc)" = 1 ]' "it proposed"
check '[ "$(var ra_calls)" -gt 0 ]' "the replacement decided after the commit"
check '[ "$(var full)" = "$(var elems)" ]' "every element a whole struct oqueue_fn_entry"
check '[ -n "$(var lost)" ]' "lost counted: $(var lost)"
check "dmesg | grep -q 'weak observer wk_reads path=fn.vfs_read.entry read='" \
	"its final counts logged"
sleep 0.2
ps > /tmp/ps
check "! grep -q '\[oq-wkthr\]' /tmp/ps" "the thread went with its map"

step "a thread that waits for elements"
oqbpf -t 3 /weak_thread_wait.bpf.o > /tmp/out 2>&1 &
sleep 0.5
reads
wait; cat /tmp/out
check '[ "$(var waits)" -gt 0 ] && [ "$(var elems)" -gt 0 ]' "woken by new elements"

step "a thread over its CPU budget is killed, and its policy revoked"
echo 1 > $P/thread_budget_ms
oqbpf -t 2 /weak_thread_hog.bpf.o > /tmp/out 2>&1 &
B=$!
sleep 1
cat $OQ/policies
check "grep -q '^wkhog revoked .* # guard: thread wkhog ran .* over its budget\$' $OQ/policies" \
	"wkhog revoked"
wait $B; cat /tmp/out
check "dmesg | grep -q 'thread oq-wkhog killed'" "killed, logged"
check '[ "$(var runs)" = 1 ]' "after one call"
echo 20 > $P/thread_budget_ms

step "stopping ends a sleeping thread's call at once"
oqbpf -t 1 /weak_thread_stop.bpf.o > /tmp/out 2>&1 &
B=$!
sleep 1.5
T0=$(ms)
wait $B
T1=$(ms)
cat /tmp/out
echo "detached $((T1 - T0)) ms after the wait ended"
check '[ "$(var stopped)" = 1 ] && [ "$(var runs)" = 1 ]' "its run() saw the stop"
check '[ $((T1 - T0)) -lt 1000 ]' "and the detach did not wait for its 100 s"

step "a weak observer's handle, read inline and by another object's thread"
oqbpf -t 4 /weak_share.bpf.o > /tmp/share 2>&1 &
S=$!
sleep 0.5
oqbpf -t 2 /weak_reader.bpf.o > /tmp/out 2>&1 &
R=$!
reads
wait $R; cat /tmp/out
check '[ "$(var next)" -gt 0 ]' "the reader read the shared observer"
check '[ "$(var gone)" = 0 ]' "while it was there"
wait $S; mv /tmp/share /tmp/out; cat /tmp/out
check '[ "$(var recent_calls)" -gt 0 ] && [ "$(var recent)" -ge "$(var recent_calls)" ]' \
	"the replacement read the most recent calls"
check '[ "$(var stamped)" -gt 0 ]' "with timestamps"
check '[ "$(var next)" -gt 0 ]' "and stepped the cursor"
oqbpf -t 1 /weak_reader.bpf.o > /tmp/out 2>&1
check '[ "$(var next)" = 0 ] && [ "$(var gone)" -gt 0 ]' "not found once its map is gone"

step "only threads may call a thread's kfuncs"
check '! oqbpf -t 0 /weak_bad.bpf.o > /tmp/out 2>&1' "a replacement's call refused"
grep -m1 -i 'calling kernel function\|should_stop' /tmp/out

step "a guard that runs on its own thread"
oqbpf -t 8 /guard_thread.bpf.o > /tmp/guard 2>&1 &
G=$!
sleep 0.5
cat $OQ/guards
check "grep -q '^policy double bpf observers=0 timers=0 threads=1 revocations=0\$' $OQ/guards" \
	"installed, with a thread"
ps > /tmp/ps
check "grep -q '\[oq-double\]' /tmp/ps" "its thread runs"
oqbpf -t 4 /policy_double.bpf.o > /tmp/out 2>&1 &
B=$!
sleep 0.5
reads
cat $OQ/policies
check "grep -q '^double revoked .* # guard: a thread saw more than 8 large windows' $OQ/policies" \
	"double revoked by the guard's thread"
wait $B
wait $G; mv /tmp/guard /tmp/out; cat /tmp/out
check '[ "$(var revokes)" -ge 1 ] && [ "$(var revoke_errs)" = 0 ]' "the kfunc found its guard"
check '[ "$(var waits)" -gt 0 ] && [ "$(var large)" -gt 8 ]' "it waited for decisions"
check "! grep -q '^policy double ' $OQ/guards" "the guard went with its map"

step "a guard thread over budget does not hold up another guard"
echo 1 > $P/thread_budget_ms
oqbpf -t 3 /policy_double.bpf.o > /tmp/out 2>&1 &
sleep 0.5
oqbpf -t 2 /guard_thread_hog.bpf.o > /tmp/hog 2>&1 &
oqbpf -t 2 /pguard_tick.bpf.o > /tmp/tick 2>&1 &
sleep 1
check "grep -q '^double revoked .* # guard: third tick\$' $OQ/policies" \
	"the other guard revoked double"
check "dmesg | grep -q 'thread of the guard of policy double is killed'" \
	"the hog was killed"
wait
echo 20 > $P/thread_budget_ms

step "dmesg"; dmesg | grep -iE "oqueue|bpf|BUG|WARN" | tail -25
echo; echo "FAILS=$FAILS"
poweroff -f
