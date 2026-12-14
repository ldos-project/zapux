#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# BPF replacements and observers (tools/oqueue/bpf): replace ra_window and
# get_init_ra_size, observe sched_wakeup and ra_window's exits, replace a
# replacement through its link, and refuse a replacement that calls another
# replaceable's default, and one of folio_mark_accessed, which the ZAPOS
# reachability rule refuses (policies observe it instead). Run via run.sh
# after make -C tools/oqueue/bpf.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" /tmp/out | tail -1; }
reads() {
	for i in 1 2 3 4 5 6; do
		echo 3 > /proc/sys/vm/drop_caches
		dd if=/dev/vda of=/dev/null bs=4k count=2048 2>/dev/null
		sleep 0.3
	done
}

step "replace and observe"
oqbpf -t 5 /observe.bpf.o > /tmp/obs 2>&1 &
oqbpf -t 3 /ra_double.bpf.o > /tmp/out 2>&1 &
sleep 0.5
grep -E '^(ra_window|get_init_ra_size) ' $OQ/replaceables
grep replacement: $OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml
reads
wait; cat /tmp/out
check '[ "$(var ra_calls)" -gt 0 ]' "ra_window replaced"
check '[ "$(var ra_last_ra_size)" -gt 0 ]' "replacement read ractl->ra->size"
check '[ "$(var init_calls)" -gt 0 ] && [ "$(var init_sum)" -gt 0 ]' \
	"get_init_ra_size fell through to its default"
check "grep -q '^ra_window -\$' $OQ/replaceables" "detached"
cat /tmp/obs; mv /tmp/obs /tmp/out
check '[ "$(var wakeups)" -gt 0 ]' "sched_wakeup observed"
check '[ "$(var ra_exits)" -gt 0 ] && [ "$(var ra_ret_sum)" -gt 0 ]' \
	"ra_window exits observed"

step "replace a replacement"
(sleep 0.5; reads) &
oqbpf -s 2 -t 2 /ra_double.bpf.o /ra_half.bpf.o > /tmp/out 2>&1
wait; cat /tmp/out
check 'grep -q "switched ra_double_ops to ra_half_ops" /tmp/out' "link updated"
check '[ "$(sed -n "s/.*ra_double.bpf.o: ra_calls=//p" /tmp/out)" -gt 0 ]' \
	"old replacement ran"
check '[ "$(sed -n "s/.*ra_half.bpf.o: ra_calls=//p" /tmp/out)" -gt 0 ]' \
	"new replacement ran"
check "grep -q '^ra_window -\$' $OQ/replaceables" "detached"

step "another replaceable's default"
check '! oqbpf -t 0 /bad_kfunc.bpf.o > /tmp/out 2>&1' "refused"
grep -m3 -iE "calling kernel function|not allowed|oqueue_replaceable" /tmp/out

step "a module's replaceable and OQueue"
insmod /oqueue_sample.ko period_ms=20
oqbpf -t 2 /sample.bpf.o > /tmp/out 2>&1 &
sleep 1
grep '^sample_period ' $OQ/replaceables
check '! rmmod oqueue_sample 2>/dev/null' "module pinned while replaced"
wait; cat /tmp/out
check '[ "$(var period_calls)" -gt 0 ] && [ "$(var period_last)" = 40 ]' \
	"sample_period fell through to the module's default"
check '[ "$(var ticks)" -gt 0 ] && [ "$(var tick_size)" = 32 ]' \
	"samples.oqueue.ticks observed through elem()"
# The struct_ops maps, which hold the module's BTF, are freed after an RCU
# grace period or two.
unload() { for i in $(seq 50); do rmmod oqueue_sample 2>/dev/null && return; sleep 0.1; done; false; }
check unload "module unloads after detaching"
insmod /oqueue_sample.ko period_ms=20
check 'oqbpf -t 1 /sample.bpf.o > /tmp/out 2>&1' "reloaded module replaced again"
check unload "module unloads again"

step "a policy"
oqbpf -t 3 /policy_double.bpf.o > /tmp/out 2>&1 &
sleep 0.5
cat $OQ/policies
check "grep -q '^double active ra_window,get_init_ra_size$' $OQ/policies" "policy active"
grep -E 'replacement|policy' $OQ/fn/oqueue_replaceable_get_init_ra_size/exit/metadata.yaml
reads; wait; cat /tmp/out
check '[ "$(var ra_calls)" -gt 0 ] && [ "$(var init_calls)" -gt 0 ]' \
	"both replacements ran"
check "! grep -q double $OQ/policies" "policy gone with its maps"
check "grep -q '^get_init_ra_size -$' $OQ/replaceables" "detached"

step "a policy is attached whole or not at all"
oqbpf -t 3 /ra_half.bpf.o > /tmp/half 2>&1 &
sleep 0.5
check '! oqbpf -t 0 /policy_double.bpf.o > /tmp/out 2>&1' "refused while ra_window is taken"
grep -m1 attach /tmp/out
check "grep -q '^get_init_ra_size -$' $OQ/replaceables" "no member attached"
wait

step "replace a policy, atomically"
# Readers in parallel while the policies are replaced, five times: once a
# task has run half's replacement of either shared replaceable, it must not
# run double's (swapcheck.bpf.h).
readers() {
	for r in 1 2 3; do
		(end=$(($(date +%s) + 3))
		 while [ $(date +%s) -lt $end ]; do
			dd if=/dev/vda of=/dev/null bs=4k skip=$((r * 4000)) count=3000 2>/dev/null
			echo 1 > /proc/sys/vm/drop_caches
		done) &
	done
	wait
}
for n in 1 2 3 4 5; do
	rm -f /sys/fs/bpf/swap_seen_new
	(sleep 0.3; readers) &
	oqbpf -s 1 -t 1 /policy_double.bpf.o /policy_half.bpf.o > /tmp/out 2>&1
	wait
	echo "run $n: $(grep -E 'switched|calls=|after_new=' /tmp/out | tr '\n' ' ')"
	check 'grep -q "switched double_policy to half_policy" /tmp/out' "policy link updated"
	check '[ "$(sed -n "s/.*policy_double.bpf.o: ra_calls=//p" /tmp/out)" -gt 0 ] &&
	       [ "$(sed -n "s/.*policy_half.bpf.o: ra_calls=//p" /tmp/out)" -gt 0 ]' \
		"both policies ran"
	check '[ "$(sed -n "s/.*after_new=//p" /tmp/out)" = 0 ]' \
		"no task ran double after half"
done
rm -f /sys/fs/bpf/swap_seen_new
dmesg | grep -E "policy (half|double)" | tail -3
check "dmesg | grep -q 'policy half replaces double'" "replaced"
check "grep -q '^ra_window -$' $OQ/replaceables &&
       grep -q '^get_init_ra_size -$' $OQ/replaceables &&
       grep -q '^get_next_ra_size -$' $OQ/replaceables" "all detached"

step "a policy warms up over the defaults, proposes, and the kernel commits"
# whalf warms up: its replacements are not called, its observers see the
# defaults' decisions, and after 100 of ra_window's it proposes; the kernel
# waits for the CPUs and commits.
oqbpf -t 5 /warmup_half.bpf.o > /tmp/out 2>&1 &
sleep 0.5
cat $OQ/policies
check "grep -q '^whalf warmup ra_window,get_init_ra_size,get_next_ra_size # from defaults$' $OQ/policies" \
	"policy warming up"
check "grep -q '^ra_window -$' $OQ/replaceables" "warming up replaces nothing"
(readers)	# whose wait would wait for oqbpf too
cat $OQ/policies
check "grep -q '^whalf active ' $OQ/policies" "policy active after the commit"
check "grep -q '^ra_window bpf' $OQ/replaceables" "replacement attached"
wait; cat /tmp/out
check '[ "$(var ra_heard)" -ge 100 ] && [ "$(var init_heard)" -gt 0 ]' \
	"observers saw the defaults' decisions"
check '[ "$(var proposed)" -ge 1 ] && [ "$(var propose_errs)" = 0 ]' "proposed"
check '[ "$(var ra_calls)" -gt 0 ]' "replacement ran after"
check "dmesg | grep -q 'policy whalf committed' &&
       dmesg | grep -q 'policy whalf replaces the defaults'" "committed, replacing the defaults"
check "grep -q '^ra_window -$' $OQ/replaceables" "detached"

step "a policy warms up over another, then cuts over, atomically"
# double decides while whalf warms up; then whalf cuts over. Once a task
# has run whalf's replacements, it must not run double's.
for n in 1 2 3; do
	rm -f /sys/fs/bpf/swap_seen_new
	(sleep 0.3; readers) &
	oqbpf -s 1 -t 2 /policy_double.bpf.o /warmup_half.bpf.o > /tmp/out 2>&1
	wait
	echo "run $n: $(grep -E 'switched|calls=|heard=|proposed=|after_new=' /tmp/out | tr '\n' ' ')"
	check 'grep -q "switched double_policy to whalf_policy" /tmp/out' "policy link updated"
	check '[ "$(var proposed)" -ge 1 ] && [ "$(var ra_calls)" -gt 0 ]' "committed, and replaced"
	check '[ "$(sed -n "s/.*policy_double.bpf.o: after_new=//p" /tmp/out)" = 0 ]' \
		"no task ran double after whalf"
done
rm -f /sys/fs/bpf/swap_seen_new
dmesg | grep -E "policy (whalf|double)" | tail -3
check "dmesg | grep -q 'policy whalf warms up to take over from double' &&
       dmesg | grep -q 'policy whalf replaces double'" "warmed up, then replaced"
check "grep -q '^ra_window -$' $OQ/replaceables &&
       grep -q '^get_next_ra_size -$' $OQ/replaceables" "all detached"

step "detaching a warming policy detaches both"
# Without reads, whalf sees too little to propose.
oqbpf -s 0 -t 2 /policy_double.bpf.o /warmup_half.bpf.o > /tmp/out 2>&1 &
sleep 1
cat $OQ/policies
check "grep -q '^double active ' $OQ/policies &&
       grep -q '^whalf warmup .* # from double$' $OQ/policies" "double decides, whalf warms up"
check "grep -q '^get_next_ra_size -$' $OQ/replaceables" "whalf's own replaceable still the default's"
wait
check '[ "$(var proposed)" = 0 ]' "never proposed"
check "! grep -qE 'double|whalf' $OQ/policies" "both gone with the link"
check "grep -q '^ra_window -$' $OQ/replaceables" "detached"

step "a guard passes a replacement"
oqbpf -t 9 /guard.bpf.o > /tmp/guard 2>&1 &
sleep 0.5
oqbpf -t 4 /ra_half.bpf.o > /tmp/out 2>&1 & HALF=$!
sleep 0.3; reads
check "grep -q '^ra_window bpf' $OQ/replaceables" "still replaced"
grep -E 'guard|rejections' $OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml
wait $HALF

step "a guard revokes a policy"
oqbpf -t 3 /policy_double.bpf.o > /tmp/out 2>&1 &
sleep 0.3; reads
cat $OQ/policies
check "grep -q '^double revoked ra_window,get_init_ra_size # guard of ra_window rejected' $OQ/policies" \
	"policy revoked"
check "grep -q '^get_init_ra_size -$' $OQ/replaceables" "whole policy detached"
check "[ \$(sed -n 's/^rejections: //p' $OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml) -gt 0 ]" \
	"rejection counted"
wait; cat /tmp/guard
mv /tmp/guard /tmp/out
check '[ "$(var checked)" -gt 0 ] && [ "$(var rejected)" -gt 0 ]' "guard checked and rejected"
check "! grep -q double $OQ/policies" "revoked policy gone with its maps"
check "grep -q '^guards: \[\]$' $OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml" \
	"guard detached"

step "revoking the policy warmed up over stops the warmup"
oqbpf -t 5 /guard.bpf.o > /tmp/guard 2>&1 &
sleep 0.5
oqbpf -s 0 -t 3 /policy_double.bpf.o /warmup_half.bpf.o > /tmp/out 2>&1 &
sleep 0.5; reads
cat $OQ/policies
check "grep -q '^double revoked ' $OQ/policies &&
       grep -q '^whalf revoked .* # warmed up to take over from double, which was revoked$' $OQ/policies" \
	"both stopped"
check "grep -q '^ra_window -$' $OQ/replaceables &&
       grep -q '^get_next_ra_size -$' $OQ/replaceables" "all back to the defaults"
wait; rm -f /tmp/guard
check '[ "$(var proposed)" = 0 ]' "never proposed"

step "replaceables of actions and side actions"
grep -E "^actions:" $OQ/fn/oqueue_replaceable_lruvec_add_folio/exit/metadata.yaml
check 'grep -q "^actions: 5" $OQ/fn/oqueue_replaceable_lruvec_add_folio/exit/metadata.yaml' \
	"lruvec_add_folio has 5 actions"
oqbpf -t 3 /bad_act0.bpf.o > /tmp/out 2>&1 & B=$!
sleep 0.5; reads
wait $B; r=$?; cat /tmp/out
check '[ $r = 0 ] && [ "$(var calls)" -gt 0 ]' "a replacement that returns an action loads and runs"
for n in 1 2 3 4; do
	check "! oqbpf -t 0 /bad_act$n.bpf.o > /tmp/out 2>&1" "bad_act$n refused"
	grep -m2 -iE "at program exit|calling kernel function|not allowed|invalid kernel function" /tmp/out
done

step "folio_mark_accessed: a replacement is refused, an observer attaches"
dmesg -c > /dev/null
check '! oqbpf -t 0 /zapos_reach4.bpf.o > /tmp/out 2>&1' "replacement of folio_mark_accessed refused"
dmesg | grep 'refused a replacement of folio_mark_accessed'
check "dmesg | grep -q 'refused a replacement of folio_mark_accessed: it reaches protected set mm_cpu_fbatches: oqueue_replaceable_folio_mark_accessed'" \
	"refused for writing the per-CPU folio batches"
check "grep -q '^folio_mark_accessed -$' $OQ/replaceables" "its default still runs"
oqbpf -t 3 /lru_junk.bpf.o > /tmp/out 2>&1 & B=$!
sleep 0.5; reads
check "grep -q '^attached: [1-9]' $OQ/fn/oqueue_replaceable_folio_mark_accessed/entry/metadata.yaml" \
	"a policy's observer of its entry attaches"
wait $B; cat /tmp/out | grep -v '^libbpf'
check '[ "$(var nr_seen)" -gt 0 ]' "the observer saw accesses"

step "a policy's detach protocol: pending, then acknowledged"
pstate() { sed -n 's/^detach \([a-z]*\) .*/\1/p' $OQ/policies; }
await_active() {
	for i in $(seq 50); do [ "$(pstate)" = active ] && break; sleep 0.1; done
}
oqbpf -t 600 /detach_pend.bpf.o > /tmp/out 2>&1 & B=$!
await_active; cat $OQ/policies
# Its replacement must see a few calls within the 100 ms it has.
(readers) & R=$!
sleep 0.3
echo "detach detach" > $OQ/policies; echo "write: $?"
cat $OQ/policies
check '[ "$(pstate)" = inactive ]' "inactive once acknowledged, not revoked"
check "grep -q '^ra_window -\$' $OQ/replaceables" "replacement detached"
wait $R; kill $B; wait $B; cat /tmp/out | grep -v '^libbpf'
check '[ "$(var nr_request)" = 1 ] && [ "$(var nr_forced)" = 0 ]' \
	"detach() asked once, never forced"
check '[ "$(var drain_calls)" -ge 5 ] && [ "$(var done_calls)" -ge 1 ]' \
	"decided while draining, then acknowledged"

# The transition counters in oqueuefs's "reset" (transition_<name>), and
# the time in ms (to 10 ms) from /proc/uptime.
trs() { sed -n "s/^transition_$1: //p" $OQ/reset; }
now_ms() { read u _ < /proc/uptime; echo $(( ${u%.*} * 1000 + (1${u#*.} - 100) * 10 )); }

step "a detach never acknowledged is revoked after 100 ms"
oqbpf -t 600 /detach_hang.bpf.o > /tmp/out 2>&1 & B=$!
await_active
DT=$(trs detach_timeouts)
T0=$(now_ms)
echo "detach detach" > $OQ/policies
T1=$(now_ms)
cat $OQ/policies
echo "write: $((T1 - T0)) ms; last_detach_us=$(trs last_detach_us)"
check '[ "$(trs last_detach_us)" -ge 90000 ] && [ "$(trs last_detach_us)" -lt 150000 ]' \
	"the kernel waited 100 ms for it, no more"
check '[ $((T1 - T0)) -lt 300 ]' "the write returned within 100 ms and some slack"
check '[ "$(trs detach_timeouts)" = $((DT + 1)) ]' "counted as a detach timeout"
check "grep -q '^detach revoked ra_window # did not acknowledge detach within 100 ms\$' $OQ/policies" \
	"revoked"
check "grep -q '^ra_window -\$' $OQ/replaceables" "replacement detached"
kill $B; wait $B; cat /tmp/out | grep -v '^libbpf'
check '[ "$(var nr_request)" = 1 ] && [ "$(var nr_forced)" = 1 ]' \
	"detach() asked, then told it was forced"

step "a detach that finishes at once"
oqbpf -t 600 /detach_now.bpf.o > /tmp/out 2>&1 & B=$!
await_active
echo "detach detach" > $OQ/policies
cat $OQ/policies
check '[ "$(pstate)" = inactive ]' "inactive at once"
kill $B; wait $B
check '[ "$(var nr_request)" = 1 ] && [ "$(var nr_forced)" = 0 ]' \
	"detach() asked once, never forced"

step "oqbpf runs the detach protocol before destroying its links"
oqbpf -t 600 /detach_pend.bpf.o > /tmp/out 2>&1 & B=$!
await_active
(readers) & R=$!
sleep 0.3; kill $B; wait $B; wait $R; cat /tmp/out | grep -v '^libbpf'
check "grep -q '^oqbpf: policy detach inactive\$' /tmp/out" "oqbpf waited for it"
check '[ "$(var nr_request)" = 1 ] && [ "$(var nr_forced)" = 0 ] &&
       [ "$(var done_calls)" -ge 1 ]' "detached by its own protocol"

step "destroying the links forces the detach"
oqbpf -n -t 600 /detach_pend.bpf.o > /tmp/out 2>&1 & B=$!
await_active
kill $B; wait $B
check '[ "$(var nr_request)" = 0 ] && [ "$(var nr_forced)" = 1 ]' \
	"not asked; told it was forced"
check "! grep -q '^detach ' $OQ/policies" "policy gone with its maps"

# The module policies tr_old and tr_new of ra_window (oqueue_transition.ko):
# tr_new warms up over tr_old, then proposes from process context, and the
# commit decides at once. tr_old's replacement can hold a call (hold=1)
# across the commit.
TP=/sys/module/oqueue_transition/parameters
tp() { cat $TP/$1; }
tstate() { sed -n "s/^$1 \([a-z]*\) .*/\1/p" $OQ/policies; }
# Load it with tr_old's detach protocol $1 (0 none, 1 acknowledges, 2
# never does) and warm tr_new up; with $2 = hold, keep a reader's call in
# tr_old's replacement.
tr_setup() {
	insmod /oqueue_transition.ko old_detach=$1
	echo warmup > $TP/action
	check '[ "$(tp result)" = 0 ] && [ "$(tstate tr_new)" = warmup ]' \
		"tr_new warms up over tr_old"
	[ "$2" = hold ] || return 0
	echo 1 > $TP/hold
	echo 3 > /proc/sys/vm/drop_caches
	dd if=/dev/vda of=/dev/null bs=4k count=256 2>/dev/null & D=$!
	for i in $(seq 50); do [ "$(tp inside)" -ge 1 ] && break; sleep 0.1; done
	check '[ "$(tp inside)" -ge 1 ]' "a call held in tr_old's replacement"
}
# Commit. With a held call, the commit decides, then waits for the call,
# which is let go after 0.5 s, before it returns.
tr_commit() {
	CT=$(trs commit_timeouts)
	echo commit > $TP/action & W=$!
	if [ "$1" = hold ]; then sleep 0.5; echo 0 > $TP/hold; wait $D; fi
	wait $W
	cat $OQ/policies
	echo "result=$(tp result) last_commit_us=$(trs last_commit_us)"
}
in_budget() { [ "$(trs last_commit_us)" -ge 90000 ] && [ "$(trs last_commit_us)" -lt 150000 ]; }

step "a commit with nothing to wait for decides at once"
tr_setup 1
tr_commit
check '[ "$(tp result)" = 0 ] && [ "$(tstate tr_new)" = active ] &&
       [ "$(tstate tr_old)" = inactive ]' "committed; tr_old acknowledged"
check '[ "$(trs last_commit_us)" -lt 100000 ]' "within the budget"
rmmod oqueue_transition

step "a commit whose CPUs are not ready within 100 ms aborts"
tr_setup 0 hold
tr_commit hold
check '[ "$(tp result)" = 2 ]' "OQUEUE_ABORT_EPOCH"
check "grep -q '^tr_new aborted ra_window # commit aborted: CPUs not ready within 100 ms\$' $OQ/policies" \
	"tr_new aborted, with the reason"
check '[ "$(tstate tr_old)" = active ]' "tr_old goes on deciding"
check in_budget "decided 100 ms after the commit began"
check '[ "$(trs commit_timeouts)" = $((CT + 1)) ]' "counted as a commit timeout"
rmmod oqueue_transition

step "a held call and a detach never acknowledged share the one 100 ms"
tr_setup 2 hold
tr_commit hold
check '[ "$(tp result)" = 2 ] && [ "$(tstate tr_new)" = aborted ]' "aborted"
check "grep -q '^tr_old revoked ra_window # did not acknowledge detach within 100 ms\$' $OQ/policies" \
	"tr_old revoked"
check in_budget "decided 100 ms after the commit began, not 200"
check '[ "$(tp requests)" = 1 ] && [ "$(tp forced)" = 1 ]' \
	"tr_old asked, then told it was forced"
rmmod oqueue_transition

step "a detach never acknowledged in a commit: revoked, and the commit goes on"
tr_setup 2
tr_commit
check '[ "$(tp result)" = 0 ] && [ "$(tstate tr_new)" = active ]' "committed"
check '[ "$(tstate tr_old)" = revoked ]' "tr_old revoked"
check in_budget "decided 100 ms after the commit began"
rmmod oqueue_transition

step "only replace() programs say a detach is done"
check '! oqbpf -t 0 /bad_detach.bpf.o > /tmp/out 2>&1' \
	"an observer calling bpf_oqueue_detach_done() is refused"
grep -m1 -E "bpf_oqueue_detach_done|not allowed|-EACCES" /tmp/out

step "dmesg"; dmesg | grep -iE "oqueue|bpf|BUG|WARN" | tail -20
echo; echo "FAILS=$FAILS"
poweroff -f
