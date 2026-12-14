#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# ZAPOS reachability (<linux/zapos_reach.h>, Documentation/trace/oqueue.rst
# "ZAPOS tags"): the table linked into vmlinux answers debugfs zapos/reach
# queries, and the attach-time check refuses an eBPF replacement of a
# replaceable whose default writes a protected set directly
# (zapos_test_direct) or through the callee of a callee in another
# translation unit (zapos_test_indirect), logging the set and the call
# path, and lets one attach to a replaceable that writes no set
# (zapos_test_free) and to a replaceable of actions whose default writes the
# set but whose action the kernel applies (zapos_test_act). A program of any
# type (a replacement, a policy's guard, an observer) that calls a kfunc
# writing a protected set is refused, unless the kfunc is a trusted side
# action (KF_ZAPOS_TRUSTED). An unresolved indirect call fails closed: a
# replacement of zapos_test_unresolved, which calls through a function
# pointer, is refused, with the call's site; one of zapos_test_reviewed,
# whose identical call scripts/zapos/indirect.txt reviews, attaches. The
# order rule: a replacement of zapos_test_fifo_add, which writes the
# SEMANTICORDER cache zapos_test_fifo, is refused (a cache, but its order is
# its contents), and so is one of zapos_test_act_fifo, a replaceable of
# actions whose applier writes it, and an arg-rewriter of
# zapos_test_fifo_add or zapos_test_unresolved; arg-rewriters of
# zapos_test_direct (a protected FREE set) and zapos_test_sort (the DERIVED
# set zapos_test_sorted) attach, and the reset after the latter rebuilds and
# re-sorts zapos_test_sorted. The boot-time self-check finds no error. Needs
# CONFIG_ZAPOS_REACH=y, CONFIG_ZAPOS_TEST=y and
# tools/oqueue/bpf built (the zapos_reach<N>.bpf.o programs). Run via run.sh.
# One "ZAPOS_REACH ok|FAIL <check>" line per check, then "ZAPOS_REACH_DONE".
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t debugfs none /sys/kernel/debug
mount -t bpf none /sys/fs/bpf
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
Q=/sys/kernel/debug/zapos/reach
step() { echo; echo "=== $* ==="; }
PASS=0; FAIL=0
ok() { echo "ZAPOS_REACH ok $*"; PASS=$((PASS + 1)); }
bad() { echo "ZAPOS_REACH FAIL $*"; FAIL=$((FAIL + 1)); }
check() { name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
ask() { echo "$1" > $Q; cat $Q; }

step "table"
dmesg | grep 'reachability table'
check "table_linked" sh -c "dmesg | grep -q 'reachability table: [1-9][0-9]* functions'"
ask oqueue_replaceable_zapos_test_direct > /tmp/q; cat /tmp/q
check "query_direct" sh -c "grep -q '^oqueue_replaceable_zapos_test_direct protected' /tmp/q && grep -q 'zapos_test_prot(P)' /tmp/q"
ask oqueue_replaceable_zapos_test_indirect > /tmp/q; cat /tmp/q
check "query_indirect_witness" grep -q '^witness: zapos_test_prot: oqueue_replaceable_zapos_test_indirect -> zapos_test_middle -> zapos_test_store$' /tmp/q
ask oqueue_replaceable_zapos_test_free > /tmp/q; cat /tmp/q
check "query_free" sh -c "grep -q '^oqueue_replaceable_zapos_test_free allowed' /tmp/q && grep -q '^sets:\$' /tmp/q"
ask oqueue_replaceable_zapos_test_act > /tmp/q; cat /tmp/q
check "query_act" sh -c "grep -q '^oqueue_replaceable_zapos_test_act action' /tmp/q && grep -q 'zapos_test_prot(P)' /tmp/q"
ask zapos_test_no_such_function > /tmp/q; cat /tmp/q
check "query_unknown" grep -q '^zapos_test_no_such_function unknown$' /tmp/q
ask oqueue_replaceable_zapos_test_unresolved > /tmp/q; cat /tmp/q
check "query_unresolved" sh -c "grep -q '^oqueue_replaceable_zapos_test_unresolved protected indirect\$' /tmp/q && grep -q '^witness: unresolved_indirect: oqueue_replaceable_zapos_test_unresolved\$' /tmp/q && grep -q '^unresolved: kernel/zapos/test_replaceable.c:[0-9]*\$' /tmp/q"
ask oqueue_replaceable_zapos_test_reviewed > /tmp/q; cat /tmp/q
check "query_reviewed" sh -c "grep -q '^oqueue_replaceable_zapos_test_reviewed allowed\$' /tmp/q && grep -q '^sets:\$' /tmp/q"

step "eBPF replacements"
oqbpf -t 0 /zapos_reach0.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "direct_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused a replacement of zapos_test_direct: it reaches protected set zapos_test_prot: oqueue_replaceable_zapos_test_direct\$'"
oqbpf -t 0 /zapos_reach1.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "indirect_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused a replacement of zapos_test_indirect: it reaches protected set zapos_test_prot: oqueue_replaceable_zapos_test_indirect -> zapos_test_middle -> zapos_test_store'"
oqbpf -t 0 /zapos_reach2.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "free_attached rc=$rc" [ "$rc" = 0 ]
oqbpf -t 0 /zapos_reach3.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "act_attached rc=$rc" [ "$rc" = 0 ]
oqbpf -t 0 /zapos_reach10.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "unresolved_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused a replacement of zapos_test_unresolved: it reaches an unresolved indirect call at kernel/zapos/test_replaceable.c:[0-9]* (review it in scripts/zapos/indirect.txt): oqueue_replaceable_zapos_test_unresolved\$'"
oqbpf -t 0 /zapos_reach11.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "reviewed_attached rc=$rc" [ "$rc" = 0 ]
dmesg | grep 'zapos:' | tail -6

step "kfuncs that write a protected set"
K='calls kfunc bpf_zapos_test_store, which writes protected set zapos_test_prot and is no trusted side action'
oqbpf -t 0 /zapos_reach5.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "kfunc_replacement_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused BPF program zapos_store: it $K'"
oqbpf -t 0 /zapos_reach6.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "trusted_kfunc_attached rc=$rc" [ "$rc" = 0 ]
oqbpf -t 0 /zapos_reach7.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "kfunc_guard_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused BPF program zapos_tick: it $K'"
oqbpf -t 0 /zapos_reach8.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "kfunc_observer_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused BPF program zapos_obs: it $K'"
oqbpf -t 0 /zapos_reach9.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "default_in_guard_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused BPF program zapos_chk: it calls kfunc oqueue_replaceable_zapos_test_direct, which writes protected set zapos_test_prot'"
# A shipped policy's side action that writes a protected set is trusted:
# s3fifo's lru_add calls bpf_oqueue_folio_test_clear_referenced().
oqbpf -t 1 /s3fifo.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "trusted_side_action_attached rc=$rc" [ "$rc" = 0 ]
dmesg | grep 'refused BPF program' | tail -4

step "the order rule"
RS=$OQ/reset
rsf() { sed -n "s/^$1: //p" $RS; }
# Wait (up to 30 s) until the reset covers every request so far.
rwait() {
	req=$(rsf requests); i=0
	while [ "$(rsf covered)" -lt "$req" ] && [ $i -lt 300 ]; do
		usleep 100000; i=$((i + 1))
	done
	[ "$(rsf covered)" -ge "$req" ]
}
S='SEMANTICORDER set zapos_test_fifo (cache)'
ask oqueue_replaceable_zapos_test_fifo_add > /tmp/q; cat /tmp/q
check "query_semanticorder" sh -c "grep -q '^oqueue_replaceable_zapos_test_fifo_add protected\$' /tmp/q && grep -q 'zapos_test_fifo(C,S)' /tmp/q && grep -q '^rewrite zapos_test_fifo_add: refused: $S: oqueue_replaceable_zapos_test_fifo_add -> zapos_test_push\$' /tmp/q"
ask zapos_test_act_fifo > /tmp/q; cat /tmp/q
check "query_action_order" grep -q "^action zapos_test_act_fifo: refused: $S: oqueue_replaceable_zapos_test_act_fifo -> oqueue_apply_zapos_test_act_fifo -> zapos_test_push\$" /tmp/q
ask oqueue_replaceable_zapos_test_sort > /tmp/q; cat /tmp/q
check "query_derived" sh -c "grep -q '^oqueue_replaceable_zapos_test_sort allowed\$' /tmp/q && grep -q 'zapos_test_sorted(R,D)' /tmp/q && grep -q '^rewrite zapos_test_sort: allowed\$' /tmp/q"
oqbpf -t 0 /zapos_reach12.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "semanticorder_replacement_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused a replacement of zapos_test_fifo_add: it reaches $S: oqueue_replaceable_zapos_test_fifo_add -> zapos_test_push\$'"
oqbpf -t 0 /zapos_reach13.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "semanticorder_action_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused a replacement of zapos_test_act_fifo: its action reaches $S: oqueue_replaceable_zapos_test_act_fifo -> oqueue_apply_zapos_test_act_fifo -> zapos_test_push\$'"
oqbpf -t 0 /zapos_reach14.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "semanticorder_arg_rewriter_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused an arg-rewriter of zapos_test_fifo_add: it reaches $S: oqueue_replaceable_zapos_test_fifo_add -> zapos_test_push\$'"
oqbpf -t 0 /zapos_reach15.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "protected_free_arg_rewriter_attached rc=$rc" [ "$rc" = 0 ]
rwait
oqbpf -t 0 /zapos_reach16.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "derived_arg_rewriter_attached rc=$rc" [ "$rc" = 0 ]
rwait; sed -n '/^last:/p; /^recovered:/,$p' $RS
check "derived_resorted" sh -c "sed -n '/^recovered:/,\$p' $RS | grep -q '^  zapos_test_sorted reconstructible rebuild+resort ' && grep -q '^resort zapos_test_sorted .* calls=[1-9]' /sys/kernel/debug/zapos/registry"
oqbpf -t 0 /zapos_reach17.bpf.o > /tmp/out 2>&1; rc=$?; cat /tmp/out
check "unresolved_arg_rewriter_refused rc=$rc" sh -c "[ $rc != 0 ] && dmesg | grep -q 'refused an arg-rewriter of zapos_test_unresolved: it reaches an unresolved indirect call at kernel/zapos/test_replaceable.c:[0-9]* (review it in scripts/zapos/indirect.txt): oqueue_replaceable_zapos_test_unresolved\$'"
cat /sys/kernel/debug/zapos/check
check "self_check_clean" grep -q '^sets=[0-9]* tags=[0-9]* errors=0$' /sys/kernel/debug/zapos/check

step "dmesg"
check "no_kernel_reports" sh -c "! dmesg | grep -q -E 'BUG:|WARNING:|Call Trace'"
echo "ZAPOS_REACH_DONE pass=$PASS fail=$FAIL"
poweroff -f
