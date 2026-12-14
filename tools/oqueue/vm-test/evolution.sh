#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# The evolution-style experiment of Documentation/trace/oqueue-evolution.rst
# (tools/oqueue/evolution), with short windows: evo_workload reads the
# scratch disk while evolve.sh measures each candidate against a fresh
# baseline, with the guards installed once; evo_tiny is revoked by the
# workload's latency guard and evo_huge by ra_window's decision guard.
# Then a policy is replaced in place by one that warms up from it.
# Needs tools/oqueue/bpf (oqbpf) and tools/oqueue/evolution built against
# the kernel tree. Run via run.sh; EVO_WIN in APPEND (evo_win=N) sets the
# window length.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t debugfs none /sys/kernel/debug
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
WIN=8
for a in $(cat /proc/cmdline); do
	case $a in evo_win=*) WIN=${a#evo_win=} ;; esac
done
# The scratch disk reports no optimal I/O size, so its readahead would be
# 8 MiB; use Linux's usual 128 KiB, a 32-page max_pages.
echo 128 > /sys/block/vda/queue/read_ahead_kb

step "ZAPOS reachability verdicts of the replaceables the candidates use"
for f in oqueue_replaceable_ra_window oqueue_replaceable_get_next_ra_size \
	 oqueue_replaceable_folio_mark_accessed; do
	echo $f > /sys/kernel/debug/zapos/reach
	head -2 /sys/kernel/debug/zapos/reach
done

step "evolve.sh: baseline, candidate, revoke, for each candidate"
evolve.sh -w $WIN -o / -j /tmp/journal -l /tmp/evo /dev/vda \
	evo_double evo_half evo_adapt evo_tiny evo_huge
echo
cat /tmp/journal
step "raw logs: the workload's intervals and the guards' final variables"
cat /tmp/evo/workload.log
grep -v '^oqbpf: \(attached\|observer\)' /tmp/evo/guards.log
check "grep -q ' evo_double .* active 0 0 # *\$' /tmp/journal" "evo_double ran its window"
check "grep -q ' evo_adapt .* active 0 0 # *\$' /tmp/journal" "evo_adapt warmed up and committed"
check "grep -q ' evo_tiny .* revoked [0-9]* [0-9]* # guard: workload ' /tmp/journal" \
	"evo_tiny revoked by a guard of the policy name"
check "grep -q ' evo_huge .* revoked [1-9][0-9]* 1 # guard of ra_window rejected ' /tmp/journal" \
	"evo_huge revoked by ra_window's decision guard"
check "! grep -q '^policy evo ' $OQ/guards" "the guards went with evolve.sh"

step "the kernel's log of the experiment"
dmesg | grep -E 'oqueue: (policy|reset)|policy evo' | cut -c1-200 | tail -24
step "oqueuefs reset"
cat $OQ/reset
step "ra_window's metadata.yaml"
grep -E '^(replaceable|replacement|policy|guard|rejections|revocations|revoke_|kernel_rejects)' \
	$OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml

step "observe the decisions from userspace, while the workload runs"
evo_workload -p 2 -d 16 /dev/vda > /tmp/wl 2>&1 &
WL=$!
sleep 1
F=$OQ/fn/oqueue_replaceable_ra_window
oqcat -n 2 $F/exit/strong_observe
# A function OQueue keeps a weak history only while it is weakly observed,
# so a new reader waits (-f) for elements instead of looking back (-r).
oqcat -f -n 2 $F/entry/weak_observe
grep -E '^(name|history_len|strong_len|attached|strong_observable|revocations|producer):' \
	$F/entry/metadata.yaml
check "[ \$(oqcat -n 2 $F/exit/strong_observe | grep -c '\"ret\":') = 2 ]" \
	"strong_observe gives the decisions"

step "replace a policy in place: evo (evo_double) -> evo_b (evo_adapt, warming up)"
oqbpf -s 3 -t 4 /evo_double.bpf.o /evo_b_adapt.bpf.o > /tmp/swap 2>&1 &
S=$!
sleep 2; echo "-- at 2 s"; cat $OQ/policies
sleep 2; echo "-- at 4 s"; cat $OQ/policies
wait $S; cat /tmp/swap
check "grep -q 'switched evo_policy to adapt_policy' /tmp/swap" "link updated"
check "dmesg | grep -q 'policy evo_b committed'" "evo_b committed over evo"
wait $WL

echo
[ $FAILS = 0 ] && echo "ALL OK" || echo "$FAILS FAILED"
poweroff -f
