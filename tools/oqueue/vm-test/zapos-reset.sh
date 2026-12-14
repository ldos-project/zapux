#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# The forced reset (CONFIG_OQUEUE_FORCED_RESET, kernel/oqueue/reset.c)
# against misbehaving policies. Each case throws a policy out the way the
# kernel or the operator really does (a guard, "detach", a link destroyed,
# a module unloaded) and never calls the rebuild hook; it waits for
# oqueuefs "reset" to cover the throw-out and asserts that the reset ran
# (its reason and steps), that userspace-visible state did not change (a
# process's memory checked continuously, scheduling attributes, affinity,
# descriptors, file contents), and that the kernel then runs its defaults
# (no replacement left on any replaceable).
#
# Needs CONFIG_OQUEUE_FORCED_RESET=y, CONFIG_ZAPOS_TEST=y, CONFIG_SAMPLE_ZAPOS=m,
# CONFIG_SAMPLE_OQUEUE=m (oqueue_lru_identity), the BPF objects of
# tools/oqueue/bpf, a 4 GiB guest with 4 CPUs. Run via run.sh.
# One "RESET ok|FAIL <case> ..." line per check, then "RESET_DONE".
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t debugfs none /sys/kernel/debug
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
RS=$OQ/reset
PT=/sys/module/zapos_test/parameters; LP=/sys/kernel/livepatch
IP=/sys/module/oqueue_lru_identity/parameters
# Warnings and worse on the console as they happen.
echo 5 > /proc/sys/kernel/printk
echo 60 > /proc/sys/kernel/hung_task_timeout_secs 2>/dev/null
PASS=0; FAIL=0
# Every step and check marks progress; a watchdog dumps the state (the
# reset, the policies, every task's state and kernel stack, sysrq w and t)
# and powers off if none is made for WATCHDOG_S seconds.
progress() { date +%s > /tmp/progress; }
progress
(
	while sleep 10; do
		[ $(( $(date +%s) - $(cat /tmp/progress) )) -lt ${WATCHDOG_S:-240} ] && continue
		echo "RESET FAIL watchdog: no progress for ${WATCHDOG_S:-240} s"
		cat $RS; cat $OQ/policies; ps
		for s in /proc/[0-9]*/stack; do
			p=${s%/stack}
			echo "--- ${p#/proc/} $(cat $p/comm 2>/dev/null) $(sed -n 's/^State:\t*//p' $p/status 2>/dev/null)"
			cat $s 2>/dev/null
		done
		echo w > /proc/sysrq-trigger; sleep 2; echo t > /proc/sysrq-trigger; sleep 5
		dmesg | tail -400
		echo "RESET_DONE watchdog"
		poweroff -f
	done
) & WATCHDOG=$!
step() { progress; echo; echo "=== $* ==="; }
ok() { progress; echo "RESET ok $*"; PASS=$((PASS + 1)); }
bad() { progress; echo "RESET FAIL $*"; FAIL=$((FAIL + 1)); }
check() { name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
field() { echo "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
rsf() { sed -n "s/^$1: //p" $RS; }
pstate() { grep "^$1 " $OQ/policies | head -1; }
polhas() { pstate $1 | grep -qE "$2"; }
dmesgrep() { dmesg | grep -qE "$1"; }
# A counter the policy printed, 0 if it printed none (it did not load).
var() { v=$(sed -n "s/.*: $1=//p" $2 | tail -1); echo "${v:-0}"; }
msleep() { usleep $(($1 * 1000)); }

# Wait (up to 30 s) until the reset covers every request so far; LAST is
# its last line. Returns 1 on a timeout.
LAST=
rwait() {
	req=$(rsf requests); i=0
	while [ "$(rsf covered)" -lt "$req" ] && [ $i -lt 3000 ]; do
		msleep 10; i=$((i + 1))
	done
	LAST=$(rsf last)
	[ "$(rsf covered)" -ge "$req" ]
}
# Wait (a few seconds at most) until the reset is running; ST is its state
# then. Polls with shell builtins only, not to miss a short run.
waitrun() {
	i=0; ST=
	while [ $i -lt 20000 ]; do
		while read -r k v; do [ "$k" = state: ] && break; done < $RS
		ST=$v; [ "$ST" = running ] && return 0
		i=$((i + 1))
	done
	return 1
}
# Requests and runs now, to compare with after a case.
mark() { REQ0=$(rsf requests); RUN0=$(rsf runs); CO0=$(rsf coalesced); }
# Wait until policy $1's line matches $2 (up to $3 tenths of a second).
waitpol() {
	i=0
	while ! pstate $1 | grep -qE "$2" && [ $i -lt ${3:-50} ]; do
		msleep 100; i=$((i + 1))
	done
	pstate $1 | grep -qE "$2"
}
# Every replaceable is back to its default.
defaults() { ! grep -v ' -$' $OQ/replaceables | grep -q .; }
# A throw-out's reset ran for a reason matching $2, and the kernel runs
# its defaults again.
resetok() {
	c=$1; why=$2
	rwait || { bad "$c reset_timeout $(tr '\n' ' ' < $RS)"; return; }
	echo "$c: $LAST"
	check "$c reset_ran why=$(field why "$LAST") requests=$(($(rsf requests) - REQ0)) runs=$(($(rsf runs) - RUN0))" \
		sh -c "[ $(rsf runs) -gt $RUN0 ] && echo '$(field why "$LAST")' | grep -qxE '$why'"
	check "$c defaults" defaults
}

# ---- Userspace-visible state ----
# A process whose memory is checked continuously; tasks with a real-time
# policy, a nice value, a narrow affinity; files and descriptors.
dd if=/dev/urandom of=/tmp/data bs=1M count=16 2>/dev/null
SUM0=$(md5sum < /tmp/data)
zapos-slice hold 256 > /tmp/hold.out & HOLD=$!
(exec 7< /tmp/data; while :; do sleep 1; done) & FDP=$!
zapos-slice sleeper 1 10 0 & RT=$!
zapos-slice sleeper 0 0 7 & NI=$!
taskset 0x2 zapos-slice sleeper 0 0 0 & AF=$!
sleep 1
snap() {
	for p in $HOLD $FDP $RT $NI $AF; do
		s=$(cut -d' ' -f18,19,41 /proc/$p/stat 2>/dev/null)
		echo "$p stat=($s) cpus=$(sed -n 's/^Cpus_allowed_list:\t*//p' /proc/$p/status) slice=$(field runtime "$(zapos-slice attr $p 2>/dev/null)") fds=$(ls -l /proc/$p/fd 2>/dev/null | awk '{print $9 $10 $11}' | tr '\n' ',')"
	done
	echo "data=$(md5sum < /tmp/data)"
}
snap > /tmp/snap0; cat /tmp/snap0
same() { snap > /tmp/snap1; cmp -s /tmp/snap0 /tmp/snap1 || { diff /tmp/snap0 /tmp/snap1; return 1; }; kill -0 $HOLD; }
# The page cache the LRU steps walk: files on ext4 on the scratch disk
# (reads of the raw block device leave nothing in this guest's page
# cache), read through; "cold" is read only to make a readahead decision
# on pages not cached.
mkdir -p /mnt/d; mke2fs -q -b 4096 /dev/vda && mount -t ext4 /dev/vda /mnt/d || bad "ext4 scratch"
dd if=/dev/zero of=/mnt/d/big bs=1M count=768 2>/dev/null
dd if=/dev/zero of=/mnt/d/cold bs=1M count=64 2>/dev/null; sync
cache() { cat /mnt/d/big > /dev/null; }
reads() { for i in 1 2 3; do echo 3 > /proc/sys/vm/drop_caches; dd if=/mnt/d/big of=/dev/null bs=64k count=2048 2>/dev/null; done; }
cache
grep -E '^(Active|Inactive)\(file\)' /proc/meminfo | tr -s ' ' | tr '\n' ' '; echo

oqbpf -t 100000 /chaos_guard.bpf.o > /tmp/guard.out 2>&1 & GUARD=$!
sleep 1
grep -q '^  - {kind: decision, ' $OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml || bad "guards attached"
cat $RS

step "(i) a guard refuses an out-of-range value"
mark
oqbpf -t 60 /chaos_ra_huge.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol ch_ra_huge ' active' 50
reads
waitpol ch_ra_huge ' revoked' 50
pstate ch_ra_huge
check "i revoked" polhas ch_ra_huge ' revoked .*# guard of ra_window rejected'
resetok i guard
check "i lru_rebuilt folios=$(field lru_folios "$LAST")" [ "$(field lru "$LAST")" = rebuilt -a "$(field lru_folios "$LAST")" -gt 1000 ]
check "i timing trig_to_quiesced_us=$(field trigger_to_quiesced_us "$LAST") total_us=$(field total_us "$LAST")" [ -n "$(field total_us "$LAST")" ]
kill $BG; wait $BG
check "i userspace_same" same

step "(ii) a REMOVE_ANY hint naming non-members"
mark
KR0=$(sed -n 's/^kernel_rejects: //p' $OQ/fn/oqueue_replaceable_lru_candidates/exit/metadata.yaml)
oqbpf -t 20 /lru_junk.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol lru_junk ' active' 50
# Reclaim while it is attached: an anonymous hog, then the page cache
# read again into what is left.
zapos-slice hold 3000 > /tmp/hog.out & HOG=$!
i=0; while ! grep -q ready /tmp/hog.out && [ $i -lt 100 ]; do msleep 100; i=$((i + 1)); done
for i in 1 2 3; do cache; cat /mnt/d/cold > /dev/null; done
grep -E '^pgscan_(direct|kswapd) ' /proc/vmstat | tr '\n' ' '; echo
pstate lru_junk
check "ii not_revoked_by_hints" polhas lru_junk ' active '
wait $BG; cat /tmp/out | grep -v libbpf | tail -4
KR1=$(sed -n 's/^kernel_rejects: //p' $OQ/fn/oqueue_replaceable_lru_candidates/exit/metadata.yaml)
REF=$(( $(var nr_enoent /tmp/out) + $(var nr_esrch /tmp/out) + $(var nr_erange /tmp/out) + $(var nr_eperm /tmp/out) ))
check "ii hints_refused requests=$(var nr_requests /tmp/out) refused=$REF taken=$(var nr_ok /tmp/out) kernel_rejects=$((KR1 - KR0))" [ "$(var nr_requests /tmp/out)" -gt 0 -a "$REF" -gt 0 -a "$KR1" -gt "$KR0" ]
resetok ii 'operator|unregistered'
kill $HOG; wait $HOG
check "ii userspace_same" same

step "(iii) forced detach with stale derived state (the slice)"
BASE=$(cat /sys/kernel/debug/sched/base_slice_ns)
zapos-slice spin & S1=$!
zapos-slice spin & S2=$!
sleep 0.5
dlmax() { m=-1; for i in $(seq 40); do for p in $S1 $S2; do d=$(zapos-slice dl $p | sed 's/dl_ns=//'); [ "$d" -gt "$m" ] && m=$d; done; msleep 5; done; echo $m; }
mark
insmod /zapos_test.ko mode=slice slice_ns=50000000
sleep 0.5
M1=$(dlmax)
check "iii slice_effective max_dl=$M1 base=$BASE" [ "$M1" -gt $((BASE * 3)) ]
rmmod zapos_test
resetok iii replacement-detached
R1=$(zapos-slice dl $S1 | sed 's/dl_ns=//'); R2=$(zapos-slice dl $S2 | sed 's/dl_ns=//')
check "iii deadline_kernel_value dl=$R1,$R2 base=$BASE derived=$(field derived "$LAST")" [ "$R1" -le "$BASE" -a "$R2" -le "$BASE" -a "$(field derived "$LAST")" -ge 1 ]
sleep 1
M2=$(dlmax)
check "iii no_leftover max_dl=$M2 runtime=$(field runtime "$(zapos-slice attr $S1)")" [ "$M2" -le "$BASE" -a "$(field runtime "$(zapos-slice attr $S1)")" = "$BASE" ]
kill $S1 $S2; wait $S1 $S2 2>/dev/null
check "iii userspace_same" same

step "(iv) a ZAPOS_DERIVED entry of a livepatch"
settle() { i=0; while [ "$(cat $LP/$1/transition 2>/dev/null)" = 1 ] && [ $i -lt 100 ]; do msleep 100; i=$((i + 1)); done; }
LPP=/sys/module/zapos_livepatch/parameters/recomputed
insmod /zapos_livepatch.ko; settle zapos_livepatch
mark
oqbpf -t 60 /chaos_good.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol ch_good ' active' 50
echo "detach ch_good" > $OQ/policies
resetok iv operator
D1=$(field derived "$LAST")
check "iv recomputed_once recomputed=$(cat $LPP) derived=$D1" [ "$(cat $LPP)" = 1 -a "$D1" -ge 2 ]
kill $BG; wait $BG
echo 0 > $LP/zapos_livepatch/enabled; settle zapos_livepatch
check "iv unregistered" sh -c "! grep -q zapos_livepatch /sys/kernel/debug/zapos/registry"
mark
oqbpf -t 60 /chaos_good.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol ch_good ' active' 50
echo "detach ch_good" > $OQ/policies
resetok iv2 operator
check "iv not_after_unregister recomputed=$(cat $LPP) derived=$(field derived "$LAST")" [ "$(cat $LPP)" = 1 -a "$(field derived "$LAST")" = $((D1 - 1)) ]
kill $BG; wait $BG
rmmod zapos_livepatch
check "iv userspace_same" same

step "(v) a policy that owns the LRU lists"
insmod /oqueue_lru_identity.ko
cache
echo own > $IP/phase
check "v owned" [ "$(cat $IP/phase)" = own ]
# Another replacement thrown out while the lists are the identity's (a slice
# the guard refuses): the reset leaves the lists alone.
mark
insmod /zapos_test.ko mode=slice slice_ns=200000000
rwait; echo "v-other: $LAST"
rmmod zapos_test 2>/dev/null; rwait
# The slice's region writes no LRU set, so its reset recovers none ("-");
# one that did would find them owned.
check "v other_reset_skips_owned why=$(field why "$LAST") lru=$(field lru "$LAST")" [ "$(field lru "$LAST")" = owned -o "$(field lru "$LAST")" = - ]
check "v still_owned" [ "$(cat $IP/phase)" = own ]
# The owner thrown out while owning: export() gives the folios back,
# then the reset rebuilds and checks the kernel's lists.
cache
mark
echo "detach lru_identity" > $OQ/policies
resetok v operator
check "v folios_returned phase=$(cat $IP/phase) lru=$(field lru "$LAST") folios=$(field lru_folios "$LAST")" [ "$(cat $IP/phase)" = release -a "$(field lru "$LAST")" = rebuilt -a "$(field lru_folios "$LAST")" -gt 1000 ]
# And unloaded while owning.
echo own > $IP/phase
cache
mark
rmmod oqueue_lru_identity
resetok v-unload 'destroyed|unloaded'
check "v unload_rebuilt folios=$(field lru_folios "$LAST")" [ "$(field lru "$LAST")" = rebuilt -a "$(field lru_folios "$LAST")" -gt 1000 ]
check "v userspace_same" same

step "(vi) a detach never acknowledged"
mark
oqbpf -t 60 /detach_hang.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol detach ' active' 50
echo "detach detach" > $OQ/policies
resetok vi detach-timeout
check "vi revoked" polhas detach 'did not acknowledge detach within 100 ms'
kill $BG; wait $BG
check "vi userspace_same" same

step "(viii) coalescing: back to back, and during a reset"
# Two revokes back to back: a bare replacement whose slice the guard refuses
# (zapos_test, 200 ms) and a policy whose window it refuses.
mark
oqbpf -t 60 /chaos_ra_huge.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol ch_ra_huge ' active' 50
insmod /zapos_test.ko mode=slice slice_ns=200000000; reads
waitpol ch_ra_huge ' revoked' 50
rwait; echo "viii-b2b: $LAST"
rmmod zapos_test 2>/dev/null
rwait
dmesg | grep -E 'revoked: guard of sched_task_slice|policy ch_ra_huge revoked' | tail -2
check "viii b2b_bare_revoked" dmesgrep 'revoked: guard of sched_task_slice rejected'
check "viii b2b_policy_revoked" polhas ch_ra_huge ' revoked'
check "viii b2b_covered requests=$(($(rsf requests) - REQ0)) runs=$(($(rsf runs) - RUN0))" [ "$(rsf covered)" = "$(rsf requests)" -a $(($(rsf runs) - RUN0)) -le $(($(rsf requests) - REQ0)) ]
kill $BG; wait $BG
# Throw-outs while a reset runs (one folio per hold, so it runs long):
# they make it run exactly once more, not nested.
echo "batch 1" > $RS
echo 3 > /proc/sys/vm/drop_caches
cache
oqbpf -t 60 /chaos_ra_huge.bpf.o > /tmp/out & BG=$!
oqbpf -t 60 /lru_junk.bpf.o > /tmp/out2 & BG2=$!
# A module's replacement of a module's own replaceable: the reachability
# table does not know it, so its reset recovers every set, and runs long.
insmod /oqueue_sample.ko; insmod /oqueue_passthrough.ko names=sample_period
waitpol ch_ra_huge ' active' 50; waitpol lru_junk ' active' 50
mark
rmmod oqueue_passthrough
waitrun
# A readahead decision on the part not cached: the guard refuses it.
kill $BG2
dd if=/mnt/d/cold of=/dev/null bs=64k count=64 2>/dev/null
waitpol ch_ra_huge ' revoked' 50; waitpol lru_junk 'inactive|revoked' 50
ST2=$(rsf state); REQ1=$(rsf requests)
rwait
echo "viii-during: state at the 2nd and 3rd throw-outs: $ST $ST2; $LAST"
check "viii during_reset_rerun_once state=$ST requests=$((REQ1 - REQ0)) runs=$(($(rsf runs) - RUN0)) coalesced=$(($(rsf coalesced) - CO0))" \
	[ "$ST" = running -a $((REQ1 - REQ0)) = 3 -a $(($(rsf runs) - RUN0)) = 2 -a $(($(rsf coalesced) - CO0)) = 1 ]
check "viii during_reset_ran why=$(field why "$LAST")" [ -n "$(field why "$LAST")" ]
check "viii defaults" defaults
kill $BG; wait $BG $BG2 2>/dev/null
rmmod oqueue_sample
check "viii userspace_same" same

step "(ix) a reset while a CPU goes offline"
mark
oqbpf -t 60 /chaos_good.bpf.o > /tmp/out 2>&1 & BG=$!
waitpol ch_good ' active' 50
cache
echo "detach ch_good" > $OQ/policies
waitrun
echo 0 > /sys/devices/system/cpu/cpu2/online; OFF=$?
resetok ix operator
echo 1 > /sys/devices/system/cpu/cpu2/online; ON=$?
check "ix offline_during state=$ST off_rc=$OFF on_rc=$ON" [ "$ST" = running -a $OFF = 0 -a $ON = 0 ]
kill $BG; wait $BG
echo "batch 256" > $RS
# And CPUs coming and going while one reset after another runs.
mark
for n in 1 2 3; do
	oqbpf -t 60 /chaos_good.bpf.o > /tmp/out 2>&1 & BG=$!
	waitpol ch_good ' active' 50
	(echo 0 > /sys/devices/system/cpu/cpu3/online; echo 1 > /sys/devices/system/cpu/cpu3/online) & HPP=$!
	echo "detach ch_good" > $OQ/policies
	wait $HPP
	kill $BG; wait $BG
done
# Not a bare "wait": the userspace-state processes never exit.
resetok ix-loop operator
check "ix userspace_same" same

step "(x) what the kfuncs a policy calls write"
# lru_candidates' default writes no set, so the reset after its replacement
# recovers the LRU lists (mm_lru) only if the replacement calls
# bpf_oqueue_lru_isolate(), whose region writes them (zapos_kfunc.bpf.c).
recovered() { sed -n '/^recovered:/,$p' $RS | grep -q "^  $1 "; }
lru_recovered() { [ "$(field lru "$LAST")" = rebuilt ] && recovered mm_lru; }
lru_not_recovered() { [ "$(field lru "$LAST")" = - ] && ! recovered mm_lru; }
for n in 0 1; do
	mark
	oqbpf -t 60 /zapos_kfunc$n.bpf.o > /tmp/out 2>&1 & BG=$!
	waitpol zapos_kfunc ' active' 50 || bad "x$n active $(pstate zapos_kfunc) $(tail -3 /tmp/out)"
	echo "detach zapos_kfunc" > $OQ/policies
	resetok x$n operator
	sed -n '/^recovered:/,$p' $RS
	if [ $n = 0 ]; then
		check "x0 kfunc_set_recovered lru=$(field lru "$LAST")" lru_recovered
	else
		check "x1 no_kfunc_not_recovered lru=$(field lru "$LAST")" lru_not_recovered
	fi
	kill $BG; wait $BG
done
dmesg | grep 'calls kfunc bpf_oqueue_lru_isolate' | tail -2
# A replacement of no policy, thrown out when its link goes.
mark
oqbpf -t 60 /zapos_kfunc2.bpf.o > /tmp/out 2>&1 & BG=$!
i=0; while defaults && [ $i -lt 50 ]; do msleep 100; i=$((i + 1)); done
if defaults; then bad "x2 attached $(tail -3 /tmp/out)"; else ok "x2 attached"; fi
kill $BG; wait $BG
resetok x2 replacement-detached
check "x2 kfunc_set_recovered lru=$(field lru "$LAST")" lru_recovered
check "x userspace_same" same

step "end"
kill $GUARD; wait $GUARD
kill -TERM $HOLD; wait $HOLD; HRC=$?
cat /tmp/hold.out
check "memory_intact rc=$HRC" sh -c "[ $HRC = 0 ] && grep -q ' bad=0$' /tmp/hold.out"
check "file_intact" [ "$(md5sum < /tmp/data)" = "$SUM0" ]
kill $FDP $RT $NI $AF
cat $RS
dmesg | grep 'oqueue: reset ' | tail -40
dmesg | grep -iE 'BUG|WARNING|Call Trace|lockdep|circular' | head -30
# KCSAN reports name the racing functions; those outside OQueue, ZAPOS and
# the reset are listed, not counted.
dmesg | grep 'BUG: KCSAN' | sed 's/^/RESET kcsan /'
check "no_kernel_reports" sh -c "! dmesg | grep -vE 'BUG: KCSAN: data-race in ' | grep -qE 'BUG:|WARNING:|possible circular' && ! dmesg | grep -E 'BUG: KCSAN' | grep -qiE 'oqueue|zapos|reset|rebuild'"
echo "RESET_DONE pass=$PASS fail=$FAIL"
poweroff -f
