#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# ZAPOS tags (<linux/zapos.h>, Documentation/trace/oqueue.rst "ZAPOS tags"):
# the set and ZAPOS_WRITES listing and the boot-time check; a module
# replacement of actions whose writes are default code attached; the
# ZAPOS_DERIVED registry (a livepatch registering in pre_patch and
# unregistering in post_unpatch) and the forced reset calling it after a
# forced detach, and not once unregistered; the reset recovering mm_lru;
# the read-site slice (a policy's slice never visible through sched_getattr() or
# sched_rr_get_interval(), effective while attached, gone after the
# unload's reset, also after a read-modify-write); the ext4 mb_mark_used()
# check against a replacement that forges used extents. Needs
# CONFIG_OQUEUE_RESET_TEST=y (the trivial policy),
# CONFIG_OQUEUE_FORCED_RESET=y and CONFIG_SAMPLE_ZAPOS=m. Run via run.sh.
# One "ZAPOS ok|FAIL <check> ..." line per check, then "ZAPOS_DONE".
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
mount -t debugfs none /sys/kernel/debug
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
D=/sys/kernel/debug/zapos; R=/sys/kernel/debug/oq_reset_test
LP=/sys/kernel/livepatch; PT=/sys/module/zapos_test/parameters
step() { echo; echo "=== $* ==="; }
PASS=0; FAIL=0
ok() { echo "ZAPOS ok $*"; PASS=$((PASS + 1)); }
bad() { echo "ZAPOS FAIL $*"; FAIL=$((FAIL + 1)); }
check() { name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
field() { echo "$2" | tr ' ' '\n' | sed -n "s/^$1=//p" | head -1; }
settle() {
	i=0
	while [ "$(cat $LP/$1/transition 2>/dev/null)" = 1 ] && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i + 1))
	done
}

step "tags"
cat $D/sets
cat $D/tags
cat $D/check
NT=$(wc -l < $D/tags)
check "tags_listed n=$NT" [ "$NT" -ge 30 ]
check "set_reconstructible" grep -q '^mm_lru reconstructible order_derived(mm_lru_rebuild) struct lruvec.lists rebuild=mm_lru_rebuild mm/swap.c:' $D/sets
check "set_cache" grep -q '^mm_file_ra cache order_free struct file.f_ra purge=mm_file_ra_purge ' $D/sets
check "set_protected" sh -c "grep -q '^fs_fdtable protected order_free struct fdtable.fd fs/file.c:' $D/sets && grep -q '^fs_ext4_blocks protected order_free struct ext4_buddy.bd_bitmap ' $D/sets"
check "writes_lru_add" grep -q '^mm_lru lru_add reconstructible order_derived mm/swap.c:' $D/tags
check "writes_protected" sh -c "grep -q '^fs_ext4_blocks mb_mark_used protected ' $D/tags && grep -q '^fs_fdtable fd_install protected ' $D/tags && grep -q '^kcore_tasks __unhash_process protected ' $D/tags && grep -q '^kcore_threads __unhash_process protected ' $D/tags"
check "registry_recovery_fns" sh -c "grep -q '^rebuild mm_lru mm_lru_rebuild ' $D/registry && grep -q '^purge mm_file_ra mm_file_ra_purge ' $D/registry"
E=$(sed -n 's/.*errors=\([0-9]*\).*/\1/p' $D/check)
check "selfcheck errors=$E" [ "$E" = 0 ]

step "replaceables"
# A module is trusted code: never refused. eBPF refusals: reach's tests.
insmod /zapos_test.ko mode=observer; rc=$?
dd if=/dev/vda of=/dev/null bs=64k count=256 2>/dev/null
echo 3 > /proc/sys/vm/drop_caches
dd if=/dev/vda of=/dev/null bs=64k count=256 2>/dev/null
C=$(cat $PT/calls 2>/dev/null)
rmmod zapos_test
check "observer_attached rc=$rc calls=$C" [ "$rc" = 0 -a "${C:-0}" -gt 0 ]

step "registry, livepatch lifecycle"
# The resets of the throw-outs above are done before the entry exists.
RS=$OQ/reset
rsf() { sed -n "s/^$1: //p" $RS; }
# Wait for the forced reset to cover every request; print its last line.
rwait() {
	req=$(rsf requests); i=0
	while [ "$(rsf covered)" -lt "$req" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i + 1)); done
	rsf last
}
rwait > /dev/null
insmod /zapos_livepatch.ko; settle zapos_livepatch
cat $D/registry; cat /proc/cmdline
check "lp_registered" grep -q '^derived zapos_livepatch.online_cpus zapos_lp_recompute .*zapos_livepatch calls=0' $D/registry
check "static_entries" sh -c "grep -q '^derived struct sched_entity.deadline fair_recompute_deadlines static' $D/registry && grep -q '^config zone_watermarks setter=__setup_per_zone_wmarks' $D/registry"
LPP=/sys/module/zapos_livepatch/parameters/recomputed
# A forced detach (CONFIG_OQUEUE_RESET_TEST's trivial policy, detached by the
# operator): the forced reset recomputes the registered entry once.
echo 1 > $R/attach
echo "detach oq_trivial" > $OQ/policies
P=$(rwait); echo "$P"
check "reset_calls_registered recomputed=$(cat $LPP) derived=$(field derived "$P")" [ "$(cat $LPP)" = 1 -a "$(field derived "$P")" = 2 -a "$(field config "$P")" = 1 ]
# oq_trivial replaced lruvec_add_folio, a writer of mm_lru: rebuilt.
sed -n '/^recovered:/,$p' $RS
check "reset_recovered_lru sets=$(field sets "$P") lru=$(field lru "$P")" sh -c "[ '$(field lru "$P")' = rebuilt ] && grep -q '^  mm_lru reconstructible rebuild+resort ' $RS"
check "reset_reason why=$(field why "$P")" [ "$(field why "$P")" = operator ]
echo 0 > $LP/zapos_livepatch/enabled; settle zapos_livepatch
cat $D/registry
check "lp_unregistered" sh -c "! grep -q zapos_livepatch $D/registry"
echo 1 > $R/attach
echo "detach oq_trivial" > $OQ/policies
P=$(rwait); echo "$P"
check "unregistered_not_called recomputed=$(cat $LPP) derived=$(field derived "$P")" [ "$(cat $LPP)" = 1 -a "$(field derived "$P")" = 1 ]
rmmod zapos_livepatch; echo "rmmod zapos_livepatch: $?"

step "slice: read-site rule"
BASE=$(cat /sys/kernel/debug/sched/base_slice_ns)
zapos-slice spin & S1=$!
zapos-slice spin & S2=$!
sleep 0.5
dlmax() { m=-1; for i in $(seq 40); do for p in $S1 $S2; do d=$(zapos-slice dl $p | sed 's/dl_ns=//'); [ "$d" -gt "$m" ] && m=$d; done; usleep 5000; done; echo $m; }
A1=$(zapos-slice attr $S1); A2=$(zapos-slice attr $S2); M0=$(dlmax)
echo "base=$BASE before: s1=($A1) s2=($A2) max_deadline-vruntime=$M0"
insmod /zapos_test.ko mode=slice slice_ns=50000000
sleep 0.5
B1=$(zapos-slice attr $S1); M1=$(dlmax)
zapos-slice rmw $S2 1; zapos-slice rmw $S2 -1
B2=$(zapos-slice attr $S2)
echo "attached: s1=($B1) s2 after rmw=($B2) max_deadline-vruntime=$M1 calls=$(cat $PT/calls)"
check "slice_effective max=$M1" [ "$M1" -gt $((BASE * 3)) ]
check "slice_not_visible" sh -c "[ '$(field runtime "$B1")' = $BASE -a '$(field runtime "$B2")' = $BASE -a '$(field rr_ns "$B1")' = '$(field rr_ns "$A1")' ]"
N1=$(zapos-slice dl $S1); N2=$(zapos-slice dl $S2)
rmmod zapos_test
# The unload is a throw-out: the forced reset recomputes the deadlines.
P=$(rwait)
R1=$(zapos-slice dl $S1); R2=$(zapos-slice dl $S2)
echo "attached: $N1 $N2; after the unload's reset: $R1 $R2 ($P)"
r1=$(echo $R1 | sed 's/dl_ns=//'); r2=$(echo $R2 | sed 's/dl_ns=//')
check "recompute_deadline $R1 $R2" [ "$r1" -le "$BASE" -a "$r2" -le "$BASE" ]
sleep 1
C1=$(zapos-slice attr $S1); C2=$(zapos-slice attr $S2); M2=$(dlmax)
echo "1s later: s1=($C1) s2=($C2) max_deadline-vruntime=$M2"
check "slice_no_residue" sh -c "[ '$(field runtime "$C1")' = $BASE -a '$(field runtime "$C2")' = $BASE -a $M2 -le $BASE ]"
kill $S1 $S2

step "ext4: mb_mark_used validator"
mkdir -p /mnt; mke2fs -q /dev/vda && mount -t ext4 /dev/vda /mnt || bad "ext4_mount"
dd if=/dev/urandom of=/mnt/a bs=64k count=128 2>/dev/null; sync
SA=$(md5sum < /mnt/a)
FREE0=$(df -k /mnt | tail -1)
insmod /zapos_test.ko mode=forge forge_max=64
dd if=/dev/urandom of=/mnt/b bs=64k count=128 2>/dev/null; echo "write b: $?"; sync
F=$(cat $PT/forged)
rmmod zapos_test
REF=$(dmesg | grep -c 'refused to mark .* used: not free')
echo 3 > /proc/sys/vm/drop_caches
SA2=$(md5sum < /mnt/a)
umount /mnt; mount -t ext4 /dev/vda /mnt
SA3=$(md5sum < /mnt/a)
dd if=/dev/urandom of=/mnt/c bs=64k count=64 2>/dev/null; sync
echo "forged=$F refused_msgs=$REF a: $SA / $SA2 / $SA3; df before: $FREE0; after: $(df -k /mnt | tail -1)"
check "forged_extents_refused forged=$F refused=$REF" [ "${F:-0}" -gt 0 -a "$REF" -gt 0 ]
check "data_intact" [ "$SA" = "$SA2" -a "$SA" = "$SA3" ]
umount /mnt

step "dmesg"
dmesg | grep -i -E "zapos|BUG|WARNING|Call Trace" | head -40
check "no_kernel_reports" sh -c "! dmesg | grep -q -E 'BUG:|WARNING:|Call Trace'"
echo "ZAPOS_DONE pass=$PASS fail=$FAIL"
poweroff -f
